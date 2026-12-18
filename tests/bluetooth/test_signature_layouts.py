"""Peer pubkey signatures whose r or s lacks its leading zero byte (AP300 firmware).

When r or s is below 2^248 the device writes it in 31 bytes and shifts the rest
left; about 0.8% of handshakes failed with InvalidSignature because of it.
"""

import os
import unittest
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from bluetti_bt_lib.bluetooth import encryption

KEY = ec.generate_private_key(ec.SECP256R1())
KEY_HEX = KEY.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
).hex()
IV = os.urandom(16)


def byte_len(value: int) -> int:
    return (value.bit_length() + 7) // 8


def sign_until(want_short_r: bool, want_short_s: bool):
    """Sign random 64-byte data until r/s are exactly 31 bytes (short) or 32 bytes."""
    while True:
        data = os.urandom(64)
        r, s = decode_dss_signature(KEY.sign(data + IV, ec.ECDSA(hashes.SHA256())))
        if byte_len(r) == 32 - want_short_r and byte_len(s) == 32 - want_short_s:
            return data, r, s


def minimal(value: int) -> bytes:
    """What the firmware writes: big-endian without leading zero bytes."""
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def firmware_message(data: bytes, r: int, s: int) -> memoryview:
    raw = minimal(r) + minimal(s)
    raw += b"\xa5" * (64 - len(raw))  # trailing padding: content doesn't matter
    return memoryview(data + raw)


class SignatureLayoutTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(encryption, "PUBLIC_KEY_K2", KEY_HEX)
        patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, short_r, short_s):
        data, r, s = sign_until(short_r, short_s)
        message = firmware_message(data, r, s)
        self.assertEqual(bytes(encryption.verify_and_extract_signed_data(message, IV)), data)
        return data, message

    def test_full_length_signature(self):
        self.check(False, False)

    def test_short_s(self):
        self.check(False, True)

    def test_short_r(self):
        self.check(True, False)

    def test_short_r_and_s_layout(self):
        # 1 in 65536 real signatures, too rare to search for: check the layout mapping
        r, s = 0x11 << 240, 0x22 << 240  # both below 2^248
        raw = minimal(r) + minimal(s)
        raw += b"\xa5" * (64 - len(raw))
        layouts = dict(encryption._raw_signature_layouts(raw))
        expected = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        self.assertEqual(layouts["short r and s"], expected)
        self.assertNotIn(expected, [v for k, v in layouts.items() if k != "short r and s"])

    def test_tampered_data_still_rejected(self):
        data, message = self.check(False, True)
        bad = bytearray(message)
        bad[0] ^= 1
        with self.assertRaises(InvalidSignature):
            encryption.verify_and_extract_signed_data(memoryview(bytes(bad)), IV)

    def test_wrong_iv_still_rejected(self):
        _, message = self.check(True, False)
        with self.assertRaises(InvalidSignature):
            encryption.verify_and_extract_signed_data(message, os.urandom(16))

    def test_wrong_length_rejected(self):
        with self.assertRaises(ValueError):
            encryption.verify_and_extract_signed_data(memoryview(bytes(127)), IV)


if __name__ == "__main__":
    unittest.main()
