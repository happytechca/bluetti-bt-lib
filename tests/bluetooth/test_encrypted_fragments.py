"""Reassembly of encrypted frames split over several BLE notifications (upstream PR #48)."""

import asyncio
import os
import unittest

from bluetti_bt_lib.bluetooth.device_connection import DeviceConnection
from bluetti_bt_lib.bluetooth.device_reader import DeviceReader, DeviceReaderConfig
from bluetti_bt_lib.bluetooth.encryption import BluettiEncryption, EncryptedFrameBuffer


def secure_session() -> BluettiEncryption:
    """Encryption state after a completed key exchange (secure key, random IV per frame)."""
    enc = BluettiEncryption()
    enc.unsecure_aes_key = os.urandom(16)
    enc.unsecure_aes_iv = os.urandom(16)
    enc.secure_aes_key = os.urandom(32)
    enc.peer_pubkey = object()
    return enc


def unsecure_session() -> BluettiEncryption:
    """Encryption state during the handshake (unsecure key, fixed IV)."""
    enc = BluettiEncryption()
    enc.unsecure_aes_key = os.urandom(16)
    enc.unsecure_aes_iv = os.urandom(16)
    return enc


def encrypt(enc: BluettiEncryption, plain: bytes) -> bytes:
    key, iv = enc.getKeyIv()
    return enc.aes_encrypt(plain, key, iv)


def chunks(data: bytes, size: int):
    return [bytearray(data[i : i + size]) for i in range(0, len(data), size)]


class TestEncryptedFrameLength(unittest.TestCase):
    def test_secure_frame_has_iv_seed_header(self):
        enc = secure_session()
        frame = encrypt(enc, bytes(45))
        self.assertEqual(enc.encrypted_frame_length(frame[:2]), len(frame))
        self.assertEqual(len(frame), 6 + 48)

    def test_unsecure_frame_has_length_only_header(self):
        enc = unsecure_session()
        frame = encrypt(enc, bytes(17))
        self.assertEqual(enc.encrypted_frame_length(frame), len(frame))
        self.assertEqual(len(frame), 2 + 32)

    def test_needs_two_bytes(self):
        self.assertIsNone(secure_session().encrypted_frame_length(b"\x00"))


class TestEncryptedFrameBuffer(unittest.TestCase):
    def test_single_notification_frame_passes_through(self):
        enc = secure_session()
        frame = encrypt(enc, bytes(range(30)))
        buf = EncryptedFrameBuffer()
        self.assertEqual(buf.feed(frame, enc), [frame])
        self.assertFalse(buf.pending)

    def test_fragmented_frame_is_reassembled(self):
        enc = secure_session()
        frame = encrypt(enc, bytes(range(200)))
        buf = EncryptedFrameBuffer()
        parts = chunks(frame, 20)
        out = []
        for i, part in enumerate(parts):
            out += buf.feed(part, enc)
            if i < len(parts) - 1:
                self.assertEqual(out, [])
                self.assertTrue(buf.pending)
        self.assertEqual(out, [frame])
        self.assertFalse(buf.pending)

    def test_back_to_back_frames_in_one_notification(self):
        enc = secure_session()
        a, b = encrypt(enc, b"first"), encrypt(enc, b"second frame")
        buf = EncryptedFrameBuffer()
        self.assertEqual(buf.feed(a + b[:5], enc), [a])
        self.assertTrue(buf.pending)
        self.assertEqual(buf.feed(b[5:], enc), [b])

    def test_one_byte_first_fragment(self):
        enc = secure_session()
        frame = encrypt(enc, bytes(40))
        buf = EncryptedFrameBuffer()
        self.assertEqual(buf.feed(frame[:1], enc), [])
        self.assertTrue(buf.pending)
        self.assertEqual(buf.feed(frame[1:], enc), [frame])

    def test_clear_drops_partial_frame(self):
        enc = secure_session()
        buf = EncryptedFrameBuffer()
        buf.feed(encrypt(enc, bytes(100))[:10], enc)
        buf.clear()
        self.assertFalse(buf.pending)


class TestDeviceConnectionFragments(unittest.TestCase):
    def _conn(self, enc: BluettiEncryption) -> DeviceConnection:
        conn = DeviceConnection("AA:BB:CC:DD:EE:FF", use_encryption=True)
        conn._encryption = enc
        return conn

    def test_fragmented_modbus_response_dispatched_once(self):
        enc = secure_session()
        plain = bytes(range(1, 160))
        conn = self._conn(enc)
        received = []
        conn.set_data_callback(received.append)

        async def run():
            for part in chunks(encrypt(enc, plain), 20):
                await conn._on_notification(0, part)

        asyncio.run(run())
        self.assertEqual(received, [plain])

    def test_continuation_starting_with_kex_magic_is_not_treated_as_handshake(self):
        enc = secure_session()
        plain = bytes(range(1, 100))
        # Find a frame whose second fragment starts with b"**" (KEX magic)
        for _ in range(1_000_000):
            frame = bytearray(encrypt(enc, plain))
            if frame[20:22] == b"**":
                break
        else:
            self.fail("could not build a frame with KEX magic at offset 20")
        conn = self._conn(enc)
        received = []
        conn.set_data_callback(received.append)

        async def run():
            await conn._on_notification(0, frame[:20])
            await conn._on_notification(0, frame[20:])

        asyncio.run(run())
        self.assertEqual(received, [plain])

    def test_corrupt_frame_is_dropped_and_buffer_recovers(self):
        enc = secure_session()
        conn = self._conn(enc)
        received = []
        conn.set_data_callback(received.append)
        good = encrypt(enc, b"recovered")

        async def run():
            # Length header claims 5 bytes but only 3 ciphertext bytes follow → bad frame
            await conn._handle_encrypted_message(b"\x00\x05" + os.urandom(4) + b"abc")
            await conn._on_notification(0, bytearray(good))

        asyncio.run(run())
        self.assertEqual(received, [b"recovered"])


class TestDeviceReaderStandaloneFragments(unittest.TestCase):
    def test_fragmented_response_completes_future(self):
        enc = secure_session()
        plain = bytes(range(1, 120))

        async def run():
            loop = asyncio.get_running_loop()
            reader = DeviceReader(
                "AA:BB:CC:DD:EE:FF",
                bluetti_device=None,
                future_builder_method=loop.create_future,
                config=DeviceReaderConfig(use_encryption=True),
            )
            reader.encryption = enc
            reader.notify_future = loop.create_future()
            for part in chunks(encrypt(enc, plain), 20):
                await reader._notification_handler(0, part)
            return await asyncio.wait_for(reader.notify_future, 1)

        self.assertEqual(bytes(asyncio.run(run())), plain)


if __name__ == "__main__":
    unittest.main()
