"""Tests for the SIM-initialisation watchdog of the full emulator.

Run from the repository root:
    PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
"""
import asyncio
import struct
import unittest

from goip_simbank.goip_sim_server import frame, parse_apdu
from goip_simbank.goip_sim_server_full import FullGoipSimServer, InitWatchdog, build_engine

LINE_ID = 100101
ATR = bytes.fromhex("3b9f95801fc78031e073fe211b573c8660c30c0131c6")
IMSI = bytes.fromhex("080952022383655082")


class WatchdogUnitTest(unittest.TestCase):
    def test_status_polls_do_not_count_as_progress(self):
        wd = InitWatchdog(30)
        wd.arm(0.0)
        wd.on_request(parse_apdu(bytes.fromhex("80f2000028")), 25.0)
        wd.on_response(parse_apdu(bytes.fromhex("80f2000028")), b"\x90\x00", "2f00", 25.0)
        self.assertTrue(wd.stalled(30.0))

    def test_other_apdus_count_as_progress(self):
        wd = InitWatchdog(30)
        wd.arm(0.0)
        wd.on_request(parse_apdu(bytes.fromhex("00a40804022f00")), 25.0)
        self.assertFalse(wd.stalled(30.0))
        self.assertTrue(wd.stalled(55.0))

    def test_imsi_read_completes_initialisation(self):
        wd = InitWatchdog(30)
        wd.arm(0.0)
        done = wd.on_response(parse_apdu(bytes.fromhex("00b0000009")), IMSI + b"\x90\x00", "7fff6f07", 1.0)
        self.assertTrue(done)
        self.assertFalse(wd.stalled(1000.0))

    def test_failed_imsi_read_does_not_complete(self):
        wd = InitWatchdog(30)
        wd.arm(0.0)
        self.assertFalse(wd.on_response(parse_apdu(bytes.fromhex("00b0000009")), b"\x69\x82", "7fff6f07", 1.0))
        self.assertTrue(wd.stalled(31.0))

    def test_authenticate_completes_initialisation(self):
        wd = InitWatchdog(30)
        wd.arm(0.0)
        apdu = parse_apdu(bytes.fromhex("0088008122") + bytes(34))
        self.assertTrue(wd.on_response(apdu, b"\x61\x35", "7fff6f07", 1.0))
        self.assertFalse(wd.stalled(1000.0))

    def test_not_armed_before_atr_or_when_disabled(self):
        self.assertFalse(InitWatchdog(30).stalled(1000.0))
        wd = InitWatchdog(0)
        wd.arm(0.0)
        self.assertFalse(wd.stalled(1000.0))

    def test_disarm_during_reset(self):
        wd = InitWatchdog(30)
        wd.arm(0.0)
        wd.disarm()
        self.assertFalse(wd.stalled(1000.0))


class FakeCard:
    """Stands in for SimCard: answers a few APDUs without a PC/SC reader."""

    reader_index = 0
    reader_name = "fake"

    async def reset(self) -> bytes:
        return ATR

    async def current_atr(self) -> bytes:
        return ATR

    async def transmit(self, apdu: bytes) -> bytes:
        ins = apdu[1]
        if ins == 0xA4:
            return b"\x61\x1c"
        if ins == 0xB0:
            return IMSI + b"\x90\x00"
        return b"\x90\x00"


def apdu_frame(seq: int, apdu: bytes) -> bytes:
    return frame(LINE_ID, 0x0000, 0x0002, struct.pack("<I", seq) + bytes(16) + apdu)


class WatchdogSessionTest(unittest.IsolatedAsyncioTestCase):
    TIMEOUT = 0.4

    async def asyncSetUp(self):
        self.server = FullGoipSimServer(
            host="127.0.0.1", port=0, smb_id=1001, smb_key="k", reader_map={},
            strict_auth=False, sign_blobs=True, atr_delay=0, init_stall_timeout=self.TIMEOUT,
        )
        engine = build_engine(1, 0)
        engine.card = FakeCard()
        self.server.engines[1] = engine
        self.tcp = await asyncio.start_server(self.server.handle_client, "127.0.0.1", 0)
        port = self.tcp.sockets[0].getsockname()[1]
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", port)
        token = struct.pack("<I", LINE_ID) + bytes(16)
        self.writer.write(frame(LINE_ID, 0x0003, 0x0002, token))
        self.writer.write(frame(LINE_ID, 0x00C8, 0x0002, token))
        await self.writer.drain()
        await self.read_until(ATR)

    async def asyncTearDown(self):
        self.writer.close()
        self.tcp.close()
        await self.tcp.wait_closed()

    async def read_until(self, marker: bytes) -> None:
        buf = b""
        while marker not in buf:
            chunk = await asyncio.wait_for(self.reader.read(4096), 2)
            self.assertTrue(chunk, "connection closed before the expected frame")
            buf += chunk

    async def closed_within(self, seconds: float) -> bool:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + seconds
        while loop.time() < deadline:
            try:
                chunk = await asyncio.wait_for(self.reader.read(4096), deadline - loop.time())
            except asyncio.TimeoutError:
                return False
            except ConnectionResetError:
                return True
            if not chunk:
                return True
        return False

    async def test_stalled_initialisation_drops_session(self):
        self.writer.write(apdu_frame(1, bytes.fromhex("00a40804022f00")))
        await self.writer.drain()
        # The modem keeps polling STATUS while stalled; that must not keep the session.
        for seq in range(2, 5):
            await asyncio.sleep(self.TIMEOUT / 3)
            self.writer.write(apdu_frame(seq, bytes.fromhex("80f2000028")))
            await self.writer.drain()
        self.assertTrue(await self.closed_within(1.5))

    async def test_completed_initialisation_keeps_session(self):
        self.writer.write(apdu_frame(1, bytes.fromhex("00a40004026f07")))
        self.writer.write(apdu_frame(2, bytes.fromhex("00b0000009")))
        await self.writer.drain()
        self.assertFalse(await self.closed_within(self.TIMEOUT * 3))

    async def test_new_reset_rearms_watchdog(self):
        self.writer.write(apdu_frame(1, bytes.fromhex("00a40004026f07")))
        self.writer.write(apdu_frame(2, bytes.fromhex("00b0000009")))
        self.writer.write(frame(LINE_ID, 0x00C8, 0x0002, struct.pack("<I", LINE_ID) + bytes(16)))
        await self.writer.drain()
        self.assertTrue(await self.closed_within(1.5))


if __name__ == "__main__":
    unittest.main()
