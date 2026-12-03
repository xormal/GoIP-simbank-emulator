"""Tests for USIM AID discovery from EF_DIR used by the ADF context adapter.

Run from the repository root:
    PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
"""
import unittest

from goip_simbank.goip_sim_server import DEFAULT_USIM_AID, GoipSimServer

# Real EF_DIR record 1 and FCP captured from the deployed card (2026-12-03).
CARD_AID = bytes.fromhex("a0000000871002ff47f00189000001ff")
EF_DIR_RECORD = bytes.fromhex("61124f10") + CARD_AID + b"\xff" * 18
EF_DIR_FCP = bytes.fromhex("621a8205422100260183022f008a01058b032f0608800200268801f0")


class FakeCard:
    """Answers the EF_DIR walk and records every APDU sent to it."""

    def __init__(self):
        self.sent = []

    async def transmit(self, apdu: bytes) -> bytes:
        self.sent.append(apdu)
        if apdu == bytes.fromhex("00a40804022f00"):
            return b"\x61" + bytes([len(EF_DIR_FCP)])
        if apdu[:2] == b"\x00\xc0":
            return EF_DIR_FCP + b"\x90\x00"
        if apdu == bytes.fromhex("00b2010426"):
            return EF_DIR_RECORD + b"\x90\x00"
        if apdu[:4] == b"\x00\xa4\x04\x04":
            return b"\x61\x30" if apdu[5:] == CARD_AID else b"\x6a\x82"
        return b"\x6a\x82"


def make_engine() -> GoipSimServer:
    engine = GoipSimServer(
        host="", port=0, real_slot=1, empty_slots=set(), auth_mode="echo",
        echo_control=True, compat_fcp=False, profile_overlay=False,
        profile_fcp_overlay=False, adf_context_adapter=True,
        derived_profile_adapter=False, compact_profile_fcp=False,
    )
    engine.card = FakeCard()
    return engine


class UsimAidTest(unittest.IsolatedAsyncioTestCase):
    def test_find_usim_aid_in_application_template(self):
        self.assertEqual(GoipSimServer.find_usim_aid(EF_DIR_RECORD), CARD_AID)

    async def test_adf_adapter_selects_card_aid_not_default(self):
        engine = make_engine()
        await engine.ensure_adf_context(1, b"\x00" * 4, bytes.fromhex("7fff6f73"))
        selects = [a for a in engine.card.sent if a[:4] == b"\x00\xa4\x04\x04"]
        self.assertEqual(selects, [bytes([0x00, 0xA4, 0x04, 0x04, len(CARD_AID)]) + CARD_AID])
        self.assertNotEqual(CARD_AID, DEFAULT_USIM_AID)
        self.assertEqual(engine.card_context, "adf")


if __name__ == "__main__":
    unittest.main()
