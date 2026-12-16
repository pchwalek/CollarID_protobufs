"""Tests for the clear-recordings wire contract (2026-11-29).

    cd reference && python3 -m unittest -v test_clear_recordings_contract

CMD_CLEAR_RECORDINGS (downlink.proto CommandType, 32) erases what a collar
has recorded and keeps every setting and key; CfgEchoPacket.rec_clear_status and
rec_clear_removed (ble.proto, 23 and 24) carry what became of it. The collar
firmware, the flash station, the website and the app implement it from these
numbers. The tests pin them in the .proto text, check that the generated
nanopb headers, Python modules and Swift at the repository root were
regenerated from that text, pin the bytes a client writes, and check that a
status echo with the two fields still fits one Bluetooth read.

Standard library only, except the generated-Python class, which is skipped
when the protobuf runtime is missing or too old for the checked-in modules.
"""

import unittest

from test_mag_cal_contract import (BLE_READ_CEILING, PB2, U32, encode,
                                   enum_values, message_fields, read, varint)

COMMAND = ("CMD_CLEAR_RECORDINGS", 32)
ECHO_FIELDS = {"rec_clear_status": ("uint32", 23), "rec_clear_removed": ("uint32", 24)}
# rec_clear_status, as ble.proto says them and collarID_thread
# Core/Inc/clear_recordings.h defines them (CLEAR_REC_*).
STATUS = {"none": 0, "erased": 1, "error": 2, "no_card": 3, "running": 4, "busy": 5}
# The commands a collar runs over the Bluetooth tunnel only.
TUNNEL_ONLY = {"CMD_FACTORY_RESET": 18, "CMD_BEACON_KEY_SET": 19, "CMD_MAG_CALIBRATE": 20,
               "CMD_MAG_CALIBRATE_ABORT": 21, "CMD_BEACON_KEY_CLEAR": 22,
               "CMD_STORAGE_DRAIN": 31, "CMD_CLEAR_RECORDINGS": 32, "CMD_BENCH_WINDOWS": 33,
               "CMD_REFORMAT_CARD": 34}   # 34: 2026-12-11


class ProtoContract(unittest.TestCase):

    def test_command_number(self):
        cmds = enum_values("downlink.proto", "CommandType")
        self.assertEqual(cmds.get(COMMAND[0]), COMMAND[1])
        # old: self.assertEqual(max(cmds.values()), COMMAND[1], "the next free number was 32")
        # 2026-12-07: CMD_BENCH_WINDOWS (33) came next, tunnel only too.
        # old: self.assertEqual(max(cmds.values()), 33, "the next free number was 33 (CMD_BENCH_WINDOWS)")
        # 2026-12-11: CMD_REFORMAT_CARD (34) came next, tunnel only too.
        # 2026-12-13: CMD_HUBBLE_ELEMENTS (35) after it, NOT tunnel only (public elements; test_hubble_session_contract.py).
        # old: self.assertEqual(max(cmds.values()), 34, "the next free number was 34 (CMD_REFORMAT_CARD)")
        self.assertEqual(max(cmds.values()), 35, "the next free number was 35 (CMD_HUBBLE_ELEMENTS)")
        used = list(cmds.values())
        self.assertEqual(len(used), len(set(used)), "duplicate command number")
        for name, num in TUNNEL_ONLY.items():
            self.assertEqual(cmds.get(name), num, name)

    def test_echo_fields(self):
        echo = message_fields("ble.proto", "CfgEchoPacket")
        for name, want in ECHO_FIELDS.items():
            self.assertEqual(echo.get(name), want, name)
        nums = [n for _, n in echo.values()]
        self.assertEqual(len(nums), len(set(nums)), "duplicate echo field")
        # old: self.assertEqual(max(nums), 24, "rec_clear_removed is the echo's last field")
        # old: self.assertEqual(max(nums), 25, "card_reformat_status (2026-12-11) is the echo's last field")   (before SatelliteSettings and ConfigSystem.hubble, 2026-12-15)
        self.assertEqual(max(nums), 30, "sat_settings (2026-12-15); card_reformat_status 25 (2026-12-11) is the echo's last field")

    def test_the_words_say_tunnel_only_and_what_each_status_is(self):
        dl = read("downlink.proto")
        at = dl.index("CMD_CLEAR_RECORDINGS    = 32;")
        words = " ".join(line.strip().lstrip("/").strip() for line in dl[dl.rindex("CMD_STORAGE_DRAIN       = 31;", 0, at):at].splitlines())
        for phrase in ("Accepted ONLY over the BLE config tunnel",
                       "Over LoRaWAN it is logged and not run",
                       "over the direct radio the ACK says 7",
                       "does not restart", "CLEAR_RECORDINGS_MIN_FW_BUILD",
                       "LoRaWAN frame counters are not touched"):
            self.assertIn(phrase, words)
        ble = read("ble.proto")
        at = ble.index("uint32  rec_clear_status  = 23;")
        words = ble[ble.rindex("sched_names  = 22;", 0, at):at]
        for value in STATUS.values():
            self.assertRegex(words, r"//\s+%d\s" % value)


class ClientBytes(unittest.TestCase):
    """What a website or app writes, and what it reads."""

    def test_the_command_is_two_bytes(self):
        dl = message_fields("downlink.proto", "DownlinkPacket")
        self.assertEqual((dl["epoch"][1], dl["command"][1]), (1, 2))
        self.assertEqual(encode([(dl["command"][1], COMMAND[1])]), bytes.fromhex("1020"))
        # with the epoch a tunnel frame usually carries (2026-11-29 00:00:00 UTC)
        self.assertEqual(encode([(dl["command"][1], COMMAND[1]), (dl["epoch"][1], 1795910400)]),
                         b"\x08" + varint(1795910400) + bytes.fromhex("1020"))

    def test_the_answer_is_at_most_ten_bytes(self):
        e = ECHO_FIELDS
        worst = encode([(e["rec_clear_status"][1], max(STATUS.values())), (e["rec_clear_removed"][1], U32)])
        self.assertEqual(len(worst), 10)
        self.assertEqual(encode([(e["rec_clear_status"][1], 1), (e["rec_clear_removed"][1], 300)]),
                         bytes.fromhex("b80101c001ac02"))

    def test_a_status_echo_with_the_answer_fits_one_read(self):
        # The worst status echo before these fields: every bounded field at
        # its largest, the largest beacon key report (34 B with its tag), a
        # finished calibration's report and cmd_result, 125 B (collarID_thread
        # test/host/test_radio_crypto.cpp). The answer adds 10 B at most.
        self.assertLessEqual(125 + 10, BLE_READ_CEILING)


class GeneratedC(unittest.TestCase):

    def test_downlink_header(self):
        h = read("downlink.pb.h")
        self.assertRegex(h, r"\bCOMMAND_TYPE_CMD_CLEAR_RECORDINGS = 32\b")
        # old: self.assertIn("#define _COMMAND_TYPE_MAX COMMAND_TYPE_CMD_CLEAR_RECORDINGS", h)
        # old: self.assertIn("#define _COMMAND_TYPE_MAX COMMAND_TYPE_CMD_BENCH_WINDOWS", h)   # 2026-12-07
        # old: self.assertIn("#define _COMMAND_TYPE_MAX COMMAND_TYPE_CMD_REFORMAT_CARD", h)   # 2026-12-11
        self.assertIn("#define _COMMAND_TYPE_MAX COMMAND_TYPE_CMD_HUBBLE_ELEMENTS", h)   # 2026-12-13 (35)
        # An enum value more: no bound moves.
        # old: 1032 (2026-12-07: DownlinkPacket.bench_windows, CMD_BENCH_WINDOWS, took it to 1053)
        # old: 1053 (2026-12-12: BeaconKeySet.hubble_key and DownlinkPacket.hubble_elements took it to 1112)
        # old: self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1112\b")   (before ConfigSystem.hubble, 2026-12-15)
        # old (before schedules for a place, 2026-12-15): self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1146\b")
        self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1203\b")

    def test_ble_header(self):
        h = read("ble.pb.h")
        self.assertRegex(h, r"#define CFG_ECHO_PACKET_REC_CLEAR_STATUS_TAG\s+23\b")
        self.assertRegex(h, r"#define CFG_ECHO_PACKET_REC_CLEAR_REMOVED_TAG\s+24\b")
        self.assertRegex(h, r"SINGULAR, UINT32,\s+rec_clear_status,\s+23\)")
        self.assertRegex(h, r"SINGULAR, UINT32,\s+rec_clear_removed,\s+24\)")
        # old: 537 / 1959 (two uint32 with two-byte tags: 14 B at nanopb's bound)
        # old: 551 / 1973; 558 / 1980 (2026-12-11: card_reformat_status); 2026-12-13: with BeaconKeyReport.hubble_gen / hubble_kcv too
        # old: self.assertRegex(h, r"#define CFG_ECHO_PACKET_SIZE\s+569\b")   (before SatelliteSettings and ConfigSystem.hubble, 2026-12-15)
        self.assertRegex(h, r"#define CFG_ECHO_PACKET_SIZE\s+604\b")
        # old: self.assertRegex(h, r"#define SCHEDULE_CONFIG_PACKET_SIZE\s+1991\b")   (before SatelliteSettings and ConfigSystem.hubble, 2026-12-15)
        self.assertRegex(h, r"#define SCHEDULE_CONFIG_PACKET_SIZE\s+2026\b")

    def test_swift(self):
        s = read("ble.pb.swift")
        # Named rec_clear_...: a field named clear_... comes out of the Swift
        # generator as clearStatus_p.
        self.assertTrue("var recClearStatus: UInt32" in s, "ble.pb.swift: recClearStatus")
        self.assertTrue("var recClearRemoved: UInt32" in s, "ble.pb.swift: recClearRemoved")
        self.assertFalse("clearStatus_p" in s)


@unittest.skipIf(PB2 is None, "protobuf runtime unavailable")
class GeneratedPython(unittest.TestCase):

    def test_descriptors_match_proto(self):
        ble, dl = PB2
        cmd = dl.DESCRIPTOR.enum_types_by_name["CommandType"]
        self.assertEqual(cmd.values_by_name[COMMAND[0]].number, COMMAND[1])
        echo = ble.DESCRIPTOR.message_types_by_name["CfgEchoPacket"]
        for name, (_, num) in ECHO_FIELDS.items():
            fd = echo.fields_by_name[name]
            self.assertEqual((fd.number, fd.type), (num, fd.TYPE_UINT32))

    def test_the_bytes_agree_with_the_runtime(self):
        ble, dl = PB2
        self.assertEqual(dl.DownlinkPacket(command=COMMAND[1]).SerializeToString(), bytes.fromhex("1020"))
        m = ble.CfgEchoPacket(rec_clear_status=1, rec_clear_removed=300)
        self.assertEqual(m.SerializeToString(), bytes.fromhex("b80101c001ac02"))
        back = ble.CfgEchoPacket.FromString(bytes.fromhex("b80104c0012a"))
        self.assertEqual((back.rec_clear_status, back.rec_clear_removed), (4, 42))


if __name__ == "__main__":
    unittest.main()
