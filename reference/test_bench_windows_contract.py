"""Tests for the bench-windows wire contract (2026-12-07).

    cd reference && python3 -m unittest -v test_bench_windows_contract

CMD_BENCH_WINDOWS (downlink.proto CommandType, 33) makes a collar on the
commissioning bench open its own Bluetooth session, as a magnet swipe does,
from first_s after the command, again every_s after each one nobody came to,
until for_s after the first; DownlinkPacket.bench_windows (20, BenchWindows)
carries the three. The collar firmware (collarID_thread
Core/Inc/bench_windows.h) and the flash station (scripts/fleet_flash
commissioning.py bench_downlink) implement it from these numbers. Tunnel
only, like CMD_FACTORY_RESET.

Standard library only, except the generated-Python class, which is skipped
when the protobuf runtime is missing or too old for the checked-in modules.
"""

import unittest

from test_mag_cal_contract import PB2, encode, enum_values, message_fields, read

COMMAND = ("CMD_BENCH_WINDOWS", 33)
FIELD = ("bench_windows", 20)
PARAMS = {"first_s": ("uint32", 1), "every_s": ("uint32", 2), "for_s": ("uint32", 3)}


class ProtoContract(unittest.TestCase):

    def test_command_number(self):
        cmds = enum_values("downlink.proto", "CommandType")
        self.assertEqual(cmds.get(COMMAND[0]), COMMAND[1])
        # old: self.assertEqual(max(cmds.values()), COMMAND[1], "the next free number was 33")
        # 2026-12-11: CMD_REFORMAT_CARD (34) came next, tunnel only too.
        # 2026-12-13: CMD_HUBBLE_ELEMENTS (35) after it, NOT tunnel only (public elements; test_hubble_session_contract.py).
        # old: self.assertEqual(max(cmds.values()), 34, "the next free number was 34 (CMD_REFORMAT_CARD)")
        self.assertEqual(max(cmds.values()), 35, "the next free number was 35 (CMD_HUBBLE_ELEMENTS)")

    def test_fields(self):
        dl = message_fields("downlink.proto", "DownlinkPacket")
        self.assertEqual(dl.get(FIELD[0]), ("BenchWindows", FIELD[1]))
        self.assertEqual(message_fields("downlink.proto", "BenchWindows"), PARAMS)

    def test_the_words(self):
        text = read("downlink.proto")
        for words in ("Accepted ONLY over the BLE config tunnel", "at most 172800 (48 h)",
                      "0 = 600", "0 = 86400", "first_s 0 or the", "CMD_DISENGAGE, CMD_FACTORY_RESET"):
            self.assertIn(words, text)


class GeneratedC(unittest.TestCase):

    def test_downlink_header(self):
        h = read("downlink.pb.h")
        self.assertRegex(h, r"\bCOMMAND_TYPE_CMD_BENCH_WINDOWS = 33\b")
        self.assertRegex(h, r"#define DOWNLINK_PACKET_BENCH_WINDOWS_TAG\s+20\b")
        self.assertRegex(h, r"#define BENCH_WINDOWS_SIZE\s+18\b")
        # old: 1053 (2026-12-12: BeaconKeySet.hubble_key and DownlinkPacket.hubble_elements took it to 1112)
        # old: self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1112\b")   (before ConfigSystem.hubble, 2026-12-15)
        # old (before schedules for a place, 2026-12-15): self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1146\b")
        self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1203\b")


@unittest.skipIf(PB2 is None, "protobuf runtime unavailable")
class GeneratedPython(unittest.TestCase):

    def test_descriptors_match_proto(self):
        _, dl = PB2
        cmd = dl.DESCRIPTOR.enum_types_by_name["CommandType"]
        self.assertEqual(cmd.values_by_name[COMMAND[0]].number, COMMAND[1])
        fd = dl.DownlinkPacket.DESCRIPTOR.fields_by_name[FIELD[0]]
        self.assertEqual(fd.number, FIELD[1])

    def test_the_bytes_agree_with_the_runtime(self):
        _, dl = PB2
        d = dl.DownlinkPacket(command=COMMAND[1])
        d.bench_windows.first_s = 1230
        d.bench_windows.every_s = 600
        d.bench_windows.for_s = 86400
        want = encode([(2, 33), (20, encode([(1, 1230), (2, 600), (3, 86400)]))])
        self.assertEqual(d.SerializeToString(), want)
        self.assertEqual(want.hex(), "1021a2010a08ce0910d8041880a305")
        self.assertLessEqual(len(want), 17)


if __name__ == "__main__":
    unittest.main()
