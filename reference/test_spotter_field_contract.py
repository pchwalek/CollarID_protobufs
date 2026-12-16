"""Tests for the Spotter field-work wire contract (2026-12-11).

    cd reference && python3 -m unittest -v test_spotter_field_contract

Three things a collar gained for work in the field with a Spotter and a phone:

  - CMD_REFORMAT_CARD (downlink.proto CommandType, 34): the collar formats
    its card and writes its settings and schedule back, not engaged;
    CfgEchoPacket.card_reformat_status (ble.proto, 25) carries what became
    of it. Tunnel only, like CMD_FACTORY_RESET and CMD_CLEAR_RECORDINGS.
  - Deployment.fix_inventory (message.proto, 11, FixInventory): how many
    positions the collar's history holds and the times of the oldest and the
    newest, on direct-radio reports only.
  - direct-radio reports carry the sensor and microphone faults in
    errorFlags and always the last space_remaining_mb (words only: no number
    changed).

The collar firmware (collarID_thread Core/Inc/card_reformat.h,
uplink_budget.h, gps_hist.h), the server, the Spotter, the website and the
app implement it from these numbers. The tests pin them in the .proto text,
check that the generated nanopb headers, Python modules and Swift at the
repository root were regenerated from that text, and pin the bytes.

Standard library only, except the generated-Python class, which is skipped
when the protobuf runtime is missing or too old for the checked-in modules.
"""

import os
import sys
import unittest

from test_mag_cal_contract import (BLE_READ_CEILING, PB2, ROOT, U32, encode,
                                   enum_values, message_fields, read, varint)

COMMAND = ("CMD_REFORMAT_CARD", 34)
ECHO_FIELD = ("card_reformat_status", ("uint32", 25))
# card_reformat_status, as ble.proto says them and collarID_thread
# Core/Inc/card_reformat.h defines them (CARD_REFORMAT_*).
STATUS = {"none": 0, "done": 1, "format_failed": 2, "settings_not_written": 3,
          "running": 4, "no_card": 5, "busy": 6}
INVENTORY = {"count": ("uint32", 1), "oldest_epoch": ("uint32", 2), "newest_epoch": ("uint32", 3)}
INVENTORY_FIELD = ("fix_inventory", ("FixInventory", 11))
GHIST_N_SLOTS = 9216   # collarID_thread Core/Inc/gps_hist.h: the most a history holds


def _words(text, start, end):
    at = text.index(end)
    block = text[text.rindex(start, 0, at):at]
    return " ".join(line.strip().lstrip("/").strip() for line in block.splitlines())


class ProtoContract(unittest.TestCase):

    def test_command_number(self):
        cmds = enum_values("downlink.proto", "CommandType")
        self.assertEqual(cmds.get(COMMAND[0]), COMMAND[1])
        # old: self.assertEqual(max(cmds.values()), COMMAND[1], "the next free number was 34")
        # 2026-12-13: CMD_HUBBLE_ELEMENTS (35) came after it.
        self.assertEqual(cmds[COMMAND[0]], COMMAND[1], "the next free number was 34")
        self.assertEqual(max(cmds.values()), 35, "CMD_HUBBLE_ELEMENTS (35) came after it")
        used = list(cmds.values())
        self.assertEqual(len(used), len(set(used)), "duplicate command number")

    def test_echo_field(self):
        echo = message_fields("ble.proto", "CfgEchoPacket")
        self.assertEqual(echo.get(ECHO_FIELD[0]), ECHO_FIELD[1])
        nums = [n for _, n in echo.values()]
        self.assertEqual(len(nums), len(set(nums)), "duplicate echo field")
        # old: self.assertEqual(max(nums), 25, "card_reformat_status is the echo's last field")   (before SatelliteSettings and ConfigSystem.hubble, 2026-12-15)
        self.assertEqual(max(nums), 30, "sat_settings (2026-12-15); card_reformat_status 25 is the echo's last field")

    def test_inventory_fields(self):
        self.assertEqual(message_fields("message.proto", "FixInventory"), INVENTORY)
        dep = message_fields("message.proto", "Deployment")
        self.assertEqual(dep.get(INVENTORY_FIELD[0]), INVENTORY_FIELD[1])
        self.assertEqual(dep.get("space_remaining_mb"), ("uint32", 3))
        self.assertEqual(dep.get("errorFlags"), ("ErrorFlags", 8))
        nums = [n for _, n in dep.values()]
        self.assertEqual(len(nums), len(set(nums)), "duplicate Deployment field")
        self.assertEqual(max(nums), 11, "fix_inventory is the deployment's last field")
        self.assertRegex(read("message.proto"), r"optional\s+FixInventory\s+fix_inventory\s*=\s*11;")

    def test_the_words_of_the_command(self):
        words = _words(read("downlink.proto"), "CMD_BENCH_WINDOWS       = 33;", "CMD_REFORMAT_CARD       = 34;")
        for phrase in ("Accepted ONLY over the BLE config tunnel",
                       "Over LoRaWAN it is logged and not run",
                       "over the direct radio the ACK says 7",
                       "NOT engaged", "it does not restart",
                       "the schedule and the schedule's names",
                       "THE GPS HISTORY", "The last position is forgotten too",
                       "LoRaWAN session", "no rejoin",
                       "REFORMAT_CARD_MIN_FW_BUILD"):
            self.assertIn(phrase, words)

    def test_the_words_of_each_status(self):
        ble = read("ble.proto")
        at = ble.index("uint32  card_reformat_status = 25;")
        words = ble[ble.rindex("uint32  rec_clear_removed = 24;", 0, at):at]
        for value in STATUS.values():
            self.assertRegex(words, r"//\s+%d\s" % value)
        self.assertIn("REFORMAT_CARD_MIN_FW_BUILD", words)
        self.assertIn("without the schedule", words)

    def test_the_words_of_the_inventory_and_the_status(self):
        msg = read("message.proto")
        words = _words(msg, "message ErrorFlags{", "message FixInventory {")
        for phrase in ("direct-radio reports only (never LoRaWAN)", "FIX_INVENTORY_MIN_FW_BUILD",
                       "a reader shows nothing, never zero", "count 0"):
            self.assertIn(phrase, words)
        words = _words(msg, "optional bytes gps_block = 10;", "optional FixInventory fix_inventory = 11;")
        for phrase in ("DIRECT_STATUS_MIN_FW_BUILD", "microphone fault (bit 10)", "bits 0-4 and 6",
                       "the last reading", "never on LoRaWAN", '"not known"'):
            self.assertIn(phrase, words)


class ClientBytes(unittest.TestCase):
    """What a website or app writes and reads, and what a report carries."""

    def test_the_command_is_two_bytes(self):
        dl = message_fields("downlink.proto", "DownlinkPacket")
        self.assertEqual((dl["epoch"][1], dl["command"][1]), (1, 2))
        self.assertEqual(encode([(dl["command"][1], COMMAND[1])]), bytes.fromhex("1022"))
        # with the epoch a tunnel frame usually carries (2026-12-11 00:00:00 UTC)
        self.assertEqual(encode([(dl["command"][1], COMMAND[1]), (dl["epoch"][1], 1796947200)]),
                         b"\x08" + varint(1796947200) + bytes.fromhex("1022"))

    def test_the_answer_is_three_bytes(self):
        num = ECHO_FIELD[1][1]
        for value in STATUS.values():
            if value:
                self.assertEqual(encode([(num, value)]), bytes.fromhex("c801") + bytes([value]))
        self.assertEqual(encode([(num, 0)]), b"", "0 is absent")

    def test_a_status_echo_with_both_answers_fits_one_read(self):
        # The worst status echo before this field, with the clear-recordings
        # answer at its largest: 135 B (collarID_thread
        # test/host/test_radio_crypto.cpp). This answer adds 3 B.
        self.assertLessEqual(135 + 3, BLE_READ_CEILING)

    def test_the_inventory_is_at_most_17_bytes(self):
        tag = bytes([INVENTORY_FIELD[1][1] << 3 | 2])   # 5a
        worst = encode([(1, GHIST_N_SLOTS), (2, U32), (3, U32)])
        self.assertEqual(len(tag) + 1 + len(worst), 17)   # a history holds 9216 at most: a two-byte count
        self.assertEqual(len(encode([(1, U32), (2, U32), (3, U32)])), 18)   # the type's bound (FIX_INVENTORY_SIZE), 20 B with its tag
        # 164 fixes, 2026-11-20 06:10:00 to 2026-12-11 09:30:00 UTC
        body = encode([(1, 164), (2, 1795155000), (3, 1796981400)])
        self.assertEqual(tag + bytes([len(body)]) + body, bytes.fromhex("5a0f08a40110b8c8ffd706189885efd806"))
        # A card with no fix in its history: present and empty, never absent.
        self.assertEqual(tag + bytes([0]), bytes.fromhex("5a00"))


class GeneratedC(unittest.TestCase):

    def test_downlink_header(self):
        h = read("downlink.pb.h")
        self.assertRegex(h, r"\bCOMMAND_TYPE_CMD_REFORMAT_CARD = 34\b")
        # old: self.assertIn("#define _COMMAND_TYPE_MAX COMMAND_TYPE_CMD_REFORMAT_CARD", h)
        self.assertIn("#define _COMMAND_TYPE_MAX COMMAND_TYPE_CMD_HUBBLE_ELEMENTS", h)   # 2026-12-13 (35)
        # old: self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1053\b")   # an enum value more: no bound moves
        # old: self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1112\b")   # 2026-12-13: with DownlinkPacket.hubble_elements (21) and BeaconKeySet.hubble_key   (before ConfigSystem.hubble, 2026-12-15)
        # old (before schedules for a place, 2026-12-15): self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1146\b")
        self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1203\b")   # 2026-12-13: with DownlinkPacket.hubble_elements (21) and BeaconKeySet.hubble_key

    def test_ble_header(self):
        h = read("ble.pb.h")
        self.assertRegex(h, r"#define CFG_ECHO_PACKET_CARD_REFORMAT_STATUS_TAG\s+25\b")
        self.assertRegex(h, r"SINGULAR, UINT32,\s+card_reformat_status,\s+25\)")
        # old: 558 (was 551)
        # old: self.assertRegex(h, r"#define CFG_ECHO_PACKET_SIZE\s+569\b")              # 2026-12-13: with BeaconKeyReport.hubble_gen / hubble_kcv   (before SatelliteSettings and ConfigSystem.hubble, 2026-12-15)
        self.assertRegex(h, r"#define CFG_ECHO_PACKET_SIZE\s+604\b")              # 2026-12-13: with BeaconKeyReport.hubble_gen / hubble_kcv
        # old: 1980 (was 1973)
        # old: self.assertRegex(h, r"#define SCHEDULE_CONFIG_PACKET_SIZE\s+1991\b")      # 2026-12-13: as above   (before SatelliteSettings and ConfigSystem.hubble, 2026-12-15)
        self.assertRegex(h, r"#define SCHEDULE_CONFIG_PACKET_SIZE\s+2026\b")      # 2026-12-13: as above

    def test_message_header(self):
        h = read("message.pb.h")
        self.assertRegex(h, r"#define DEPLOYMENT_FIX_INVENTORY_TAG\s+11\b")
        self.assertRegex(h, r"OPTIONAL, MESSAGE,\s+fix_inventory,\s+11\)")
        self.assertIn("bool has_fix_inventory;", h)
        self.assertIn("fix_inventory_t fix_inventory;", h)
        for name, (_, num) in INVENTORY.items():
            self.assertRegex(h, r"SINGULAR, UINT32,\s+%s,\s+%d\)" % (name, num))
        self.assertRegex(h, r"#define FIX_INVENTORY_SIZE\s+18\b")
        self.assertRegex(h, r"#define DEPLOYMENT_SIZE\s+1908\b")                  # was 1888
        # old: 2608 (before ConfigSystem.hubble, 2026-12-15: 34 B through ConfigReport's fragment)
        # old (before schedules for a place, 2026-12-15): self.assertRegex(h, r"#define MESSAGE_PACKET_SIZE\s+2642\b")
        self.assertRegex(h, r"#define MESSAGE_PACKET_SIZE\s+2713\b")              # was 2588
        self.assertIn("PB_BIND(FIX_INVENTORY, fix_inventory_t, AUTO)", read("message.pb.c"))

    def test_swift(self):
        self.assertIn("var cardReformatStatus: UInt32", read("ble.pb.swift"))
        s = read("message.pb.swift")
        self.assertIn("struct FixInventory", s)
        self.assertIn("var fixInventory: FixInventory", s)
        self.assertIn("var hasFixInventory: Bool", s)
        for name in ("count", "oldestEpoch", "newestEpoch"):
            self.assertIn("var %s: UInt32" % name, s)


def _load_message_pb2():
    sys.path.insert(0, ROOT)
    saved, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        import message_pb2
        return message_pb2
    except Exception:  # runtime missing or older than the gencode
        return None
    finally:
        sys.dont_write_bytecode = saved
        sys.path.remove(ROOT)


MSG_PB2 = _load_message_pb2() if PB2 is not None else None


@unittest.skipIf(PB2 is None or MSG_PB2 is None, "protobuf runtime unavailable")
class GeneratedPython(unittest.TestCase):

    def test_descriptors_match_proto(self):
        ble, dl = PB2
        cmd = dl.DESCRIPTOR.enum_types_by_name["CommandType"]
        self.assertEqual(cmd.values_by_name[COMMAND[0]].number, COMMAND[1])
        fd = ble.DESCRIPTOR.message_types_by_name["CfgEchoPacket"].fields_by_name[ECHO_FIELD[0]]
        self.assertEqual((fd.number, fd.type), (ECHO_FIELD[1][1], fd.TYPE_UINT32))
        inv = MSG_PB2.DESCRIPTOR.message_types_by_name["FixInventory"]
        for name, (_, num) in INVENTORY.items():
            f = inv.fields_by_name[name]
            self.assertEqual((f.number, f.type), (num, f.TYPE_UINT32))
        f = MSG_PB2.DESCRIPTOR.message_types_by_name["Deployment"].fields_by_name["fix_inventory"]
        self.assertEqual((f.number, f.message_type.name), (11, "FixInventory"))

    def test_the_bytes_agree_with_the_runtime(self):
        ble, dl = PB2
        self.assertEqual(dl.DownlinkPacket(command=COMMAND[1]).SerializeToString(), bytes.fromhex("1022"))
        self.assertEqual(ble.CfgEchoPacket(card_reformat_status=1).SerializeToString(), bytes.fromhex("c80101"))
        back = ble.CfgEchoPacket.FromString(bytes.fromhex("c80104"))
        self.assertEqual(back.card_reformat_status, STATUS["running"])
        # An older echo: the field reads 0, which is "never asked or firmware before it".
        self.assertEqual(ble.CfgEchoPacket.FromString(bytes.fromhex("b80101c001ac02")).card_reformat_status, 0)

        d = MSG_PB2.Deployment()
        self.assertFalse(d.HasField("fix_inventory"))
        d.fix_inventory.count = 164
        d.fix_inventory.oldest_epoch = 1795155000
        d.fix_inventory.newest_epoch = 1796981400
        self.assertEqual(d.SerializeToString(), bytes.fromhex("5a0f08a40110b8c8ffd706189885efd806"))
        # Present and empty is a known "none"; absent is "not known".
        empty = MSG_PB2.Deployment.FromString(bytes.fromhex("5a00"))
        self.assertTrue(empty.HasField("fix_inventory"))
        self.assertEqual(empty.fix_inventory.count, 0)
        self.assertFalse(MSG_PB2.Deployment.FromString(b"").HasField("fix_inventory"))
        # A report with a fault word, the card's free space and the inventory.
        d = MSG_PB2.Deployment(space_remaining_mb=212000, battery_percentage_x10=870)
        d.errorFlags.flag = (1 << 10) | (1 << 7) | (1 << 3)
        d.fix_inventory.count = 3
        back = MSG_PB2.Deployment.FromString(d.SerializeToString())
        self.assertTrue(back.HasField("space_remaining_mb"))
        self.assertEqual((back.space_remaining_mb, back.errorFlags.flag, back.fix_inventory.count),
                         (212000, 0x488, 3))


if __name__ == "__main__":
    unittest.main()
