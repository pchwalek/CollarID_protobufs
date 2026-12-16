"""Tests for the Hubble session's wire contract (2026-12-12).

    cd reference && python3 -m unittest -v test_hubble_session_contract

collarID_thread docs/DESIGN_hubble_radio_session.md. Three additions:
  - BeaconKeySlot BEACON_KEY_SLOT_HUBBLE = 3 and BeaconKeySet.hubble_key = 5:
    the collar's 32 B AES-256 Hubble key, over the BLE config tunnel only.
    Not fixed_length (unlike key): nanopb always encodes a fixed-length field,
    so a key set for slots 0-2 would grow by 34 B in every nanopb sender.
  - BeaconKeyReport.hubble_gen = 9 and .hubble_kcv = 10, on the echo only;
    the check value is SHA-256("CollarID HK KCV" || key)[0..2].
  - CMD_HUBBLE_ELEMENTS = 35 (34 until 2026-12-13: CMD_REFORMAT_CARD took 34) with DownlinkPacket.hubble_elements = 21: one
    element record (PLANE 21 B, SAT 15 B, COMMIT 6 B), at most 22 B, so a
    frame without the epoch is 27 B, inside the 33 B US915 RX2 floor.

Standard library only, except the generated-Python class, which is skipped
when the protobuf runtime is missing or too old for the checked-in modules.
"""

import hashlib
import re
import unittest

from test_mag_cal_contract import PB2, encode, enum_values, message_fields, read

SLOT = ("BEACON_KEY_SLOT_HUBBLE", 3)
KEY_FIELD = ("hubble_key", 5)
KEY_LEN = 32
REPORT = {"hubble_gen": ("uint32", 9), "hubble_kcv": ("bytes", 10)}
COMMAND = ("CMD_HUBBLE_ELEMENTS", 35)  # old: 34
ELEMENTS = ("hubble_elements", 21)
ELEMENTS_MAX = 22
RX2_FLOOR = 33
CFG_DOWNLINK_MAX = 96   # ble.options ScheduleConfigPacket.cfg_downlink


def kcv(key):
    return hashlib.sha256(b"CollarID HK KCV" + key).digest()[:3]


class ProtoContract(unittest.TestCase):

    def test_numbers(self):
        self.assertEqual(enum_values("downlink.proto", "BeaconKeySlot").get(SLOT[0]), SLOT[1])
        self.assertEqual(message_fields("downlink.proto", "BeaconKeySet")[KEY_FIELD[0]], ("bytes", KEY_FIELD[1]))
        rep = message_fields("ble.proto", "BeaconKeyReport")
        for name, want in REPORT.items():
            self.assertEqual(rep[name], want, name)
        cmds = enum_values("downlink.proto", "CommandType")
        self.assertEqual(cmds.get(COMMAND[0]), COMMAND[1])
        self.assertEqual(max(cmds.values()), COMMAND[1], "the next free number was 35")
        self.assertEqual(message_fields("downlink.proto", "DownlinkPacket")[ELEMENTS[0]],
                         ("bytes", ELEMENTS[1]))

    def test_options(self):
        o = read("downlink.options")
        self.assertRegex(o, r"(?m)^BeaconKeySet\.hubble_key\s+max_size:32\s*$")
        self.assertNotRegex(o, r"BeaconKeySet\.hubble_key.*fixed_length")
        self.assertRegex(o, r"(?m)^DownlinkPacket\.hubble_elements\s+max_size:22\s*$")
        self.assertRegex(read("ble.options"), r"(?m)^BeaconKeyReport\.hubble_kcv\s+max_size:3\s*$")

    def test_rules_are_written_down(self):
        p = read("downlink.proto")
        for phrase in ("Accepted ONLY over the BLE", "PLANE  (21 B)", "SAT    (15 B)",
                       "COMMIT ( 6 B)", "Elements are public", "not fixed_length"):
            self.assertIn(phrase, p, phrase)
        self.assertIn('SHA-256("CollarID HK KCV" || key)[0..2]', read("ble.proto"))
        self.assertIn("never on the status packet", read("ble.proto"))


class GeneratedC(unittest.TestCase):

    def test_downlink_header(self):
        h = read("downlink.pb.h")
        self.assertRegex(h, r"\bBEACON_KEY_SLOT_BEACON_KEY_SLOT_HUBBLE = 3\b")
        self.assertRegex(h, r"\bCOMMAND_TYPE_CMD_HUBBLE_ELEMENTS = 35\b")
        self.assertIn("typedef PB_BYTES_ARRAY_T(32) beacon_key_set_hubble_key_t;", h)
        self.assertIn("typedef PB_BYTES_ARRAY_T(22) downlink_packet_hubble_elements_t;", h)
        self.assertRegex(h, r"SINGULAR, BYTES,\s+hubble_key,\s+5\)")
        self.assertRegex(h, r"OPTIONAL, BYTES,\s+hubble_elements,\s+21\)")
        self.assertRegex(h, r"#define BEACON_KEY_SET_HUBBLE_KEY_TAG\s+5\b")
        self.assertRegex(h, r"#define DOWNLINK_PACKET_HUBBLE_ELEMENTS_TAG\s+21\b")
        self.assertRegex(h, r"#define BEACON_KEY_SET_SIZE\s+66\b")
        # old: self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1112\b")   (before ConfigSystem.hubble, 2026-12-15)
        # old (before schedules for a place, 2026-12-15): self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1146\b")
        self.assertRegex(h, r"#define DOWNLINK_PACKET_SIZE\s+1203\b")

    def test_ble_header(self):
        h = read("ble.pb.h")
        self.assertIn("typedef PB_BYTES_ARRAY_T(3) beacon_key_report_hubble_kcv_t;", h)
        self.assertRegex(h, r"SINGULAR, UINT32,\s+hubble_gen,\s+9\)")
        self.assertRegex(h, r"SINGULAR, BYTES,\s+hubble_kcv,\s+10\)")
        self.assertRegex(h, r"#define BEACON_KEY_REPORT_SIZE\s+49\b")


class Bytes(unittest.TestCase):

    def test_key_set_fits_the_tunnel(self):
        # The worst slot-3 set: epoch, command 19, the key set (slot 3, gen 255, 32 B).
        ks = encode([(1, SLOT[1]), (2, 255), (KEY_FIELD[1], b"\xff" * KEY_LEN)])
        frame = encode([(1, 2**32 - 1), (2, 19), (11, ks)])
        self.assertEqual(len(frame), 49)
        # A nanopb sender also writes key (field 3, fixed 16 B, 18 with its tag
        # and length) even when empty: 67 B, still inside cfg_downlink.
        self.assertLessEqual(len(frame) + 18, CFG_DOWNLINK_MAX)

    def test_elements_fit_rx2(self):
        self.assertEqual(len(encode([(2, COMMAND[1]), (ELEMENTS[1], b"\xab" * ELEMENTS_MAX)])), 27)
        self.assertLessEqual(len(encode([(1, 2**32 - 1), (2, COMMAND[1]),
                                         (ELEMENTS[1], b"\xab" * ELEMENTS_MAX)])), RX2_FLOOR)

    def test_report_on_the_echo(self):
        # hubble_gen 255 (tag + 2-byte varint) and the 3 B kcv (tag + length + 3).
        self.assertEqual(len(encode([(9, 255), (10, b"\x01\x02\x03")])), 8)

    def test_kcv_vector(self):
        # The collar (U5 radio_crypto) and the server compute the same 3 bytes;
        # key 00 01 .. 1f gives 77e4ea (hashlib, 2026-12-12).
        self.assertEqual(kcv(bytes(range(32))).hex(), "77e4ea")


@unittest.skipIf(PB2 is None, "protobuf runtime unavailable")
class Settings(unittest.TestCase):
    """ConfigSystem.hubble (the change) and CfgEchoPacket.sat_settings (the
    read-back), 2026-12-15."""

    NAMES = ["enabled", "passes", "min_elevation_deg", "tries", "payload_bytes", "battery_floor_pct"]

    def test_the_numbers(self):
        ble, dl = PB2
        self.assertEqual(dl.ConfigSystem.DESCRIPTOR.fields_by_name["hubble"].number, 8)
        self.assertEqual(ble.CfgEchoPacket.DESCRIPTOR.fields_by_name["sat_settings"].number, 30)
        for d in (dl.HubbleSettings.DESCRIPTOR, ble.SatelliteSettings.DESCRIPTOR):
            self.assertEqual([(f.name, f.number) for f in d.fields], list(zip(self.NAMES, range(1, 7))))

    def test_a_change_names_only_its_fields(self):
        _, dl = PB2
        s = dl.ConfigSystem()
        s.hubble.enabled = False               # off is said, not left out
        self.assertEqual(s.SerializeToString().hex(), "42020800")
        self.assertFalse(s.hubble.HasField("passes"))
        s.hubble.enabled = True
        self.assertEqual(s.SerializeToString().hex(), "42020801")

    def test_the_sizes(self):
        ble, dl = PB2
        v = dict(enabled=True, passes=1, min_elevation_deg=90, tries=16, payload_bytes=13, battery_floor_pct=80)
        self.assertEqual(dl.ConfigSystem(hubble=dl.HubbleSettings(**v)).ByteSize(), 14)
        self.assertEqual(ble.CfgEchoPacket(sat_settings=ble.SatelliteSettings(**v)).ByteSize(), 15)


@unittest.skipIf(PB2 is None, "protobuf runtime unavailable")
class GeneratedPython(unittest.TestCase):

    def test_descriptors_match_proto(self):
        ble, dl = PB2
        self.assertEqual(dl.BeaconKeySlot.Value(SLOT[0]), SLOT[1])
        self.assertEqual(dl.CommandType.Value(COMMAND[0]), COMMAND[1])
        self.assertEqual(dl.BeaconKeySet.DESCRIPTOR.fields_by_name[KEY_FIELD[0]].number, KEY_FIELD[1])
        self.assertEqual(dl.DownlinkPacket.DESCRIPTOR.fields_by_name[ELEMENTS[0]].number, ELEMENTS[1])
        rep = ble.BeaconKeyReport.DESCRIPTOR.fields_by_name
        for name, (_, num) in REPORT.items():
            self.assertEqual(rep[name].number, num)

    def test_the_bytes_agree_with_the_runtime(self):
        ble, dl = PB2
        d = dl.DownlinkPacket(epoch=2**32 - 1, command=19)
        d.beacon_key.slot = SLOT[1]
        d.beacon_key.gen = 255
        d.beacon_key.hubble_key = b"\xff" * KEY_LEN
        ks = encode([(1, SLOT[1]), (2, 255), (KEY_FIELD[1], b"\xff" * KEY_LEN)])
        self.assertEqual(d.SerializeToString(), encode([(1, 2**32 - 1), (2, 19), (11, ks)]))
        # A set for another slot carries no field 5 at all.
        w = dl.DownlinkPacket(command=19)
        w.beacon_key.slot = 0
        w.beacon_key.gen = 1
        w.beacon_key.key = b"\x01" * 16
        self.assertNotIn(b"\x2a\x20", w.SerializeToString())
        e = dl.DownlinkPacket(command=COMMAND[1], hubble_elements=b"\xab" * ELEMENTS_MAX)
        self.assertEqual(len(e.SerializeToString()), 27)
        r = ble.BeaconKeyReport(hubble_gen=255, hubble_kcv=b"\x01\x02\x03")
        self.assertEqual(len(r.SerializeToString()), 8)
        self.assertEqual(ble.BeaconKeyReport().SerializeToString(), b"")


if __name__ == "__main__":
    unittest.main()
