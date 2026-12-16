#!/usr/bin/env python3
"""Time blocks: overlap as drawn, dates every year, names (2026-11-28).

The contract is collarID_thread docs/DESIGN_schedule_names_yearly.md; the
rules are contracts/reference.py (sched_*, names_*) and their vectors
test_vectors/contracts_v1.json (sched_*). This file pins what the messages
carry and what the additions cost:

  ble.proto       TimeWindow.yearly = 6 (bool)
                  ScheduleConfigPacket.sched_names = 15 (bytes, the names
                  record in a write; the field holds 176 B)
                  ScheduleConfigPacket.ble_query 4 = read the names
                  ScheduleConfigPacket.writer_version 4 = knows yearly
                  CfgEchoPacket.names_status = 20 (uint32), sched_fp = 21
                  (fixed32), sched_names = 22 (bytes, max 131)
  downlink.proto  ConfigTimeWindow.yearly = 6 (optional bool)

and checks the generated C, Python and Swift carry the same, that the
standard-library encoders of contracts/reference.py write the bytes the
protobuf runtime writes, and every size budget the additions touch: a window
fragment with all six fields inside the 33 B RX2 floor, the names write frame
inside one 182 B write, the names echo inside one 182 B read.

    cd reference && python3 -m unittest test_schedule_names_yearly_contract
"""

import json
import os
import re
import sys
import unittest

from test_mag_cal_contract import (BLE_READ_CEILING, PB2, ROOT, U32,
                                   message_fields, read)
from test_mag_rate_contract import c_fieldlist, c_struct

sys.path.insert(0, os.path.join(ROOT, "contracts"))
import reference as R  # noqa: E402

RX2_FLOOR = 33            # the smallest LoRaWAN downlink payload a fragment must fit (US915 RX2)
SERVER_FRAG_BUDGET = 30   # collarid-prod SCHED_FRAG_BUDGET_B
BLE_WRITE_CEILING = 182   # one ATT write at the 185 B MTU

WINDOW_FIELDS = {"start_hour": ("uint32", 1), "end_hour": ("uint32", 2), "day_mask": ("uint32", 3),
                 "start_day": ("uint32", 4), "end_day": ("uint32", 5), "yearly": ("bool", 6)}
NAMES_WRITE = ("bytes", 15)
ECHO_FIELDS = {"names_status": ("uint32", 20), "sched_fp": ("fixed32", 21), "sched_names": ("bytes", 22)}
STATUS = {"held": 1, "none": 2, "saved": 3, "refused_record": 4, "refused_fingerprint": 5,
          "held_other": 6, "saved_no_card": 7}
N = R.SPEC["schedule_names"]


def vectors():
    with open(os.path.join(ROOT, "test_vectors", "contracts_v1.json")) as fh:
        return json.load(fh)


class ProtoContract(unittest.TestCase):

    def test_time_window(self):
        self.assertEqual(message_fields("ble.proto", "TimeWindow"), WINDOW_FIELDS)
        got = message_fields("downlink.proto", "ConfigTimeWindow")
        self.assertEqual(got, WINDOW_FIELDS)
        # every downlink field is optional: absent keeps the collar's value
        block = re.search(r"message ConfigTimeWindow \{(.*?)\n\}", read("downlink.proto"), re.S).group(1)
        self.assertRegex(block, r"optional bool\s+yearly\s+= 6;")

    def test_names_fields(self):
        sched = message_fields("ble.proto", "ScheduleConfigPacket")
        self.assertEqual(sched["sched_names"], NAMES_WRITE)
        self.assertEqual(max(n for _, n in sched.values()), 15)       # the next free number was 15
        echo = message_fields("ble.proto", "CfgEchoPacket")
        for name, want in ECHO_FIELDS.items():
            self.assertEqual(echo[name], want)
        # old: 22 (before rec_clear_status / _removed, 2026-11-29); 24 (before card_reformat_status, 2026-12-11)
        # old: self.assertEqual(max(n for _, n in echo.values()), 25)   (before SatelliteSettings and ConfigSystem.hubble, 2026-12-15)
        self.assertEqual(max(n for _, n in echo.values()), 30)

    def test_the_words_of_the_proto(self):
        ble = re.sub(r"\s*//\s*", " ", read("ble.proto"))
        self.assertIn("4 = knows TimeWindow.yearly", ble)
        self.assertRegex(ble, r"4\s+= echo the schedule's and time blocks' names")
        for k, v in STATUS.items():
            self.assertEqual(N["status"][k], v)
        for v, words in ((1, "names are held and they are for the schedule the collar holds now"),
                         (2, "no names are held"), (3, "the names in this write were saved"),
                         (4, "refused, nothing changed: not a names record"),
                         (5, "refused, nothing changed: the record's fingerprint is neither 0"),
                         (6, "names are held, for another schedule"), (7, "as 3, but there is no card")):
            self.assertRegex(ble, r"\b%d\s+%s" % (v, re.escape(words)))

    def test_options(self):
        opts = read("ble.options")
        self.assertRegex(opts, r"ScheduleConfigPacket\.sched_names\s+max_size:%d\b" % N["write_field_max"])
        self.assertRegex(opts, r"CfgEchoPacket\.sched_names\s+max_size:%d\b" % N["record_max"])
        self.assertEqual(N["record_max"],
                         1 + 4 + (1 + N["schedule_max"]) + N["blocks"] * (1 + N["block_max"]))
        self.assertEqual((N["schedule_max"], N["block_max"], N["blocks"], N["record_max"]), (30, 18, 5, 131))


class GeneratedC(unittest.TestCase):

    def test_ble_header(self):
        h = read("ble.pb.h")
        self.assertIn("bool yearly;", c_struct("ble.pb.h", "time_window"))
        self.assertRegex(c_fieldlist("ble.pb.h", "TIME_WINDOW_FIELDLIST"), r"SINGULAR, BOOL,\s+yearly,\s+6\)")
        self.assertRegex(c_fieldlist("ble.pb.h", "SCHEDULE_CONFIG_PACKET_FIELDLIST"),
                         r"SINGULAR, BYTES,\s+sched_names,\s+15\)")
        fl = c_fieldlist("ble.pb.h", "CFG_ECHO_PACKET_FIELDLIST")
        self.assertRegex(fl, r"SINGULAR, UINT32,\s+names_status,\s+20\)")
        self.assertRegex(fl, r"SINGULAR, FIXED32,\s+sched_fp,\s+21\)")
        self.assertRegex(fl, r"SINGULAR, BYTES,\s+sched_names,\s+22\)")
        self.assertIn("typedef PB_BYTES_ARRAY_T(176) schedule_config_packet_sched_names_t;", h)
        self.assertIn("typedef PB_BYTES_ARRAY_T(131) cfg_echo_packet_sched_names_t;", h)
        # nanopb's bounds. old: 30 / 186 / 389 / 1622 (before yearly and the names, 2026-11-28)
        # old: the echo 537 and the packet 1959 (before clear_status / clear_removed, 2026-11-29)
        for macro, size in (("TIME_WINDOW_SIZE", 32), ("SCHEDULE_CONFIG_SIZE", 188),
                            # old: 551 / 1973 (before card_reformat_status, 2026-12-11); 558 / 1980 (before the Hubble key's report, 2026-12-13)
                            # old: ("CFG_ECHO_PACKET_SIZE", 569), ("SCHEDULE_CONFIG_PACKET_SIZE", 1991)):   (before SatelliteSettings and ConfigSystem.hubble, 2026-12-15)
                            ("CFG_ECHO_PACKET_SIZE", 604), ("SCHEDULE_CONFIG_PACKET_SIZE", 2026)):
            self.assertRegex(h, r"#define %s\s+%d\b" % (macro, size))

    def test_downlink_header(self):
        h = read("downlink.pb.h")
        body = c_struct("downlink.pb.h", "config_time_window")
        self.assertIn("bool has_yearly;", body)
        self.assertIn("bool yearly;", body)
        self.assertRegex(c_fieldlist("downlink.pb.h", "CONFIG_TIME_WINDOW_FIELDLIST"),
                         r"OPTIONAL, BOOL,\s+yearly,\s+6\)")
        # old: 30 / 481 / 1030
        # old: for macro, size in (("CONFIG_TIME_WINDOW_SIZE", 32), ("CONFIG_FRAGMENT_SIZE", 483),   (before ConfigSystem.hubble, 2026-12-15)
        # old (before schedules for a place, 2026-12-15): for macro, size in (("CONFIG_TIME_WINDOW_SIZE", 32), ("CONFIG_FRAGMENT_SIZE", 517),
        for macro, size in (("CONFIG_TIME_WINDOW_SIZE", 32), ("CONFIG_FRAGMENT_SIZE", 574),
                            # old: ("DOWNLINK_PACKET_SIZE", 1112)):   # old: 1032 (before bench_windows, 2026-12-07); 1053 (before the Hubble key and elements, 2026-12-12)   (before SatelliteSettings and ConfigSystem.hubble, 2026-12-15)
                            # old (before schedules for a place, 2026-12-15): ("DOWNLINK_PACKET_SIZE", 1146)):
                            ("DOWNLINK_PACKET_SIZE", 1203)):   # old: 1032 (before bench_windows, 2026-12-07); 1053 (before the Hubble key and elements, 2026-12-12)
            self.assertRegex(h, r"#define %s\s+%d\b" % (macro, size))
        # message.proto carries a ConfigFragment in the collar's report: its
        # bounds follow (message.pb.h regenerated). old: 508 / 2586
        m = read("message.pb.h")
        # old: MESSAGE_PACKET_SIZE 2588 (before Deployment.fix_inventory, 2026-12-11: 20 B)
        # old (before ConfigSystem.hubble, 2026-12-15): for macro, size in (("CONFIG_REPORT_SIZE", 510), ("MESSAGE_PACKET_SIZE", 2608)):
        # old (before schedules for a place, 2026-12-15): for macro, size in (("CONFIG_REPORT_SIZE", 544), ("MESSAGE_PACKET_SIZE", 2642)):
        for macro, size in (("CONFIG_REPORT_SIZE", 601), ("MESSAGE_PACKET_SIZE", 2713)):
            self.assertRegex(m, r"#define %s\s+%d\b" % (macro, size))

    def test_contracts_header(self):
        h = read(os.path.join("contracts", "generated", "collarid_contracts.h"))
        for line in ("#define CID_SCHED_WRITER_VERSION_YEARLY 4u", "#define CID_SCHED_NAMES_SCHEDULE_MAX 30u",
                     "#define CID_SCHED_NAMES_BLOCK_MAX 18u", "#define CID_SCHED_NAMES_RECORD_MAX 131u",
                     "#define CID_SCHED_NAMES_BLE_QUERY 4u", "#define CID_SCHED_CLOCK_VALID_EPOCH 1767225600u",
                     '#define CID_SCHED_NAMES_CSV_FOR "schedule_names_for"'):
            self.assertIn(line, h)
        for k, v in STATUS.items():
            self.assertIn("#define CID_SCHED_NAMES_STATUS_%s %du" % (k.upper(), v), h)


class GeneratedSwift(unittest.TestCase):

    def test_ble_swift(self):
        s = read("ble.pb.swift")
        self.assertIn("var yearly: Bool = false", s)
        self.assertIn('6: .same(proto: "yearly"),', s)
        self.assertIn('15: .standard(proto: "sched_names"),', s)
        self.assertIn('20: .standard(proto: "names_status"),', s)
        self.assertIn('21: .standard(proto: "sched_fp"),', s)
        self.assertIn('22: .standard(proto: "sched_names"),', s)
        self.assertIn("decodeSingularFixed32Field(value: &_storage._schedFp)", s)


@unittest.skipIf(PB2 is None, "protobuf runtime unavailable")
class GeneratedPython(unittest.TestCase):

    def test_descriptors(self):
        ble, dl = PB2
        f = ble.DESCRIPTOR.message_types_by_name["TimeWindow"].fields_by_name["yearly"]
        self.assertEqual((f.number, f.type), (6, f.TYPE_BOOL))
        f = dl.DESCRIPTOR.message_types_by_name["ConfigTimeWindow"].fields_by_name["yearly"]
        self.assertEqual((f.number, f.type), (6, f.TYPE_BOOL))
        self.assertTrue(dl.ConfigTimeWindow(yearly=False).HasField("yearly"))    # an explicit false travels
        f = ble.DESCRIPTOR.message_types_by_name["ScheduleConfigPacket"].fields_by_name["sched_names"]
        self.assertEqual((f.number, f.type), (15, f.TYPE_BYTES))
        echo = ble.DESCRIPTOR.message_types_by_name["CfgEchoPacket"]
        f = echo.fields_by_name["names_status"]
        self.assertEqual((f.number, f.type), (20, f.TYPE_UINT32))
        f = echo.fields_by_name["sched_fp"]
        self.assertEqual((f.number, f.type), (21, f.TYPE_FIXED32))
        f = echo.fields_by_name["sched_names"]
        self.assertEqual((f.number, f.type), (22, f.TYPE_BYTES))

    def test_a_schedule_without_yearly_keeps_its_bytes(self):
        """false is never encoded: every schedule written before the field
        encodes as it did, so its sched_crc and its fingerprint do not move."""
        ble, _ = PB2
        w = dict(start_hour=6, end_hour=18, day_mask=0x60, start_day=20909, end_day=21000)
        a = ble.TimeWindow(**w).SerializeToString()
        self.assertEqual(ble.TimeWindow(yearly=False, **w).SerializeToString(), a)
        self.assertEqual(ble.TimeWindow(yearly=True, **w).SerializeToString(), a + b"\x30\x01")

    def test_the_reference_encoders_are_the_runtime_s(self):
        ble, dl = PB2
        v = vectors()
        for row in v["sched_window_bytes"]:
            w = row["window"]
            self.assertEqual(ble.TimeWindow(**{k: (bool(x) if k == "yearly" else x) for k, x in w.items()})
                             .SerializeToString().hex(), row["ble"], w)
            full = {k: w.get(k, 0) for k in WINDOW_FIELDS}
            full["yearly"] = bool(full["yearly"])
            self.assertEqual(dl.ConfigTimeWindow(**full).SerializeToString().hex(), row["downlink"], w)
            self.assertEqual(R.sched_window_bytes(w).hex(), row["ble"])
            self.assertEqual(R.sched_cfg_window_bytes(w).hex(), row["downlink"])
        for row in v["sched_fingerprint"]:
            self.assertEqual(len(row["blocks"]), len(row["block_bytes"]))
            for block, want in zip(row["blocks"], row["block_bytes"]):
                m = ble.ScheduleConfig()
                m.window.SetInParent()                         # as saved: the window is always there
                for key, val in block.items():
                    if isinstance(val, dict):
                        if key != "window" and not val.get("enabled"):
                            continue                           # a switched-off sensor is absent
                        sub = getattr(m, key)
                        sub.SetInParent()
                        for k, x in val.items():
                            setattr(sub, k, bool(x) if isinstance(getattr(sub, k), bool) else x)
                    else:
                        setattr(m, key, bool(val) if isinstance(getattr(m, key), bool) else val)
                self.assertEqual(m.SerializeToString().hex(), want, row["name"])
                self.assertEqual(R.sched_block_bytes(block).hex(), want)
            self.assertEqual(R.sched_fingerprint([bytes.fromhex(b) for b in row["block_bytes"]],
                                                 row["std_qh"], row["dst"]), row["fp"], row["name"])

    # ------------------------------------------------------------- budgets

    @staticmethod
    def _fragment(dl, **window):
        """A window fragment as the server sends it: no epoch, the largest
        transaction number of two varint bytes, fragment 31 of 32, slot 4."""
        p = dl.DownlinkPacket(cfg_txn_id=16383)
        p.config.schedule_index = 4
        p.config.fragment_index = 31
        p.config.fragment_total = 32
        for k, x in window.items():
            setattr(p.config.cfg_time_window, k, x)
        return p.SerializeToString()

    def test_window_fragment_fits_the_rx2_floor(self):
        _, dl = PB2
        five = dict(start_hour=23, end_hour=23, day_mask=0x7F, start_day=0x1FFFFF, end_day=0x1FFFFF)
        self.assertEqual(len(self._fragment(dl, **five)), 27)          # as before the field
        whole = self._fragment(dl, yearly=True, **five)
        self.assertEqual(len(whole), 29)                               # all six fields: 2 B more
        self.assertLessEqual(len(whole), SERVER_FRAG_BUDGET)
        self.assertLessEqual(len(whole), RX2_FLOOR)
        self.assertEqual(len(self._fragment(dl, yearly=False, **five)), 29)   # an explicit false costs the same
        self.assertEqual(len(self._fragment(dl, yearly=True)), 15)     # the marker alone

    def _names_frame(self, ble, record, header_worst=True):
        p = ble.BlePacket()
        if header_worst:
            p.header.epoch = p.header.packet_index = p.header.system_uid = U32
            p.header.request_ack = True
        else:
            p.header.epoch = 1795000000
        p.schedule_config_packet.ble_query = 1
        p.schedule_config_packet.sched_names = record
        return p.SerializeToString()

    def test_names_write_fits_one_write(self):
        ble, _ = PB2
        worst = R.names_encode(U32, "y" * N["schedule_max"], ["b" * N["block_max"]] * N["blocks"])
        self.assertEqual(len(worst), N["record_max"])
        self.assertEqual(len(self._names_frame(ble, worst)), 161)
        self.assertLessEqual(len(self._names_frame(ble, worst)), BLE_WRITE_CEILING)
        self.assertEqual(len(self._names_frame(ble, worst, header_worst=False)), 147)
        # The write field holds any record that fits one write with an epoch-only header.
        self.assertLessEqual(len(self._names_frame(ble, b"\x01" * N["write_field_max"], header_worst=False)), 192)
        self.assertGreater(N["write_field_max"], N["record_max"])
        # Firmware before the gate decodes the frame as a status query: the
        # same frame without field 15 is ble_query = 1 and nothing else.
        q = ble.BlePacket()
        q.header.epoch = 1795000000
        q.schedule_config_packet.ble_query = 1
        got = ble.BlePacket.FromString(self._names_frame(ble, worst, header_worst=False))
        got.schedule_config_packet.ClearField("sched_names")
        self.assertEqual(got, q)
        self.assertEqual(len(got.schedule_config_packet.schedules), 0)

    def _names_echo(self, ble, record, seq, status=1):
        """A names echo as the collar builds it (BleBlob_CfgEcho: the epoch in
        the header and no collar ID): the fields of every echo, then the
        names'. No beacon_key, no mag_cal, as on the report echoes."""
        p = ble.BlePacket()
        p.header.epoch = U32
        e = p.schedule_config_packet.cfg_echo
        e.fence_used_mask = e.fence_active_mask = e.fence_fired_mask = 0xF
        e.sched_crc = U32
        e.echo_seq = seq
        e.schedule_count = 5
        e.engaged = True
        e.names_status = status
        e.sched_fp = U32
        if record:
            e.sched_names = record
        return p.SerializeToString()

    def test_names_echo_fits_one_read(self):
        ble, _ = PB2
        worst = R.names_encode(U32, "y" * N["schedule_max"], ["b" * N["block_max"]] * N["blocks"])
        # echo_seq counts the echoes of one boot; a session cannot reach 2 097 152.
        self.assertEqual(len(self._names_echo(ble, worst, (1 << 21) - 1)), 178)
        # ...and with every number at its largest the echo still fits.
        self.assertEqual(len(self._names_echo(ble, worst, U32)), 180)
        self.assertLessEqual(len(self._names_echo(ble, worst, U32)), BLE_READ_CEILING)
        self.assertEqual(len(self._names_echo(ble, b"", 1, status=2)), 39)     # no names held
        # Why the block names are 18 B and not 20: the same echo with 20 B blocks.
        twenty = bytes([1]) + bytes(4) + bytes([30]) + b"y" * 30 + (bytes([20]) + b"b" * 20) * 5
        self.assertGreater(len(self._names_echo(ble, twenty, (1 << 21) - 1)), BLE_READ_CEILING)


class TheVectors(unittest.TestCase):
    """The vectors say what the proto's comments say."""

    def test_29_february(self):
        rows = [r for r in vectors()["sched_window_active"] if "on 29 Feb" in r["note"]]
        self.assertEqual(len(rows), 16)
        d = R._days_from_civil
        by = {(r["note"][:9], r["local"] // 86400): r["active"] for r in rows}
        self.assertFalse(by[("a start o", d(2029, 2, 28))])     # no 29 Feb: not yet on the 28th
        self.assertTrue(by[("a start o", d(2029, 3, 1))])       # from 1 Mar
        self.assertTrue(by[("an end on", d(2029, 2, 28))])      # through 28 Feb
        self.assertFalse(by[("an end on", d(2028, 2, 29))])     # the end is excluded, in a leap year too
        self.assertFalse(by[("an end on", d(2029, 3, 1))])

    def test_overlap_is_first_match(self):
        row = vectors()["sched_active_block"][0]
        self.assertTrue(row["overlap"])
        self.assertFalse(row["starved"])
        self.assertEqual(row["days"][0]["blocks"],
                         [2] * 5 + [0] * 3 + [1] * 11 + [2] * 5)

    def test_names_record_example(self):
        row = vectors()["sched_names_record"][1]
        self.assertEqual((row["schedule"], row["blocks"][:3]), ("Yellowstone Starter", ["Dawn chorus", "Day", "The usual day"]))
        self.assertEqual(bytes.fromhex(row["record"]),
                         b"\x01\x00\x00\x00\x00\x13Yellowstone Starter\x0bDawn chorus\x03Day\x0dThe usual day\x00\x00")


if __name__ == "__main__":
    unittest.main()
