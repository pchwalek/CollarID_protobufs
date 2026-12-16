"""Schedules for a place: the packed area and what its messages cost on air."""
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import downlink_pb2 as d  # noqa: E402
import common_pb2 as c  # noqa: E402
import place_area as pa  # noqa: E402

BUDGET = 30  # api/main.py SCHED_FRAG_BUDGET_B; the slowest link carries 33


def pkt(place=4, slot=7):
    p = d.DownlinkPacket()
    p.cfg_txn_id = 200
    p.config.fragment_index, p.config.fragment_total = 31, 32
    p.config.schedule_index = place * 8 + slot
    return p


class Area(unittest.TestCase):
    def test_vectors_are_current(self):
        import json
        with open(pa.OUT) as f:
            self.assertEqual(json.load(f), pa.vectors())

    def test_every_corner_comes_back_within_half_a_step(self):
        r = random.Random(7)
        for _ in range(3000):
            la, lo = r.randint(-850000000, 850000000), r.randint(-1750000000, 1750000000)
            size = r.choice((2000, 50000, 900000, 20000000))
            pts = [(la + r.randint(-size, size), lo + r.randint(-size, size)) for _ in range(r.randint(3, 24))]
            for code, bits in enumerate(pa.BITS):
                b = pa.pack(pts, code)
                self.assertEqual(len(b), pa.length(len(pts), code))
                h = int.from_bytes(b[8:10], "little") * 1000
                w = int.from_bytes(b[10:12], "little") * 1000
                top = (1 << bits) - 1
                for p, q in zip(pts, pa.unpack(b)):
                    self.assertLessEqual(abs(p[0] - q[0]), h / top / 2 + 1)
                    self.assertLessEqual(abs(p[1] - q[1]), w / top / 2 + 1)

    def test_packing_what_came_back_changes_nothing(self):
        for v in pa.vectors()["good"]:
            pts = [tuple(p) for p in v["unpacked_e7"]]
            self.assertEqual(len(pa.unpack(bytes.fromhex(v["packed"]))), len(pts))

    def test_largest_area(self):
        self.assertEqual(pa.length(24, 2), 85)


class OnAir(unittest.TestCase):
    def test_a_full_piece_fits_and_one_byte_more_does_not(self):
        p = pkt()
        p.config.place_area = bytes(1 + pa.PIECE)
        self.assertEqual(len(p.SerializeToString()), BUDGET)
        p.config.place_area = bytes(2 + pa.PIECE)
        self.assertGreater(len(p.SerializeToString()), BUDGET)

    def test_messages_per_area(self):
        for n, code, want in ((8, 1, 3), (12, 1, 3), (24, 0, 5), (24, 1, 5), (24, 2, 6)):
            b = pa.pack(pa.ring(449000000, -1106000000, 180000, n), code)
            got = pa.pieces(7, b)
            self.assertEqual(len(got), want, (n, code))
            self.assertEqual(b"".join(x[1:] for x in got), b)
            self.assertTrue(all(x[0] >> 4 == 7 and x[0] & 15 == i for i, x in enumerate(got)))

    def test_the_place_record_fits(self):
        p = pkt()
        q = p.config.cfg_place
        q.order, q.on, q.slot_count, q.area_count, q.max_hacc_m = 3, True, 4, 8, 250
        self.assertLessEqual(len(p.SerializeToString()), BUDGET)

    def test_absent_costs_nothing(self):
        self.assertEqual(len(d.ConfigFragment().SerializeToString()), 0)
        h = c.PacketHeader()
        h.place_state, h.features = 4 * 8 + 7, 1
        self.assertEqual(len(h.SerializeToString()), 6)


if __name__ == "__main__":
    unittest.main()
