"""Tests for the ErrorFlags bit ledger (message.proto Deployment.errorFlags).

    cd reference && python3 -m unittest -v

ErrorFlags.flag is one shared word: the collar firmware sets the bits, the
server names them and the website explains them, each from its own table.
Two conditions on one bit is the failure this ledger exists to prevent
(firmware builds 306-365 sent the microphone fault on bit 8, which is
mortality). The tests pin the allocation in the message.proto comment, which
is the ledger, check that the generated nanopb header carries the same
comment, check the cross-reference from the Bluetooth beacon key state to
its bit, and check that every allocated bit still fits the uplink budget
that reference/GPS_BLOCK_V1.md reserves for the word.

Standard library only.
"""

import re
import unittest

from test_mag_cal_contract import enum_values, read, varint

# The ledger, as the firmware, server and website implement it.
# Bits 0-6: boot hardware diagnostics (bit set = fault); bit 7: diagnostics ran.
ALLOCATED = {
    8: "MORTALITY",
    9: "STORAGE",
    10: "MIC",
    11: "LORAWAN_FCNT",
    12: "BEACON_KEY_FALLBACK",
    13: "SAFE_MODE",
    14: "CARD_MISSING",
    15: "CHARGE_HELD_OFF",
    16: "NO_RELEASE_UNIT",
    17: "SAVING_POWER",
    18: "LOW_BATTERY_SLEEP",
    19: "LOST_MODE",
    20: "FIND_MODE",
    21: "LOST_MODE_LATER",
}
# old (until 2026-12-13): FIRST_FREE = 19
FIRST_FREE = 22
# Bits allowed past the 2-byte budget: bit 14 rides only frames of a boot
# without its card, which carry no sensor blocks; bit 15 rides only while a
# Mk III collar's charger is held off for the cold (2026-10-18); bit 16 rides
# only the 3 uplinks after a release command the collar had no release unit
# for (2026-11-05); bit 17 rides only while the battery is low enough that the
# collar saves power, recording nothing, and bit 18 only its last report before
# a low-battery sleep (2026-11-18). The firmware's UplinkBudget_Fit measures
# every frame (one byte more costs a GPS fix at worst).
# Bits 19, 20 and 21 (lost mode, find mode, lost mode set for later; 2026-12-13)
# ride direct-radio reports only, never LoRaWAN, whose 5 B this budget is; the
# firmware's UplinkBudget_FitDirect measures every direct frame.
# old: OVER_BUDGET_OK = {14, 15, 16}
# old (until 2026-12-13): OVER_BUDGET_OK = {14, 15, 16, 17, 18}
OVER_BUDGET_OK = {14, 15, 16, 17, 18, 19, 20, 21}

# ble.proto BeaconKeyState: the Bluetooth echo's view of the same condition.
BEACON_KEY_STATE_FALLBACK = 2

# reference/GPS_BLOCK_V1.md: the uplink budget never strips "errorFlags 5",
# the Deployment field 8 wrapper around ErrorFlags { flag = 1 }.
ERROR_FLAGS_BUDGET = 5


def ledger_comment(text, prefix):
    """The comment block directly above the ErrorFlags message, prefix stripped."""
    m = re.search(r"((?:%s[^\n]*\n)+)(?:message ErrorFlags\s*\{|typedef struct error_flags)"
                  % re.escape(prefix), text)
    if not m:
        raise AssertionError("no comment block above ErrorFlags")
    return [ln[len(prefix):].rstrip() for ln in m.group(1).splitlines()]


def proto_ledger():
    return ledger_comment(read("message.proto"), "//")


def named_bits(lines):
    return {int(n): name for n, name in
            re.findall(r"^ {3}bit\s+(\d+)\s+([A-Z][A-Z0-9_]*):", "\n".join(lines), re.M)}


def deployment_error_flags(flag):
    inner = varint(1 << 3 | 0) + varint(flag)                 # ErrorFlags.flag = 1
    return varint(8 << 3 | 2) + varint(len(inner)) + inner    # Deployment.errorFlags = 8


class Ledger(unittest.TestCase):

    def test_named_bits(self):
        self.assertEqual(named_bits(proto_ledger()), ALLOCATED)

    def test_hardware_bits_and_validity(self):
        text = "\n".join(proto_ledger())
        self.assertRegex(text, r"bits 0-6\s+boot hardware diagnostics")
        self.assertRegex(text, r"bit  7\s+diagnostics ran")

    def test_free_range(self):
        text = "\n".join(proto_ledger())
        self.assertIn("bits %d-31 free" % FIRST_FREE, text)
        self.assertEqual(len(re.findall(r"bits \d+-31 free", text)), 1)
        self.assertEqual(FIRST_FREE, max(ALLOCATED) + 1)

    def test_every_bit_is_named_once(self):
        # Ledger lines start in column 3; prose that mentions a bit is indented further.
        text = "\n".join(proto_ledger())
        numbers = [int(n) for n in re.findall(r"^ {3}bit\s+(\d+)\s", text, re.M)]
        self.assertEqual(sorted(numbers), [7] + sorted(ALLOCATED))
        self.assertEqual(len(numbers), len(set(numbers)))

    def test_beacon_key_fallback_is_the_echo_state(self):
        """Bit 12 and BeaconKeyState FALLBACK describe one condition, and each
        side says so, so neither table can drift on its own."""
        text = "\n".join(proto_ledger())
        self.assertIn("BEACON_KEY_STATE_FALLBACK", text)
        self.assertIn("Never set", text)
        self.assertEqual(enum_values("ble.proto", "BeaconKeyState")["BEACON_KEY_STATE_FALLBACK"],
                         BEACON_KEY_STATE_FALLBACK)
        m = re.search(r"((?:[ \t]*//[^\n]*\n)+)[ \t]*BEACON_KEY_STATE_FALLBACK\s*=", read("ble.proto"))
        self.assertIsNotNone(m)
        self.assertRegex(m.group(1), r"ErrorFlags bit 12\s*\n\s*//\s*\(BEACON_KEY_FALLBACK")


class GeneratedC(unittest.TestCase):

    def test_message_header_carries_the_ledger(self):
        # nanopb writes the proto comment as one /* ... */ block, lines
        # unprefixed; compare from the first bit line on.
        header = [ln[:-2] if ln.endswith("*/") else ln
                  for ln in ledger_comment(read("message.pb.h"), "")]
        proto = proto_ledger()
        start = next(i for i, ln in enumerate(proto) if ln.lstrip().startswith("bits 0-6"))
        hstart = next(i for i, ln in enumerate(header) if "bits 0-6" in ln)
        self.assertEqual([ln.strip() for ln in header[hstart:]],
                         [ln.strip() for ln in proto[start:]])

    def test_ble_header_cross_reference(self):
        self.assertRegex(read("ble.pb.h"),
                         r"ErrorFlags bit 12\s*\n\s*\(BEACON_KEY_FALLBACK, message\.proto\)[^\n]*\*/\s*\n"
                         r"\s*BEACON_KEY_STATE_BEACON_KEY_STATE_FALLBACK = 2")


class SizeBudget(unittest.TestCase):

    def test_every_allocated_bit_fits_the_budget(self):
        # old: worst = (1 << FIRST_FREE) - 1                  # bits 0 .. 12 all set
        worst = ((1 << FIRST_FREE) - 1) & ~sum(1 << b for b in OVER_BUDGET_OK)
        self.assertLessEqual(len(deployment_error_flags(worst)), ERROR_FLAGS_BUDGET)

    def test_only_the_named_exception_is_over_budget(self):
        for b in sorted(ALLOCATED):
            over = len(deployment_error_flags(1 << b)) > ERROR_FLAGS_BUDGET
            self.assertEqual(over, b in OVER_BUDGET_OK, b)
        # old: self.assertIn("Bits 14, 15 and 16 are the only bits past a 2-byte varint",
        # old (until 2026-12-13): self.assertIn("Bits 14, 15, 16, 17 and 18 are the only bits past a 2-byte varint",
        self.assertIn("Bits 14 to 21 are the only bits past a 2-byte varint",
                      " ".join(ln.strip() for ln in proto_ledger()))

    def test_lost_and_find_bits_ride_direct_reports_only(self):
        """Bits 19-21 (2026-12-13) say lost mode, find mode and lost mode set
        for later; each is stated as direct-radio only, 19 and 21 never
        together, and the firmware gate is named."""
        text = " ".join(ln.strip() for ln in proto_ledger())
        for name in ("LOST_MODE:", "FIND_MODE:", "LOST_MODE_LATER:"):
            seg = text.split(name, 1)[1].split("bit  ", 1)[0]   # up to the next ledger line
            self.assertIn("Direct-radio reports only", seg, name)
        self.assertIn("never LoRaWAN", text.split("LOST_MODE:", 1)[1])
        self.assertIn("Never with bit 19", text)
        self.assertIn("LOST_FLAGS_MIN_FW_BUILD", text)
        self.assertEqual(len(deployment_error_flags(1 << 20)), ERROR_FLAGS_BUDGET + 1)
        self.assertEqual(len(deployment_error_flags(1 << 21)), ERROR_FLAGS_BUDGET + 2)

    def test_budget_is_stated_where_the_uplink_budget_is(self):
        self.assertIn("errorFlags %d" % ERROR_FLAGS_BUDGET, read("reference/GPS_BLOCK_V1.md"))

    def test_bit_13_is_the_last_that_fits(self):
        """Bits up to 13 keep the word at 2 varint bytes; bit 14 needs a
        third and would grow every flagged uplink past the budget."""
        self.assertLessEqual(len(deployment_error_flags((1 << 14) - 1)), ERROR_FLAGS_BUDGET)
        self.assertGreater(len(deployment_error_flags(1 << 14)), ERROR_FLAGS_BUDGET)


if __name__ == "__main__":
    unittest.main()
