"""Reference implementation of the CollarID contracts (contracts/collarid_contracts.json).

The vectors (test_vectors/contracts_v1.json) are made from this file by
make_vectors.py, and every repo that implements one of these contracts runs
its own code over the same vectors. This file is the arbiter: when two
implementations disagree, the one that disagrees with this is wrong, or this
is, and then the vectors change first.

Standard library only. Ported from the implementations in use on 2026-10-16:
the website's js/u5-ota.js and js/wb-ota.js, the flash station's
ble_update.py, the radio firmware's custom_stm.c, the server's decoder.py.
"""

import json
import os
import re
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_PATH = os.path.join(HERE, "collarid_contracts.json")


def load_spec(path=SPEC_PATH):
    with open(path) as fh:
        return json.load(fh)


def _load_spec_or_generated():
    """The spec beside this file; a repo that vendors this file without the
    spec but with the generated Python module (collarid_contracts.py) reads
    that instead: the same data."""
    try:
        return load_spec()
    except FileNotFoundError:  # pragma: no cover - vendored copies only
        from collarid_contracts import CONTRACTS
        return CONTRACTS


SPEC = _load_spec_or_generated()
DFU = SPEC["dfu"]
CAPS = SPEC["caps"]


# ── CRC-32 (reflected 0xEDB88320, init and final 0xFFFFFFFF) ──────────────
def crc32(data):
    return zlib.crc32(bytes(data)) & 0xFFFFFFFF


# ── protobuf: the two fields the Bluetooth contracts need ─────────────────
def _varint(buf, i):
    val = shift = 0
    while i < len(buf):
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    return val & 0xFFFFFFFF, i


def _enc_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def _skip(buf, i, wire):
    if wire == 0:
        _, i = _varint(buf, i)
    elif wire == 2:
        n, i = _varint(buf, i)
        i += n
    elif wire == 5:
        i += 4
    elif wire == 1:
        i += 8
    else:
        i = len(buf)
    return i


def encode_special_mode(code):
    """BlePacket{ schedule_config_packet (field 2) { special_mode (field 3) = code } }."""
    inner = b"\x18" + _enc_varint(code)
    return b"\x12" + _enc_varint(len(inner)) + inner


def decode_special_mode(data):
    """special_mode out of a BlePacket, or None when absent."""
    data, i = bytes(data), 0
    while i < len(data):
        tag, i = _varint(data, i)
        field, wire = tag >> 3, tag & 7
        if field == 2 and wire == 2:
            length, i = _varint(data, i)
            end = i + length
            while i < end:
                t2, i = _varint(data, i)
                if t2 >> 3 == 3 and t2 & 7 == 0:
                    return _varint(data, i)[0]
                i = _skip(data, i, t2 & 7)
            return None
        i = _skip(data, i, wire)
    return None


def mtu_of_publish(code):
    """The MTU a radio publishes on entering DFU (0x4D54xxxx), or None."""
    if code is None or (code >> 16) != DFU["mtu_publish_tag"]:
        return None
    return code & 0xFFFF


def payload_for_mtu(mtu, cap):
    """Frame payload for a published MTU: one ATT write is MTU-3, a frame adds 11."""
    return max(20, min(cap, mtu - 3 - DFU["frame_overhead"]))


def encode_status_version(version):
    """BlePacket{ system_state_packet (field 3) { firmware_version (field 6) } }."""
    v = version.encode()
    inner = b"\x32" + _enc_varint(len(v)) + v
    return b"\x1a" + _enc_varint(len(inner)) + inner


def parse_status_version(data):
    data, i = bytes(data), 0
    while i < len(data):
        tag, i = _varint(data, i)
        field, wire = tag >> 3, tag & 7
        if field == 3 and wire == 2:
            length, i = _varint(data, i)
            end = i + length
            while i < end:
                t2, i = _varint(data, i)
                if t2 >> 3 == 6 and t2 & 7 == 2:
                    n, i = _varint(data, i)
                    return data[i:i + n].decode("utf-8", "replace")
                i = _skip(data, i, t2 & 7)
            return None
        i = _skip(data, i, wire)
    return None


def build_of_version(version):
    """Collars report 'b<build> <hash>'."""
    m = re.match(SPEC["version_report"]["pattern"], (version or "").strip())
    return int(m.group(1)) if m else None


def build_of_image(image, tag):
    """The single '<tag>:<n>:' stamp in an image (FWBUILD, RADIOBUILD), or None."""
    found = {int(m.group(1)) for m in re.finditer(re.escape(tag).encode() + rb":(\d+):", bytes(image))}
    return found.pop() if len(found) == 1 else None


# ── the capability characteristic ─────────────────────────────────────────
def parse_caps(raw):
    """-> {present, fmt, bits, family, build, kind}.

    raw None: no characteristic, the older radio. Formats 1-2 are the MkII
    Mesh radio (no family byte); format 3 adds the family at byte 4, format
    4 the build (u32 LE) at bytes 5-8."""
    fam_names = {v: k for k, v in CAPS["families"].items()}
    out = {"present": False, "fmt": 0, "bits": 0, "family": None, "build": None, "kind": "older"}
    if raw is None:
        return out
    raw = bytes(raw)
    out["present"] = True
    if len(raw) < 4 or raw[0:2] != CAPS["magic"].encode():
        out["kind"] = "unknown"
        return out
    out["fmt"], out["bits"] = raw[2], raw[3]
    if raw[2] >= CAPS["format_family"]:
        fam = raw[CAPS["family_offset"]] if len(raw) > CAPS["family_offset"] else None
        out["family"] = fam if fam in fam_names else None
    else:
        out["family"] = CAPS["families"]["wb5m"]
    if raw[2] >= CAPS["format_build"] and len(raw) >= CAPS["build_offset"] + 4:
        out["build"] = int.from_bytes(raw[CAPS["build_offset"]:CAPS["build_offset"] + 4], "little")
    out["kind"] = fam_names.get(out["family"], "unknown")
    return out


def caps_bytes(fmt, bits, family=None, build=None):
    """What a radio answers (the radio firmware's side)."""
    b = CAPS["magic"].encode() + bytes([fmt, bits])
    if fmt >= CAPS["format_family"]:
        b += bytes([family])
    if fmt >= CAPS["format_build"]:
        b += (build or 0).to_bytes(4, "little")
    return b


# ── the main chip's update stream (relayed by the radio) ──────────────────
def u5_stream(image, git_hash=""):
    """32-byte 'U5FW' header + image (js/u5-ota.js buildStream)."""
    h = bytearray(DFU["u5_header_len"])
    h[0:4] = DFU["u5_magic"].encode()
    h[4] = DFU["u5_header_version"]
    h[5] = SPEC["dfu"]["targets"]["u5"]
    h[8:12] = len(image).to_bytes(4, "little")
    h[12:16] = crc32(image).to_bytes(4, "little")
    gh = (git_hash or "")[:8].encode("ascii", "ignore")
    h[16:16 + len(gh)] = gh
    h[28:32] = crc32(bytes(h[:28])).to_bytes(4, "little")
    return bytes(h) + bytes(image)


def pad_to_batches(image, payload):
    """0xFF so header + image is a whole number of batches (js/u5-ota.js padToBatches)."""
    batch = payload * DFU["batch_frames"]
    pad = (batch - ((DFU["u5_header_len"] + len(image)) % batch)) % batch
    return bytes(image) + b"\xff" * pad


def data_frame(seq, chunk):
    """[0x11][seq u32 LE][len u16 LE][payload][crc32 of everything before]."""
    f = bytes([DFU["frame_data"]]) + seq.to_bytes(4, "little") + len(chunk).to_bytes(2, "little") + bytes(chunk)
    return f + crc32(f).to_bytes(4, "little")


def frames(stream, payload):
    return [data_frame(i, stream[off:off + payload]) for i, off in enumerate(range(0, len(stream), payload))]


def radio_start_frame(target, image):
    """[0x10][target][len u32 LE][image crc u32 LE][crc32 of the first 10 bytes] (js/wb-ota.js)."""
    h = bytes([DFU["frame_start"], target]) + len(image).to_bytes(4, "little") + crc32(image).to_bytes(4, "little")
    return h + crc32(h).to_bytes(4, "little")


# ── ErrorFlags.flag ───────────────────────────────────────────────────────
def error_flag_keys(word):
    """The keys of the bits set in an ErrorFlags.flag word, low bit first.
    A set bit no allocation names comes back as 'bit<n>'."""
    names = {b["bit"]: b["key"] for b in SPEC["error_flags"]["bits"]}
    return [names.get(i, f"bit{i}") for i in range(32) if word >> i & 1]


# ── Low-battery hibernation thresholds (2026-11-12) ───────────────────────
BATT = SPEC["battery_thresholds"]


def _strtol(text):
    """What C strtol(text, &end, 10) reads: leading whitespace, an optional
    sign, then digits. None when it reads nothing (end == text)."""
    if text is None:
        return None
    # ASCII only: C isspace and isdigit (the "C" locale) know no other
    # spaces or digits, so a no-break space or an Arabic-Indic digit reads
    # as nothing there, and must here too.
    # old: m = re.match(r"\s*([+-]?\d+)", str(text))
    m = re.match(r"\s*([+-]?\d+)", str(text), re.ASCII)
    return int(m.group(1)) if m else None


def battery_thresholds_valid(hibernate, resume):
    """The rails: a pair a push, the Bluetooth tunnel or a configurator may
    set. Anything else is refused whole (SCHED_RAIL_BAD_BATTERY_THRESHOLDS)."""
    try:
        h, r = int(hibernate), int(resume)
    except (TypeError, ValueError):
        return False
    if isinstance(hibernate, bool) or isinstance(resume, bool):
        return False
    return (BATT["hibernate_min"] <= h <= BATT["hibernate_max"]
            and BATT["resume_min"] <= r <= BATT["resume_max"]
            and r >= h + BATT["min_gap"])


def battery_thresholds_from_csv(hibernate_text, resume_text):
    """The pair a CONFIG.CSV gives (battery_hibernate_pct, battery_resume_pct
    rows; None = the row is missing). A row that reads as no number is the
    default; each value is held to its range; then resume is raised to
    hibernate + min_gap when below it. Always a valid pair."""
    h = _strtol(hibernate_text)
    r = _strtol(resume_text)
    h = BATT["hibernate_default"] if h is None else min(BATT["hibernate_max"], max(BATT["hibernate_min"], h))
    r = BATT["resume_default"] if r is None else min(BATT["resume_max"], max(BATT["resume_min"], r))
    if r < h + BATT["min_gap"]:
        r = h + BATT["min_gap"]
    return [h, r]



# ── Saving power before hibernation (2026-11-18) ──────────────────────────
#
# collarID_thread docs/DESIGN_saving_power.md. The band is whole points above
# the hibernate level; 0 = off.

def saving_band_valid(band):
    """The rails: a band a push, the Bluetooth tunnel or a configurator may
    set (rule 14 refuses anything else)."""
    if isinstance(band, bool):
        return False
    try:
        b = int(band)
    except (TypeError, ValueError):
        return False
    if b != band:
        return False
    return BATT["saving_band_min"] <= b <= BATT["saving_band_max"]


def saving_band_from_csv(text):
    """The band a CONFIG.CSV row gives (None = the row is missing): read as
    strtol reads it, a missing or unreadable row is the default, the value is
    held to its range."""
    b = _strtol(text)
    if b is None:
        return BATT["saving_band_default"]
    return min(BATT["saving_band_max"], max(BATT["saving_band_min"], b))


def saving_next(hibernate, band, pct, was_saving):
    """Whether the collar saves power after a battery reading of pct percent.
    It starts at or below hibernate + band and keeps on until the reading is
    above hibernate + band + saving_exit_gap. band 0 = off. At or below the
    hibernate level it always saves (only reached while a Spotter holds the
    collar awake; hibernate_now), whatever the band."""
    if pct <= hibernate:
        return True
    if band <= 0:
        return False
    enter = hibernate + band
    if was_saving:
        return pct <= enter + BATT["saving_exit_gap"]
    return pct <= enter


def hibernate_now(pct, hibernate, spotter_held):
    """Whether a battery reading of pct percent sends the collar to its
    low-battery sleep: at or below the hibernate level, or, while a Spotter
    holds it, only at or below spotter_floor_pct."""
    if spotter_held:
        return pct <= BATT["spotter_floor_pct"]
    return pct <= hibernate


def spotter_held(session_open, find_mode, since_contact_s):
    """A Spotter holds the collar awake while a session is open, find mode
    runs, or the Spotter last reached it under spotter_hold_s seconds ago
    (since_contact_s None = never)."""
    if session_open or find_mode:
        return True
    return since_contact_s is not None and since_contact_s < BATT["spotter_hold_s"]


def saving_gps_refresh_wait_s(failures):
    """How old the last fix (or the last try) must be before a check-in in the
    stage takes a fix: saving_gps_refresh_s, doubled for each failed try in a
    row, at most saving_gps_refresh_max_s."""
    w = BATT["saving_gps_refresh_s"]
    for _ in range(max(0, failures)):
        w *= 2
        if w >= BATT["saving_gps_refresh_max_s"]:
            return BATT["saving_gps_refresh_max_s"]
    return min(w, BATT["saving_gps_refresh_max_s"])

# ── Satellite reports (2026-12-12) ────────────────────────────────────────
#
# collarID_thread docs/DESIGN_hubble_productization.md section 4: six global
# CONFIG.CSV keys after battery_saving_band_pct. A missing row is its default,
# so a file written before them means reports off. The file alone never makes
# a collar send (it also needs its key and a valid plan, neither in the file).

HUB = SPEC.get("hubble", {})

HUBBLE_KEYS = ("hubble_enabled", "hubble_passes", "hubble_min_elevation_deg",
               "hubble_tries", "hubble_payload_bytes", "hubble_battery_floor_pct")


_C_SPACE = " \t\r\n\f\v"   # what C isspace strips (config_file_parser.cpp trim)


def _word(text):
    # old: return None if text is None else str(text).strip().lower()
    return None if text is None else str(text).strip(_C_SPACE).lower()


def hubble_from_csv(rows):
    """The six settings a CONFIG.CSV gives. rows: {key: text}, a key absent
    or None = the row is missing. Answers {key: value} in HUBBLE_KEYS order,
    every value one a writer may write back: enabled 0/1, passes a word of
    HUB["passes"], payload one of HUB["payload_bytes"], the numbers held to
    their ranges (a floor of 0 stays 0, the default)."""
    rows = rows or {}
    w = _word(rows.get("hubble_enabled"))
    en = 1 if w in ("1", "on", "yes") else 0 if w in ("0", "off", "no") else HUB["enabled_default"]
    w = _word(rows.get("hubble_passes"))
    passes = w if w in HUB["passes"] else HUB["passes_default"]
    e = _strtol(rows.get("hubble_min_elevation_deg"))
    elev = (HUB["min_elevation_default_deg"] if e is None
            else min(HUB["min_elevation_max_deg"], max(HUB["min_elevation_min_deg"], e)))
    t = _strtol(rows.get("hubble_tries"))
    tries = HUB["tries_default"] if t is None else min(HUB["tries_max"], max(0, t))
    b = _strtol(rows.get("hubble_payload_bytes"))
    payload = b if b in HUB["payload_bytes"] else HUB["payload_default_bytes"]
    f = _strtol(rows.get("hubble_battery_floor_pct"))
    floor = (0 if f is None or f <= 0
             else min(HUB["battery_floor_max_pct"], max(HUB["battery_floor_min_pct"], f)))
    return {"hubble_enabled": en, "hubble_passes": passes, "hubble_min_elevation_deg": elev,
            "hubble_tries": tries, "hubble_payload_bytes": payload, "hubble_battery_floor_pct": floor}


def hubble_floor_pct(floor, hibernate, band):
    """The charge below which the collar runs no session: floor (0 = the
    default), held to its range, raised to at least hibernate + band +
    battery_floor_margin_pct so a session never pushes the collar into its
    saving stage or its low-battery sleep."""
    f = HUB["battery_floor_default_pct"] if not floor or floor <= 0 else floor
    f = min(HUB["battery_floor_max_pct"], max(HUB["battery_floor_min_pct"], f))
    return max(f, hibernate + band + HUB["battery_floor_margin_pct"])



# ── Direct-radio regions (2026-11-17) ─────────────────────────────────────
#
# collarID_thread docs/CONTRACT_direct_regions.md. A rule set is a
# DirectRegion value; its bands, the countries that map to it, the devices
# and the constants are SPEC["direct_regions"]. Every function takes a rule
# set as its id (1..15), its key ("US915") or the rule-set dict itself (the
# vectors' synthetic rule set); 0, None and an unknown id are "no region",
# which passes every check and changes nothing (as before regions existed).
# Integers throughout: kHz, cdBm, cdBi, microseconds, milliseconds, seconds.
# beacon/c/direct_rules.c is the C port; both are held to the vectors.

DR = SPEC.get("direct_regions", {})
DR_CONST = DR.get("constants", {})
DR_REASONS = tuple(DR.get("reasons", ()))          # dr_check's answers, in the order they are judged
DR_BANDWIDTHS = tuple(DR_CONST.get("bandwidths_khz", ()))
DR_SLOTS = DR_CONST.get("buckets", 60) + 1         # 60 whole minutes + the current one


def dr_rule_set(rs):
    """The rule set for an id, a key or a rule-set dict; None = no region."""
    if rs is None or isinstance(rs, bool):
        return None
    if isinstance(rs, dict):
        return rs
    for r in DR["rule_sets"]:
        if (isinstance(rs, str) and r["key"] == rs) or (isinstance(rs, int) and r["id"] == rs):
            return r
    return None


def dr_device(dev="generic"):
    """A device: one of the spec's named profiles (collar_wio, collar_mk3,
    spotter, generic) or a dict {gain_cdbi, min_dbm, max_dbm[, below_floor]}."""
    if dev is None:
        dev = "generic"
    return dev if isinstance(dev, dict) else DR["devices"][dev]


def dr_below_floor(device="generic"):
    """What a device does in a band whose cap is below its minimum: "unusable"
    (it does not send there) or "send_at_floor" (it sends at its minimum: Mk
    III, Patrick 2026-11-17). A profile without the field is "unusable"."""
    return dr_device(device).get("below_floor") or "unusable"


def dr_half_khz(bw_khz):
    """Half a channel, rounded up to the kHz: 63, 125, 250."""
    return (bw_khz + 1) // 2


def _dr_band(r, band):
    if r is None or not isinstance(band, int) or band < 0 or band >= len(r["bands"]):
        return None
    return r["bands"][band]


def _dr_holds(b, freq_khz, bw_khz):
    h = dr_half_khz(bw_khz)
    return b["lo_khz"] + h <= freq_khz <= b["hi_khz"] - h


def _dr_on_grid(b, freq_khz):
    if b["grid_step_khz"] is None:
        return True
    return (freq_khz - b["grid_base_khz"]) % b["grid_step_khz"] == 0   # mathematical modulo


def dr_band_of(rs, freq_khz, bw_khz):
    """The first band (table order) that holds the whole channel; -1 = none.
    The bandwidth is not judged: an air account counts a send in the band it
    lies in (a LoRaWAN uplink too) whatever the band allows."""
    r = dr_rule_set(rs)
    if r is None:
        return -1
    for i, b in enumerate(r["bands"]):
        if _dr_holds(b, freq_khz, bw_khz):
            return i
    return -1


def dr_power_allowed(rs, band, device="generic"):
    """The rule's own figure for a device's antenna, whole dBm: min(band
    conducted, floor((band e.i.r.p. - antenna gain) / 100)), without the
    device's max and min (a page says "the most allowed here is +15 dBm").
    No rule set or no band: the device's max, as dr_power_cap."""
    d = dr_device(device)
    b = _dr_band(dr_rule_set(rs), band)
    if b is None:
        return d["max_dbm"]
    return min(b["conducted_dbm"], (b["eirp_cdbm"] - d["gain_cdbi"]) // 100)


def dr_power_cap(rs, band, device="generic"):
    """(cap_dbm, usable): what the device sends at most in a band.
    min(dr_power_allowed, device max); when that is below the device's
    minimum, the profile's below_floor decides: "send_at_floor" (Mk III,
    2026-11-17) gives (device min, True), it sends at its floor; "unusable"
    gives (the cap, False), it does not send there. No rule set or no band:
    (device max, True)."""
    d = dr_device(device)
    b = _dr_band(dr_rule_set(rs), band)
    if b is None:
        return d["max_dbm"], True
    cap = min(dr_power_allowed(rs, band, d), d["max_dbm"])
    if cap >= d["min_dbm"]:
        return cap, True
    if dr_below_floor(d) == "send_at_floor":
        return d["min_dbm"], True
    return cap, False      # old (until 2026-11-17 evening): every device; now only an "unusable" profile


def dr_toa_us(sf, bw_khz, n, preamble=None):
    """Time on air of an n-byte frame in microseconds: coding rate 4/5,
    explicit header, CRC on, low data rate optimisation when the symbol is
    longer than 16 ms, preamble 8 unless given. beacon/c/wake_frame.c
    wake_toa_us, bit for bit. 0 outside SF7..12 / 125, 250, 500 kHz /
    0..255 bytes / preamble 0..1024."""
    if preamble is None:
        preamble = DR_CONST["preamble_symbols"]
    if not (7 <= sf <= 12 and bw_khz in (125, 250, 500) and 0 <= n <= 255 and 0 <= preamble <= 1024):
        return 0
    ts = (1 << sf) * 1000 // bw_khz
    num, den = 8 * n - 4 * sf + 44, 4 * (sf - (2 if ts > 16000 else 0))
    payload_symbols = (-(-num // den)) * 5 if num > 0 else 0
    return (4 * preamble + 17 + 32 + 4 * payload_symbols) * (ts // 4)


def dr_frame_fits(sf, bw_khz, n, max_send_ms):
    """An n-byte frame is shorter than a send limit (0 = no limit). A
    setting with no time on air (outside SF7..12 / 125, 250, 500 kHz) never
    fits a limit."""
    if not max_send_ms:
        return True
    toa = dr_toa_us(sf, bw_khz, n)
    return toa != 0 and toa < max_send_ms * 1000


def dr_max_len(sf, bw_khz, max_send_ms):
    """The longest payload (0..255) shorter than max_send_ms on air; 255 when
    there is no limit (0); -1 when nothing fits or the setting is not one."""
    if dr_toa_us(sf, bw_khz, 0) == 0:
        return -1
    best = -1
    for n in range(256):
        if not dr_frame_fits(sf, bw_khz, n, max_send_ms):
            break
        best = n
    return best


def dr_lbt(rs, band):
    """(threshold dBm, listen ms) of a band's listen-before-talk, or None."""
    b = _dr_band(dr_rule_set(rs), band)
    return None if b is None or not b["lbt_ms"] else (b["lbt_dbm"], b["lbt_ms"])


def dr_send_limit(rs, band):
    """(max send ms, pause ms) of a band, or None when it has no limit."""
    b = _dr_band(dr_rule_set(rs), band)
    return None if b is None or not b["max_send_ms"] else (b["max_send_ms"], b["pause_ms"])


def dr_band_max_len(rs, band, sf, bw_khz):
    b = _dr_band(dr_rule_set(rs), band)
    return dr_max_len(sf, bw_khz, b["max_send_ms"] if b else 0)


def dr_check(rs, sf, bw_khz, freq_khz, device="generic"):
    """A NEW setting (contract section 4): "OK" or the reason it is refused.
    Each band is judged in this order: it holds the whole channel, allows
    the bandwidth, has the centre on its grid, is usable by the device, and a
    64-byte frame at (sf, bw) is shorter than its send limit. The answer is
    "OK" when one band passes all five, else the reason of the band that got
    furthest (NO_BAND < BANDWIDTH < GRID < POWER_FLOOR < FRAME_TIME). Power
    is never a reason: a send above the cap goes out at the cap. POWER_FLOOR
    comes only from a profile whose below_floor is "unusable" (a Mk III sends
    at its floor since 2026-11-17)."""
    r = dr_rule_set(rs)
    if r is None:
        return DR_REASONS[0]
    d = dr_device(device)
    best = 1
    for i, b in enumerate(r["bands"]):
        if not _dr_holds(b, freq_khz, bw_khz):
            stage = 1
        elif bw_khz not in b["bw_khz"]:
            stage = 2
        elif not _dr_on_grid(b, freq_khz):
            stage = 3
        elif not dr_power_cap(r, i, d)[1]:
            stage = 4
        elif not dr_frame_fits(sf, bw_khz, DR_CONST["base_frame_bytes"], b["max_send_ms"]):
            stage = 5
        else:
            return DR_REASONS[0]
        best = max(best, stage)
    return DR_REASONS[best]


def _dr_bw_index(bw_khz):
    """125 -> 0, 250 -> 1, 500 -> 2; a bandwidth that is not one of them is
    read as the next of them up (62.5 kHz as 125, as the US rule's '125, or
    anything narrower'), at most 500."""
    for i, b in enumerate(DR_BANDWIDTHS):
        if bw_khz <= b:
            return i
    return len(DR_BANDWIDTHS) - 1


def _dr_nearest_on(base, step, a, b, f):
    """The point base + k x step in [a, b] nearest f, ties to the lower; None if none."""
    g0 = base + (-((base - a) // step)) * step          # the first point >= a
    g1 = base + ((b - base) // step) * step              # the last point <= b
    if g0 > g1:
        return None
    if f <= g0:
        return g0
    if f >= g1:
        return g1
    lower = base + ((f - base) // step) * step
    upper = lower if lower == f else lower + step
    return lower if f - lower <= upper - f else upper


def _dr_nearest_centre(b, bw_khz, freq_khz):
    h = dr_half_khz(bw_khz)
    lo, hi = b["lo_khz"] + h, b["hi_khz"] - h
    if lo > hi:
        return None
    if b["grid_step_khz"] is not None:
        return _dr_nearest_on(b["grid_base_khz"], b["grid_step_khz"], lo, hi, freq_khz)
    if freq_khz % 1000 == 0:
        whole = _dr_nearest_on(0, 1000, lo, hi, freq_khz)
        if whole is not None:
            return whole
    return min(max(freq_khz, lo), hi)


def dr_default_channel(rs):
    """(sf, bw_khz, freq_khz) of a rule set's default channel; with no region, today's (US) default."""
    r = dr_rule_set(rs)
    d = r["default"] if r else DR["no_region_default"]
    return d["sf"], d["bw_khz"], d["freq_khz"]


def dr_convert(rs, sf, bw_khz, freq_khz):
    """A SAVED setting (contract section 5): (sf', bw', freq', how), how =
    "kept" (it passes the check with the generic device), "moved" (onto the
    nearest legal channel of a band holding the frequency) or "default" (no
    band holds the frequency, or none has a legal centre for the bandwidth:
    the rule set's default channel). Independent of the device. Coding rate
    and sync word never change."""
    r = dr_rule_set(rs)
    if r is None or dr_check(r, sf, bw_khz, freq_khz, "generic") == DR_REASONS[0]:
        return sf, bw_khz, freq_khz, "kept"
    bi = _dr_bw_index(bw_khz)
    best = None
    for i, b in enumerate(r["bands"]):
        if not b["lo_khz"] <= freq_khz <= b["hi_khz"]:
            continue
        allowed = sorted(b["bw_khz"])
        if DR_BANDWIDTHS[bi] in allowed:
            nb = DR_BANDWIDTHS[bi]
        else:
            wider = [x for x in allowed if x > DR_BANDWIDTHS[bi]]
            nb = min(wider) if wider else max(x for x in allowed if x < DR_BANDWIDTHS[bi])
        nsf = min(max(sf + _dr_bw_index(nb) - bi, DR_CONST["sf_min"]), DR_CONST["sf_max"])
        nf = _dr_nearest_centre(b, nb, freq_khz)
        if nf is None:
            continue
        key = (abs(nf - freq_khz), -b["eirp_cdbm"], b["lo_khz"])
        if best is None or key < best[0]:
            best = (key, i, nsf, nb, nf)
    if best is None:
        dsf, dbw, df = dr_default_channel(r)
        return dsf, dbw, df, "default"
    _, i, nsf, nb, nf = best
    limit = r["bands"][i]["max_send_ms"]
    while nsf > DR_CONST["sf_min"] and not dr_frame_fits(nsf, nb, DR_CONST["base_frame_bytes"], limit):
        nsf -= 1
    return nsf, nb, nf, "moved"


def dr_air_limit_ms(rs, band, cls="normal"):
    """The most a class may have used in the hour: the whole budget for
    "beacon" (lost-mode and find-mode beacons), 75 % of it (rounded down)
    for "normal" (everything else). 0 = the band has no budget."""
    b = _dr_band(dr_rule_set(rs), band)
    if b is None or not b["budget_ms_per_h"]:
        return 0
    budget = b["budget_ms_per_h"]
    return budget if cls == "beacon" else budget * DR_CONST["normal_share_pct"] // 100


class DrAirAccount:
    """The sliding one-hour air account of one device in the bands of one
    rule set (contract section 8): per band, the ms sent in each of the last
    60 whole minutes and in the current one (so it covers up to 61 minutes:
    conservative, never generous). Kept in RAM; empty at start. now_s is
    whole seconds on a clock that does not go back (uptime); a minute is
    now_s // 60. Record a send after it ends, with now_s = its end. Bands
    without a budget are not tracked (used 0, wait 0)."""

    def __init__(self, rs):
        self.r = dr_rule_set(rs)
        n = len(self.r["bands"]) if self.r else 0
        self.minute = None                      # the newest minute held
        self.ms = [[0] * DR_SLOTS for _ in range(n)]

    def _tracked(self, band):
        b = _dr_band(self.r, band)
        return b is not None and b["budget_ms_per_h"] > 0

    def record(self, band, now_s, ms):
        if not self._tracked(band):
            return
        m = now_s // 60
        if self.minute is None:
            self.minute = m
        elif m > self.minute:
            for k in range(1, min(m - self.minute, DR_SLOTS) + 1):
                for row in self.ms:
                    row[(self.minute + k) % DR_SLOTS] = 0
            self.minute = m
        # a clock that went back records into the newest minute
        self.ms[band][self.minute % DR_SLOTS] += ms

    def _window(self, now_s):
        """(first, last) minute of the window ending at now_s: the current
        minute (or the newest held, when the clock went back) and the 60
        before it; data is held up to self.minute."""
        eff = max(now_s // 60, self.minute)
        return max(eff - 60, 0), self.minute

    def used_ms(self, band, now_s):
        if not self._tracked(band) or self.minute is None:
            return 0
        lo, hi = self._window(now_s)
        return sum(self.ms[band][k % DR_SLOTS] for k in range(lo, hi + 1))

    def wait_s(self, band, now_s, ms, cls="normal"):
        """0 when an ms-long send of the class fits now; else the whole
        seconds until enough of the oldest minutes leave the window (a
        minute k leaves at (k + 61) x 60 s); None ("never") when the send
        alone is over the class limit."""
        if not self._tracked(band):
            return 0
        limit = dr_air_limit_ms(self.r, band, cls)
        if ms > limit:
            return None
        used = self.used_ms(band, now_s)
        if used + ms <= limit:
            return 0
        excess, released = used + ms - limit, 0
        lo, hi = self._window(now_s)
        for k in range(lo, hi + 1):
            released += self.ms[band][k % DR_SLOTS]
            if released >= excess:
                return (k + DR_SLOTS) * 60 - now_s
        raise AssertionError("unreachable: the send alone fits the limit")


def dr_schedule_need(rs, sf, bw_khz, freq_khz, reports_per_h, report_bytes,
                     lost_per_h=0, lost_bytes=0, find_per_h=0, find_bytes=0):
    """Schedule fit (contract section 8) for the band of the base channel:
    the air needed per hour at (sf, bw) = reports x toa(report) (the normal
    part) + lost-mode beacons x toa + find-mode beacons x toa (the beacon
    part). Counts are whole sends per hour (a send every I seconds is
    ceil(3600 / I)). Refused when the normal part is over 75 % of the budget
    ("normal_over", judged first) or the whole is over it ("total_over");
    "no_budget" (fits) when the band has none, there is no region or the
    channel is in no band. ms values are rounded up; the verdict is taken
    in microseconds."""
    r = dr_rule_set(rs)
    band = dr_band_of(r, freq_khz, bw_khz) if r else -1
    b = _dr_band(r, band)
    budget = b["budget_ms_per_h"] if b else 0
    normal_limit = dr_air_limit_ms(r, band, "normal")
    normal_us = reports_per_h * dr_toa_us(sf, bw_khz, report_bytes)
    beacon_us = lost_per_h * dr_toa_us(sf, bw_khz, lost_bytes) + find_per_h * dr_toa_us(sf, bw_khz, find_bytes)
    need_us = normal_us + beacon_us
    if budget == 0:
        fits, reason = True, "no_budget"
    elif normal_us > normal_limit * 1000:
        fits, reason = False, "normal_over"
    elif need_us > budget * 1000:
        fits, reason = False, "total_over"
    else:
        fits, reason = True, "fits"
    up = lambda us: -(-us // 1000)  # noqa: E731
    return {"band": band, "budget_ms": budget, "normal_limit_ms": normal_limit, "need_ms": up(need_us),
            "normal_ms": up(normal_us), "beacon_ms": up(beacon_us), "fits": fits, "reason": reason}


def dr_region_resolve(setting, lorawan_region=None, freq_khz=0):
    """The rule set a device runs (contract section 9): a setting of 1..15 is
    that rule set; 0 (AUTO) takes the LoRaWAN region when LoRaWAN is
    configured (lorawan_region, a ble.proto RadioRegion value; None = not
    configured: 0 -> 1, 1 -> 3, 2 -> 2, others none), else the direct radio's
    frequency (863000..870000 kHz EU868, 902000..928000 kHz US915); anything
    else, a setting above 15 included, is 0 (none)."""
    if 1 <= setting <= DR_CONST["region_max"]:
        return setting
    if setting != 0:
        return 0
    if lorawan_region is not None:
        return dict(DR["auto"]["lorawan"]).get(lorawan_region, 0)
    for lo, hi, region in DR["auto"]["frequency_khz"]:
        if lo <= freq_khz <= hi:
            return region
    return 0


def dr_wake_channel(rs, long_range=False):
    """A rule set's wake channel: {freq_hz, bw_khz, sf, max_dbm}, max_dbm the
    cap of its band for the generic device (a device uses dr_power_cap with
    its own profile); None for no region."""
    r = dr_rule_set(rs)
    if r is None:
        return None
    w = r["wake"]
    cap, _ = dr_power_cap(r, dr_band_of(r, w["freq_hz"] // 1000, w["bw_khz"]), "generic")
    return {"freq_hz": w["freq_hz"], "bw_khz": w["bw_khz"], "sf": w["sf_long"] if long_range else w["sf"],
            "max_dbm": cap}


def dr_freq_to_fields(freq_khz):
    """(frequency, frequency_khz) to write (LoRaConfig 6/10, RadioSettings
    6/14, CONFIG.CSV lora_frequency / lora_frequency_khz): a whole MHz is
    (MHz, 0); anything else is (the nearest MHz, a half up; the kHz)."""
    return (freq_khz + 500) // 1000, (0 if freq_khz % 1000 == 0 else freq_khz)


def dr_freq_from_fields(frequency_mhz, frequency_khz=0):
    """The frequency in kHz a reader takes: frequency_khz when it is not 0,
    else the whole MHz."""
    return frequency_khz if frequency_khz else frequency_mhz * 1000


def dr_country(iso):
    for c in DR["countries"]:
        if c["iso"] == iso:
            return c
    return None


def dr_countries_by_name():
    """The list a website or app shows: sorted by English name."""
    return sorted(DR["countries"], key=lambda c: c["name"])


# The US rule of CONTRACT_us_500khz.md, now one row of the table (US915).
def us500_allowed(sf, bw_khz, freq_mhz):
    return dr_check(1, sf, bw_khz, freq_mhz * 1000, "generic") == DR_REASONS[0]


def to_us500(sf, bw_khz, freq_mhz):
    """CONTRACT_us_500khz.md section 3, through dr_convert: (sf', 500, MHz')."""
    s, b, f, _ = dr_convert(1, sf, bw_khz, freq_mhz * 1000)
    return s, b, f // 1000


# ---------------------------------------------------------------------------
# Schedule zone (2026-11-23): a schedule's hours, weekdays and dates judged in
# a local time that follows a clock-change rule (spec "schedule_zone"). Integer
# arithmetic only, so the C, JavaScript and TypeScript ports are line for line.

ZONE = SPEC.get("schedule_zone", {"std_qh_min": -48, "std_qh_max": 56, "rules": []})
QH_S = 900


def zone_rule(dst):
    """The rule of id `dst`, or None (0 and any id not listed)."""
    for r in ZONE["rules"]:
        if r["id"] == dst and dst != 0:
            return r
    return None


def zone_valid(std_qh, dst):
    """What the rails accept: the offset in range and a listed rule (0 = none)."""
    return (ZONE["std_qh_min"] <= std_qh <= ZONE["std_qh_max"]
            and (dst == 0 or zone_rule(dst) is not None))


def zone_from_csv(std_text, dst_text):
    """CONFIG.CSV rows read as strtol reads them; a missing or unreadable row is
    0; the offset is held to its range; a rule not listed reads as 0."""
    std = _strtol(std_text)
    dst = _strtol(dst_text)
    std = 0 if std is None else std
    dst = 0 if dst is None else dst
    std = max(ZONE["std_qh_min"], min(ZONE["std_qh_max"], std))
    if dst != 0 and zone_rule(dst) is None:
        dst = 0
    return std, dst


def _days_from_civil(y, m, d):
    """Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant)."""
    y -= m <= 2
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _civil_year(days):
    """The year of a day number (the inverse of _days_from_civil, year only)."""
    z = days + 719468
    era = (z if z >= 0 else z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    m = mp + 3 if mp < 10 else mp - 9
    return yoe + era * 400 + (1 if m <= 2 else 0)


def _rule_day(year, month, week, weekday):
    """Day number of the `week`-th `weekday` (0 = Sunday) of the month; week 5 = the last."""
    if week >= 5:
        nm_y, nm_m = (year + 1, 1) if month == 12 else (year, month + 1)
        last = _days_from_civil(nm_y, nm_m, 1) - 1
        wd = (last + 4) % 7          # 1970-01-01 was a Thursday (4)
        return last - ((wd - weekday) % 7)
    first = _days_from_civil(year, month, 1)
    wd = (first + 4) % 7
    return first + ((weekday - wd) % 7) + 7 * (week - 1)


def zone_edge_utc(year, edge, std_qh):
    """The UTC epoch of a rule edge ({month, week, weekday, minute, basis}) in `year`."""
    t = _rule_day(year, edge["month"], edge["week"], edge["weekday"]) * 86400 + edge["minute"] * 60
    return t - std_qh * QH_S if edge["basis"] == "local_std" else t


def zone_summer(utc, std_qh, dst):
    """True while the rule's summer time runs at `utc`."""
    r = zone_rule(dst)
    if r is None:
        return False
    year = _civil_year((utc + std_qh * QH_S) // 86400)
    s = zone_edge_utc(year, r["start"], std_qh)
    e = zone_edge_utc(year, r["end"], std_qh)
    return s <= utc < e if s < e else (utc >= s or utc < e)


def zone_offset_qh(utc, std_qh, dst):
    """Local time minus UTC at `utc`, quarter hours."""
    r = zone_rule(dst)
    return std_qh + (r["save_qh"] if r is not None and zone_summer(utc, std_qh, dst) else 0)


def zone_local_epoch(utc, std_qh, dst):
    """The epoch a schedule is judged on: its hour (// 3600 % 24), its day
    number (// 86400) and its weekday ((day + 3) % 7, 0 = Monday)."""
    return utc + zone_offset_qh(utc, std_qh, dst) * QH_S


def zone_next_change_utc(utc, std_qh, dst):
    """The first clock change after `utc` (UTC epoch), or None for no rule."""
    r = zone_rule(dst)
    if r is None:
        return None
    year = _civil_year((utc + std_qh * QH_S) // 86400)
    edges = sorted(zone_edge_utc(y, r[k], std_qh) for y in (year, year + 1) for k in ("start", "end"))
    for t in edges:
        if t > utc:
            return t
    return None  # pragma: no cover - two years always hold a later edge


# ── Time blocks: overlap as drawn, dates every year, names (2026-11-28) ────
# collarID_thread docs/DESIGN_schedule_names_yearly.md. A block is a dict in
# ble.proto's field names: {"window": {"start_hour", "end_hour", "day_mask",
# "start_day", "end_day", "yearly"}, "gps": {...}, "lorawan_enabled": ...};
# a missing field is 0. The functions that judge a window take a block or a
# bare window. Integer arithmetic only, as the zone rules above.

SCHED = SPEC.get("schedule_blocks", {"max_blocks": 5, "clock_valid_epoch": 1767225600,
                                     "writer_version": {"calendar": 1, "lora_wake": 2, "zone": 3, "yearly": 4},
                                     "yearly_max_span_days": 366})
NAMES = SPEC.get("schedule_names", {"format": 1, "schedule_max": 30, "block_max": 18, "blocks": 5,
                                    "record_max": 131})


def _win(b):
    w = b.get("window", b)
    return {k: int(w.get(k, 0) or 0) for k in ("start_hour", "end_hour", "day_mask", "start_day", "end_day", "yearly")}


def sched_hour_bits(start_hour, end_hour):
    """24 bits, bit h set when the window covers hour h. end_hour is included;
    start above end wraps midnight; 24 and above read as 0 (start) / 23 (end)."""
    start = 0 if start_hour >= 24 else start_hour
    end = 23 if end_hour >= 24 else end_hour
    hours = list(range(start, 24)) + list(range(0, end + 1)) if start > end else range(start, end + 1)
    bits = 0
    for h in hours:
        bits |= 1 << h
    return bits


def sched_day_bits(day_mask):
    """7 bits, bit 0 = Monday; 0 (and stray high bits alone) is every day."""
    return (day_mask & 0x7F) or 0x7F


def sched_month_day(day):
    """(month, day of the month) of a day number (days since 1970-01-01)."""
    z = day + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    return (mp + 3 if mp < 10 else mp - 9), doy - (153 * mp + 2) // 5 + 1


def sched_yearly(start_day, end_day, yearly):
    """The marker counts only with both dates set."""
    return bool(yearly) and start_day != 0 and end_day != 0


def sched_dates_match(start_day, end_day, yearly, day):
    """Does day number `day` lie in the window's dates? One year's dates:
    start_day <= day < end_day, 0 = no bound. Every year: the same on (month,
    day) pairs, across the new year when the end's pair is the earlier one,
    and the whole year when the two pairs are equal."""
    if sched_yearly(start_day, end_day, yearly):
        s, e, d = sched_month_day(start_day), sched_month_day(end_day), sched_month_day(day)
        if s == e:
            return True
        return s <= d < e if s < e else (d >= s or d < e)
    if start_day and day < start_day:
        return False
    if end_day and day >= end_day:
        return False
    return True


def sched_window_active(block, local, clock_valid=True):
    """Does the window apply at local epoch `local` (zone_local_epoch of the
    UTC time)? Hour, then weekday and date of the day the window started on:
    the hours after midnight of a window that runs past midnight belong to
    the day before. clock_valid False judges the hours alone."""
    w = _win(block)
    hour = local % 86400 // 3600
    if not sched_hour_bits(w["start_hour"], w["end_hour"]) >> hour & 1:
        return False
    if not clock_valid:
        return True
    start = 0 if w["start_hour"] >= 24 else w["start_hour"]
    end = 23 if w["end_hour"] >= 24 else w["end_hour"]
    ref = local
    if start > end and hour <= end:
        ref = local - 86400 if local >= 86400 else 0
    day = ref // 86400
    if not sched_day_bits(w["day_mask"]) >> ((day + 3) % 7) & 1:
        return False
    return sched_dates_match(w["start_day"], w["end_day"], w["yearly"], day)


def sched_active_block(blocks, utc, std_qh=0, dst=0):
    """The block the collar runs at UTC epoch `utc`: the FIRST whose window
    applies, so where two blocks share an hour the earlier one has it. -1 =
    none (the collar sleeps to the next hour a block applies). Before
    clock_valid_epoch the weekdays and dates are ignored."""
    local = zone_local_epoch(utc, std_qh, dst)
    valid = utc >= SCHED["clock_valid_epoch"]
    for i, b in enumerate(blocks[:SCHED["max_blocks"]]):
        if sched_window_active(b, local, valid):
            return i
    return -1


_LEAP_YEAR_DAY0 = 10957     # 2000-01-01: 366 days that hold every (month, day)


def sched_calendar_covers(j, i):
    """Rail 11's question: does block j apply on every weekday and date block
    i can? True only when it is certain, so a schedule that can run is never
    refused: a block with one year's dates never covers one that repeats every
    year (unless it has no dates at all)."""
    a, b = _win(j), _win(i)
    if sched_day_bits(b["day_mask"]) & ~sched_day_bits(a["day_mask"]):
        return False
    jy = sched_yearly(a["start_day"], a["end_day"], a["yearly"])
    iy = sched_yearly(b["start_day"], b["end_day"], b["yearly"])
    if not jy and not a["start_day"] and not a["end_day"]:
        return True                                   # j has no dates
    if jy and sched_month_day(a["start_day"]) == sched_month_day(a["end_day"]):
        return True                                   # j is the whole year, every year
    if iy:
        if not jy:
            return False
        return all(sched_dates_match(a["start_day"], a["end_day"], 1, d)
                   for d in range(_LEAP_YEAR_DAY0, _LEAP_YEAR_DAY0 + 366)
                   if sched_dates_match(b["start_day"], b["end_day"], 1, d))
    if jy:
        if not b["start_day"] or not b["end_day"] or b["end_day"] - b["start_day"] > 366:
            return False
        return all(sched_dates_match(a["start_day"], a["end_day"], 1, d)
                   for d in range(b["start_day"], b["end_day"]))
    if a["start_day"] and (not b["start_day"] or b["start_day"] < a["start_day"]):
        return False
    if a["end_day"] and (not b["end_day"] or b["end_day"] > a["end_day"]):
        return False
    return True


def sched_hour_parts(start_hour, end_hour):
    """(head, tail) of sched_hour_bits: the hours on the day the window
    starts, and, for a window that runs past midnight, the hours after
    midnight, which belong to the day before."""
    start = 0 if start_hour >= 24 else start_hour
    end = 23 if end_hour >= 24 else end_hour
    bits = sched_hour_bits(start_hour, end_hour)
    if start > end:
        tail = (1 << (end + 1)) - 1
        return bits & ~tail, tail
    return bits, 0


def sched_always(block):
    """A window with no weekday and no date limit (or the whole year, every year)."""
    w = _win(block)
    if sched_day_bits(w["day_mask"]) != 0x7F:
        return False
    if sched_yearly(w["start_day"], w["end_day"], w["yearly"]):
        return sched_month_day(w["start_day"]) == sched_month_day(w["end_day"])
    return not w["start_day"] and not w["end_day"]


def sched_starved(blocks):
    """Rail 11 (SCHED_RAIL_SLOT_STARVED): True when a block can never run,
    every one of its hours taken by earlier blocks that cover its weekdays
    and dates. Overlap itself is not refused. The hours after midnight of a
    block that runs past midnight fall on the NEXT day, so an earlier block
    takes them only with its own hours after midnight (the same starting
    day), or when it has no weekday or date limit at all; likewise a block's
    hours before midnight are taken by an earlier block's hours after
    midnight only when that block has no limit."""
    bl = blocks[:SCHED["max_blocks"]]
    for i in range(1, len(bl)):
        w = _win(bl[i])
        head, tail = sched_hour_parts(w["start_hour"], w["end_hour"])
        for j in range(i):
            x = _win(bl[j])
            jh, jt = sched_hour_parts(x["start_hour"], x["end_hour"])
            if sched_calendar_covers(bl[j], bl[i]):
                head &= ~jh
                tail &= ~jt
            if sched_always(bl[j]):
                head &= ~jt
                tail &= ~jh
        if head == 0 and tail == 0:
            return True
    return False


def sched_overlap(blocks):
    """The retired rail 6: True when two blocks with the same weekdays, dates
    and yearly marker share an hour. Firmware before SCHED_OVERLAP_MIN_FW_BUILD
    refuses a config transaction (remote push, Bluetooth tunnel) for which
    this is True; a writer cuts the later block's hours for such a collar."""
    bl = [_win(b) for b in blocks[:SCHED["max_blocks"]]]
    for i in range(len(bl)):
        for j in range(i + 1, len(bl)):
            a, b = bl[i], bl[j]
            if (sched_hour_bits(a["start_hour"], a["end_hour"]) & sched_hour_bits(b["start_hour"], b["end_hour"])
                    and sched_day_bits(a["day_mask"]) == sched_day_bits(b["day_mask"])
                    and (a["start_day"], a["end_day"], bool(a["yearly"])) == (b["start_day"], b["end_day"], bool(b["yearly"]))):
                return True
    return False


def sched_writer_version_needed(blocks, std_qh=0, dst=0):
    """The writer_version a collar holding this schedule asks of a
    whole-packet Bluetooth writer (0 = any writer is taken)."""
    V = SCHED["writer_version"]
    ws = [_win(b) for b in blocks[:SCHED["max_blocks"]]]
    if any(sched_yearly(w["start_day"], w["end_day"], w["yearly"]) for w in ws):
        return V["yearly"]
    if std_qh != 0 or dst != 0:
        return V["zone"]
    if any(int(b.get("lora_wake_interval_s", 0) or 0) > 0 for b in blocks[:SCHED["max_blocks"]]):
        return V["lora_wake"]
    if any((w["day_mask"] & 0x7F) or w["start_day"] or w["end_day"] for w in ws):
        return V["calendar"]
    return 0


# The messages of a block, (field number, name[, message]) in field order:
# every scalar is a varint (uint32, bool, enum).
_PB_BLOCK = {
    "TimeWindow": ((1, "start_hour"), (2, "end_hour"), (3, "day_mask"), (4, "start_day"), (5, "end_day"),
                   (6, "yearly")),
    "SamplingConfig": ((1, "enabled"), (2, "sample_interval_min")),
    "GPSConfig": ((1, "enabled"), (2, "sample_interval_min"), (3, "accuracy"), (4, "dynamic_sampling_mode"),
                  (5, "medium_motion_vedba_threshold_x100"), (6, "medium_motion_gps_interval_min"),
                  (7, "high_motion_vedba_threshold_x100"), (8, "high_motion_gps_interval_min"),
                  (9, "lorawan_tx_on_gps_fix"), (10, "lora_tx_on_gps_fix")),
    "MicrophoneConfig": ((1, "enabled"), (2, "continuous_mode"), (3, "sample_length_min"),
                         (4, "sample_window_min"), (5, "sample_rate"), (6, "bit_depth"), (7, "sensitivity"),
                         (8, "codec"), (9, "lsb_drop")),
    "AccelerometerConfig": ((1, "enabled"), (2, "sample_rate"), (3, "sensitivity")),
    "MagnetometerConfig": ((1, "enabled"), (2, "sample_interval_s"), (3, "sample_rate_hz")),
    "ScheduleConfig": ((1, "window", "TimeWindow"), (2, "light", "SamplingConfig"),
                       (3, "environmental", "SamplingConfig"), (4, "particulate", "SamplingConfig"),
                       (5, "gps", "GPSConfig"), (6, "microphone", "MicrophoneConfig"),
                       (7, "accelerometer", "AccelerometerConfig"), (8, "lorawan_enabled"),
                       (9, "lorawan_send_interval_min"), (10, "lora_enabled"), (11, "lora_send_interval_min"),
                       (12, "magnetometer", "MagnetometerConfig"), (13, "lora_wake_interval_s")),
}


def _pb_message(name, values, as_saved):
    out = bytearray()
    for f in _PB_BLOCK[name]:
        v = values.get(f[1])
        if len(f) == 3:
            # As the collar saves a block: the window always there (empty when
            # all 0), a sensor's settings only when it is switched on.
            present = (f[1] == "window" or bool((v or {}).get("enabled"))) if as_saved else v is not None
            if present:
                body = _pb_message(f[2], v or {}, as_saved)
                out += _enc_varint(f[0] << 3 | 2) + _enc_varint(len(body)) + body
        elif v:
            out += _enc_varint(f[0] << 3) + _enc_varint(int(v))
    return bytes(out)


def sched_window_bytes(window):
    """ble.proto TimeWindow: a zero field is not encoded."""
    return _pb_message("TimeWindow", _win(window), False)


def sched_cfg_window_bytes(window, fields=("start_hour", "end_hour", "day_mask", "start_day", "end_day", "yearly")):
    """downlink.proto ConfigTimeWindow with `fields` present: every field is
    optional there, so a present 0 is encoded (an explicit yearly 0 makes the
    dates one year's again) and an absent field leaves the collar's value."""
    w, out = _win(window), bytearray()
    for num, name in _PB_BLOCK["TimeWindow"]:
        if name in fields:
            out += _enc_varint(num << 3) + _enc_varint(w[name])
    return bytes(out)


def sched_block_bytes(block):
    """A block's ScheduleConfig bytes as the collar saves it, the bytes the
    fingerprint is taken over."""
    return _pb_message("ScheduleConfig", block, True)


def sched_fingerprint(block_bytes, std_qh=0, dst=0):
    """CfgEchoPacket.sched_fp: CRC-32 over each kept block's bytes
    (sched_block_bytes), each preceded by its length as two bytes little
    endian, then the zone's two numbers as one byte each. Not engaged, not
    the mortality settings, the fences or the battery levels. The collar
    keeps as many blocks as it counts in use: a block with hours 0 to 0 and
    everything switched off is not counted (its settings file cannot tell
    it from an unused column), so a writer never sends one."""
    buf = b"".join(len(b).to_bytes(2, "little") + b for b in block_bytes)
    return crc32(buf + bytes([std_qh & 0xFF, dst & 0xFF]))


def names_bytes_ok(name, limit):
    """The collar's rule for one name's bytes: within the limit, well-formed
    UTF-8, no character below U+0020, none of U+007F..U+009F, no comma, no
    space at either end. Empty is no name and is fine."""
    if len(name) > limit or name[:1] == b" " or name[-1:] == b" ":
        return False
    try:
        text = name.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F or c == "," for c in text)


def names_cut(name, limit):
    """Bytes cut to the limit on a character boundary, then the spaces a cut
    can leave at the end dropped."""
    if len(name) > limit:
        n = limit
        while n > 0 and name[n] & 0xC0 == 0x80:
            n -= 1
        name = name[:n]
    return name.rstrip(b" ")


def names_clean(text, limit):
    """What a writer does with a name a person typed: the white space at both
    ends dropped, cut to the limit on a character boundary. None when a
    character is not allowed (the writer says so; it does not drop it)."""
    b = names_cut(text.strip(" \t\n\v\f\r").encode("utf-8"), limit)
    return b.decode("utf-8") if names_bytes_ok(b, limit) else None


def names_encode(fp, schedule="", blocks=()):
    """The names record. fp: the fingerprint the names are for (0 in a write =
    the schedule the collar holds now). ValueError for a name that is not allowed."""
    names = [schedule] + (list(blocks) + [""] * NAMES["blocks"])[:NAMES["blocks"]]
    out = bytearray([NAMES["format"]]) + (fp & 0xFFFFFFFF).to_bytes(4, "little")
    for k, text in enumerate(names):
        b = text.encode("utf-8")
        if not names_bytes_ok(b, NAMES["schedule_max"] if k == 0 else NAMES["block_max"]):
            raise ValueError("name %d is not allowed: %r" % (k, text))
        out += bytes([len(b)]) + b
    return bytes(out)


def names_decode(record):
    """{"fp", "schedule", "blocks": [5]} of a names record, or None for
    anything the collar refuses (names_status 4)."""
    if not 5 <= len(record) <= NAMES["record_max"] or record[0] != NAMES["format"]:
        return None
    fp, i, names = int.from_bytes(record[1:5], "little"), 5, []
    for k in range(1 + NAMES["blocks"]):
        if i >= len(record):
            return None
        n = record[i]
        b = record[i + 1:i + 1 + n]
        if len(b) != n or not names_bytes_ok(b, NAMES["schedule_max"] if k == 0 else NAMES["block_max"]):
            return None
        names.append(b.decode("utf-8"))
        i += 1 + n
    if i != len(record):
        return None
    return {"fp": fp, "schedule": names[0], "blocks": names[1:]}


def names_from_csv(rows):
    """The names a CONFIG.CSV gives. rows: {key: the value's bytes as the
    collar's parser hands it over (white space at both ends gone, cut at the
    first comma)}; a key that is missing has no row. A value over its limit
    is cut on a character boundary; one that is then not allowed is no name.
    "fp" is None without a readable schedule_names_for row (eight hex
    digits): the names are then for the schedule of the same file."""
    C = NAMES["csv"]

    def one(key, limit):
        b = names_cut(bytes(rows.get(key, b"")).strip(b" \t\n\v\f\r"), limit)
        return b.decode("utf-8") if names_bytes_ok(b, limit) else ""

    schedule = one(C["schedule"], NAMES["schedule_max"])
    blocks = [one("%s%d" % (C["block_prefix"], k + 1), NAMES["block_max"]) for k in range(NAMES["blocks"])]
    raw = bytes(rows.get(C["for"], b"")).strip(b" \t\n\v\f\r")
    fp = int(raw, 16) if re.fullmatch(rb"[0-9A-Fa-f]{8}", raw) else None
    return {"fp": fp, "schedule": schedule, "blocks": blocks}


def names_to_csv(fp, schedule="", blocks=()):
    """The rows the collar writes, in file order: only the names that are not
    empty, then schedule_names_for; nothing at all when every name is empty.
    A configurator writes the same rows without schedule_names_for."""
    C = NAMES["csv"]
    rows = [(C["schedule"], schedule)] if schedule else []
    rows += [("%s%d" % (C["block_prefix"], k + 1), b) for k, b in enumerate(list(blocks)[:NAMES["blocks"]]) if b]
    if rows and fp is not None:
        rows.append((C["for"], "%08X" % (fp & 0xFFFFFFFF)))
    return rows
