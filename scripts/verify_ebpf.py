"""Check the little-endian Aya map ABI and TC entry point before packaging."""
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import sys


ABI_VERSION = 3
ELF_SHA256 = "31506c8374c4f0ccd146efd967b6c60c4a6772928e3ca1a39a58ae49a4c976d7"
CLASSIFIER = "uarf_tc_fastpath"
HELPERS = {
    "map_lookup_elem": 1, "skb_store_bytes": 9, "l3_csum_replace": 10,
    "l4_csum_replace": 11, "skb_load_bytes": 26,
}
STATS_FIELDS = (
    "packets_seen", "ua_rewritten", "fallback_to_nfq", "non_http", "http_keepalive",
    "http_close_offload", "ttl_rewritten", "ipid_zeroed", "tcp_ts_cleared",
    "tcp_win_rewritten", "quic_blocked", "entered", "ineligible", "handled", "deferred",
    "dropped", "ecn_cleared", "desync_hint", "parse_error", "empty_fast_handled",
    "helper_error", "ipv4", "ipv6",
)
LAYOUT = {
    "classifier": CLASSIFIER, "helpers": HELPERS, "target": "bpfel-unknown-none",
    "key": "u32", "type": "percpu_array",
    "PKT_CONFIG": {"align": 4, "fields": {
        "ttl": [0, "u8"], "ipid_zero": [1, "u8"], "tcp_ts_clear": [2, "u8"],
        "bypass_intranet": [3, "u8"], "tcp_init_window": [4, "u16"], "block_quic": [6, "u8"],
        "desync_reorder": [7, "u8"], "desync_reorder_bytes": [8, "u32"],
        "desync_reorder_packets": [12, "u32"], "desync_inject": [16, "u8"],
        "desync_inject_ttl": [17, "u8"], "desync_ports_len": [18, "u8"],
        "is_ingress": [19, "u8"], "desync_ports": [20, "u16[8]"],
        "clear_ecn": [36, "u8"], "_pad_ecn": [37, "u8[3]"],
    }},
    "SCRATCH": {"align": 4, "fields": {
        "pkt": [0, "u8[256]"], "pad": [256, "u32"], "flags": [260, "u32"],
    }},
    "STATS": {"align": 8, "fields": {
        name: [8 * i, "u64"] for i, name in enumerate(STATS_FIELDS)
    }},
}
MAPS = {
    # map type, key size, value size, maximum entries, flags, id, pinning
    "PKT_CONFIG": (6, 4, 40, 1, 0, 0, 0),
    "SCRATCH": (6, 4, 264, 1, 0, 0, 0),
    "STATS": (6, 4, 184, 1, 0, 0, 0),
}


def verify(path: Path) -> None:
    data = path.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", data, 16) != (1, 247):
        raise ValueError("expected a little-endian ELF64 BPF relocatable object")
    listing = subprocess.check_output(
        ["readelf", "-WSs", path], text=True, env={**os.environ, "LC_ALL": "C"}
    )
    sections = {}
    for index, name, offset, size in re.findall(
        r"\[\s*(\d+)\]\s+(\S+)\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)", listing
    ):
        sections[name] = (index, int(offset, 16), int(size, 16))
    maps, start, length = sections["maps"]
    classifier = sections["classifier"][0]
    found = {}
    offsets = set()
    has_entry = False
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) != 8 or fields[4] != "GLOBAL":
            continue
        _, value, size, kind, _, _, section, name = fields
        if section == classifier and name == CLASSIFIER and kind == "FUNC":
            has_entry = int(size) > 0
        if section == maps:
            offset = int(value, 16)
            if kind != "OBJECT" or size != "28" or offset % 28 or offset + 28 > length:
                raise ValueError(f"invalid map symbol {name}")
            offsets.add(offset)
            found[name] = struct.unpack_from("<7I", data, start + offset)
    if not has_entry or found != MAPS or len(offsets) != len(MAPS) or length != 28 * len(MAPS):
        raise ValueError(f"unexpected classifier or map ABI in {path}: {found}")
    helpers = set()
    for name in (".text", "classifier"):
        _, offset, size = sections[name]
        for code, regs, _, imm in struct.iter_unpack("<BBhi", data[offset:offset + size]):
            if code == 0x85 and regs == 0:  # BPF_CALL with src_reg 0 selects a kernel helper.
                helpers.add(imm)
    if helpers != set(HELPERS.values()):
        raise ValueError(f"unexpected helper set in {path}: {helpers}")
    if hashlib.sha256(data).hexdigest() != ELF_SHA256:
        raise ValueError(f"ABI v{ABI_VERSION} SHA-256 mismatch in {path}")
    print(f"{path}: verified ABI v{ABI_VERSION}, uarf_tc_fastpath, {len(found)} maps, {ELF_SHA256}")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
