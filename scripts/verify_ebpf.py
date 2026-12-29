"""Check the little-endian Aya map ABI and TC entry point before packaging."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys


MAPS = {
    # map type, key size, value size, maximum entries, flags, id, pinning
    "FLOW_DESYNC": (9, 4, 4, 4096, 0, 0, 0),
    "PKT_CONFIG": (6, 4, 40, 1, 0, 0, 0),
    "SCRATCH": (6, 4, 264, 1, 0, 0, 0),
    "STATS": (6, 4, 88, 1, 0, 0, 0),
    "UA_TEMPLATE": (6, 4, 268, 1, 0, 0, 0),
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
        if section == classifier and name == "uarf_tc_fastpath" and kind == "FUNC":
            has_entry = int(size) > 0
        if section == maps:
            offset = int(value, 16)
            if kind != "OBJECT" or size != "28" or offset % 28 or offset + 28 > length:
                raise ValueError(f"invalid map symbol {name}")
            offsets.add(offset)
            found[name] = struct.unpack_from("<7I", data, start + offset)
    if not has_entry or found != MAPS or len(offsets) != len(MAPS) or length != 28 * len(MAPS):
        raise ValueError(f"unexpected classifier or map ABI in {path}: {found}")
    print(f"{path}: verified uarf_tc_fastpath and {len(found)} maps")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
