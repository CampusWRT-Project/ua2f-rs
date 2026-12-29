"""Exercise the release verifier against byte mutations of the shipped object."""
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

import verify_ebpf


ROOT = Path(__file__).resolve().parents[1]
OBJECT = ROOT / "openwrt/uarf/files/uarf-ebpf"


class MapAbiTest(unittest.TestCase):
    def test_abi_v3_identity(self):
        self.assertEqual(verify_ebpf.ABI_VERSION, 3)
        self.assertEqual(verify_ebpf.MAPS, {
            "PKT_CONFIG": (6, 4, 40, 1, 0, 0, 0),
            "SCRATCH": (6, 4, 264, 1, 0, 0, 0),
            "STATS": (6, 4, 184, 1, 0, 0, 0),
        })
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "changed.o"
            path.write_bytes(OBJECT.read_bytes() + b"extra")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                verify_ebpf.verify(path)
            path.write_bytes(OBJECT.read_bytes().replace(b"STATS", b"STATE"))
            with self.assertRaisesRegex(ValueError, "unexpected classifier or map ABI"):
                verify_ebpf.verify(path)

    def test_stats_wire_order_matches_common(self):
        common = (ROOT / "uarf-common/src/lib.rs").read_text(encoding="utf-8")
        body = common.split("tc_counters! {", 1)[1].split("}", 1)[0]
        fields = re.findall(r"(\w+),", re.sub(r"//.*", "", body))
        self.assertEqual(tuple(fields), verify_ebpf.STATS_FIELDS)
        self.assertEqual(8 * len(fields), verify_ebpf.MAPS["STATS"][2])

    def test_all_definition_words(self):
        command = [sys.executable, verify_ebpf.__file__]
        subprocess.run([*command, OBJECT], check=True)
        original = OBJECT.read_bytes()
        listing = subprocess.check_output(["readelf", "-WS", OBJECT], text=True)
        start = int(re.search(r"\] maps\s+PROGBITS\s+\w+\s+(\w+)", listing)[1], 16)
        symbols = subprocess.check_output(["readelf", "-Ws", OBJECT], text=True)
        offsets = {line.split()[-1]: int(line.split()[1], 16)
                   for line in symbols.splitlines() if " OBJECT " in line}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "changed.o"
            for name, words in verify_ebpf.MAPS.items():
                self.assertEqual(len(words), 7)
                for index, word in enumerate(words):
                    with self.subTest(name=name, index=index):
                        data = bytearray(original)
                        struct.pack_into("<I", data, start + offsets[name] + index * 4, word ^ 1)
                        path.write_bytes(data)
                        result = subprocess.run([*command, path], capture_output=True, text=True)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("unexpected classifier or map ABI", result.stderr)


if __name__ == "__main__":
    unittest.main()
