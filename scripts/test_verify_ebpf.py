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
                        # In particular, FLOW_DESYNC word 4 sets NO_PREALLOC.
                        struct.pack_into("<I", data, start + offsets[name] + index * 4, word ^ 1)
                        path.write_bytes(data)
                        result = subprocess.run([*command, path], capture_output=True, text=True)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("unexpected classifier or map ABI", result.stderr)


if __name__ == "__main__":
    unittest.main()
