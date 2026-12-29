"""Canonical companion inventory. Signing belongs to the isolated release owner."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

from verify_ebpf import ABI_VERSION, ELF_SHA256, LAYOUT, MAPS

ROOT = Path(__file__).resolve().parents[1]
ARCH = {
    "x86_64": ["x86_64"],
    "aarch64": ["aarch64_generic", "aarch64_cortex-a53"],
    "mipsel": ["mipsel_24kc"],
    "armv7": ["arm_cortex-a7_neon-vfpv4"],
}
TARGETS = [name + "-unknown-linux-musl" for name in ("x86_64", "aarch64", "mipsel")]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def revision():
    if (ROOT / ".git").exists():
        return subprocess.check_output(
            ["git", "-C", ROOT, "rev-parse", "HEAD"], text=True
        ).strip()
    sha = os.environ.get("SOURCE_COMMIT", "")
    require(re.fullmatch("[0-9a-f]{40}", sha), "set SOURCE_COMMIT for exported sources")
    return sha


def record(name, data, mode, kind):
    return dict(path=name, bytes=len(data), mode=f"{mode:04o}", kind=kind,
                sha256=hashlib.sha256(data).hexdigest())


def unpack(data, expected):
    files = {}
    seen = set()
    dirs = {str(p) for name in expected for p in Path(name).parents}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for entry in archive:
            name = entry.name.removeprefix("./")
            require(name not in seen, f"duplicate {name}")
            seen.add(name)
            if entry.isdir() and name in dirs:
                continue
            require(entry.isfile() and name in expected, f"unexpected member {name}")
            require(entry.mode == expected[name], f"expected mode {expected[name]:o} on {name}")
            require(0 <= entry.size <= 64 * 1024 * 1024, "oversize member")
            files[name] = archive.extractfile(entry).read()
    require(files.keys() == expected.keys(), "missing member")
    return files


def package(directory, target, version, ebpf, verify):
    require(re.fullmatch(r"[0-9][0-9A-Za-z.+_~-]*", version), "unsafe version")
    require(re.fullmatch(r"[a-z0-9_]+-unknown-linux-[a-z0-9]+", target), "invalid target")
    cpu = target.split("-")[0]
    bundle = f"uarf-v{version}-{target}"
    tar = bundle + ".tar.gz"
    manifest = directory / (bundle + ".inventory.json")
    packages = {f"uarf_{version}_{arch}.ipk": arch for arch in ARCH[cpu]}
    names = sorted([tar, *packages])
    allowed = set(names) | ({manifest.name} if verify else set())
    require({p.name for p in directory.iterdir()} == allowed, "release allowlist mismatch")
    require(all(p.is_file() and not p.is_symlink() for p in directory.iterdir()), "unsafe file")
    assets = {"uarf-core": ("usr/bin/uarf-core", 0o755),
              "openwrt/uarf.init": ("etc/init.d/uarf", 0o755),
              "openwrt/uarf.config": ("etc/config/uarf", 0o644),
              "openwrt/95-uarf.hotplug": ("etc/hotplug.d/iface/95-uarf", 0o755)}
    if ebpf:
        assets["uarf-ebpf"] = ("usr/lib/uarf/uarf-ebpf", 0o644)
    bundle_modes = {bundle + "/" + k: v[1] for k, v in assets.items()}
    content = unpack((directory / tar).read_bytes(), bundle_modes)
    installed = {}
    for name, (path, mode) in assets.items():
        data = content[bundle + "/" + name]
        if name.startswith("openwrt/"):
            require(b"\r" not in data, f"CR in {name}")
            require(data == (ROOT / "openwrt/uarf/files" / Path(name).name).read_bytes(),
                    f"asset drift {name}")
        installed[path] = record(path, data, mode, "installed")
    core = content[bundle + "/uarf-core"]
    machine = {"x86_64": 62, "aarch64": 183, "armv7": 40, "mipsel": 8}[cpu]
    bits = 2 if cpu in ("x86_64", "aarch64") else 1
    require(core[:6] == b"\x7fELF" + bytes([bits, 1]) and
            int.from_bytes(core[18:20], "little") == machine, "core target mismatch")
    if ebpf:
        obj = content[bundle + "/uarf-ebpf"]
        require(hashlib.sha256(obj).hexdigest() == ELF_SHA256,
                f"eBPF ABI v{ABI_VERSION} SHA-256 mismatch")
    files = []
    for filename in names:
        path = directory / filename
        require(path.stat().st_mode & 0o7777 == 0o644, "unexpected artifact mode")
        data = path.read_bytes()
        item = record(filename, data, 0o644, "bundle" if filename == tar else "ipk")
        if filename != tar:
            outer = unpack(data, {"debian-binary": 0o644, "control.tar.gz": 0o644, "data.tar.gz": 0o644})
            require(outer["debian-binary"] == b"2.0\n", "invalid opkg header")
            ctrl = unpack(outer["control.tar.gz"], {"control": 0o644, "conffiles": 0o644,
                                                    "prerm": 0o755, "postinst": 0o755})
            headers = ctrl["control"].decode().splitlines()
            require("Architecture: " + packages[filename] in headers and
                    "Version: " + version in headers, "opkg metadata mismatch")
            payload = unpack(outer["data.tar.gz"], {v[0]: v[1] for v in assets.values()})
            for name, (dest, _) in assets.items():
                require(payload[dest] == content[bundle + "/" + name], f"content mismatch {dest}")
        files.append(item)
    doc = dict(schema_version=1, producer="ua2f-rs", commit=revision(), target=target,
               package="uarf", version=version, endianness="little", abi=ABI_VERSION if ebpf else None,
               ebpf_maps=MAPS if ebpf else None, ebpf_layout=LAYOUT if ebpf else None,
               features=["nfqueue"] + (["tc"] if ebpf else []),
               core_sha256=installed["usr/bin/uarf-core"]["sha256"],
               packaged_elf_sha256=installed["usr/lib/uarf/uarf-ebpf"]["sha256"] if ebpf else None,
               installed=[installed[k] for k in sorted(installed)], files=files)
    encoded = (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if verify:
        require(manifest.read_bytes() == encoded, "inventory mismatch")
    else:
        with manifest.open("xb") as out:
            out.write(encoded)
    return [*names, manifest.name]


def consolidate(source, dest, version):
    require({p.name for p in source.iterdir()} == {"pkg-" + t for t in TARGETS},
            "missing or unexpected target")
    dest.mkdir()
    paths = []
    for target in TARGETS:
        folder = source / ("pkg-" + target)
        require(folder.is_dir() and not folder.is_symlink(), "unsafe directory")
        names = package(folder, target, version, not target.startswith("mipsel-"), True)
        for name in names:
            out = dest / name
            require(not out.exists(), "duplicate artifact")
            shutil.copyfile(folder / name, out)
            paths.append(out)
    checksums = dest / "SHA256SUMS"
    checksums.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                                 for p in sorted(paths)), encoding="ascii")
    for path in sorted([checksums, *paths]):
        print(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("version")
    parser.add_argument("--target")
    parser.add_argument("--no-ebpf", action="store_true")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--consolidate", type=Path)
    args = parser.parse_args()
    if args.consolidate:
        consolidate(args.directory, args.consolidate, args.version)
    else:
        package(args.directory, args.target, args.version, not args.no_ebpf, args.verify)
