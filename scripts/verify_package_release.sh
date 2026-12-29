#!/usr/bin/env bash
# Validate .tar.gz and OpenWrt .ipk archives produced by scripts/package_release.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

TARGET=""
VERSION=""
BIN_PATH=""
EBPF_PATH=""
EXPECT_EBPF=1
DIST_DIR="$ROOT/dist"

usage() {
  cat <<'EOF' >&2
Usage: scripts/verify_package_release.sh --target <rust-triple> [options]

Options:
  --target <TRIPLE>    Rust target triple (e.g. x86_64-unknown-linux-musl)
  --version <VER>      Package version (default: parsed from uarf-core/Cargo.toml)
  --bin <PATH>         Compare packaged daemon to this build
  --ebpf <PATH>        Compare packaged object to this ELF
  --no-ebpf            Expect uarf-ebpf object to be omitted from archives
  --dist-dir <DIR>     Directory containing built packages (default: ./dist)
EOF
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      TARGET="${2:-}"
      shift 2
      ;;
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --bin)
      BIN_PATH="$2"
      shift 2
      ;;
    --ebpf)
      EBPF_PATH="$2"
      EXPECT_EBPF=1
      shift 2
      ;;
    --no-ebpf)
      EXPECT_EBPF=0
      shift
      ;;
    --dist-dir)
      DIST_DIR="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      ;;
  esac
done

if [ -z "$TARGET" ]; then
  echo "Error: --target is required" >&2
  usage
fi

if [ -z "$VERSION" ]; then
  VERSION="$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' "$ROOT/uarf-core/Cargo.toml")"
fi
CLEAN_VER="${VERSION#v}"

# Both fields become path components and the version enters opkg metadata.
if [[ ! "$CLEAN_VER" =~ ^[0-9][0-9A-Za-z.+_~-]*$ ||
      ! "$TARGET" =~ ^[0-9A-Za-z_-]+$ ]]; then
  echo "Error: invalid package version or target" >&2
  exit 1
fi
case "$TARGET" in
  mips*)
    EXPECT_EBPF=0
    ;;
esac

OPKG_ARCHS=()
case "$TARGET" in
  x86_64-unknown-linux-*)
    OPKG_ARCHS=("x86_64")
    ;;
  aarch64-unknown-linux-*)
    OPKG_ARCHS=("aarch64_generic" "aarch64_cortex-a53")
    ;;
  mipsel-unknown-linux-*)
    OPKG_ARCHS=("mipsel_24kc")
    ;;
  armv7-unknown-linux-*)
    OPKG_ARCHS=("arm_cortex-a7_neon-vfpv4")
    ;;
  *)
    echo "Error: unsupported target '$TARGET'" >&2
    exit 1
    ;;
esac

BIN_PATH="${BIN_PATH:-${CARGO_TARGET_DIR:-$ROOT/target}/$TARGET/release/uarf-core}"
EBPF_PATH="${EBPF_PATH:-${CARGO_TARGET_DIR:-$ROOT/uarf-ebpf/target}/bpfel-unknown-none/release/uarf-ebpf}"
ASSETS="$ROOT/openwrt/uarf/files"

assert_file() {
  local path="$1"
  local expected="$2"
  if [ ! -f "$path" ]; then
    echo "Error: missing expected file $path" >&2
    exit 1
  fi
  if [ "$#" -eq 3 ]; then
    local source_digest package_digest
    source_digest="$(sha256sum < "$3")"
    package_digest="$(sha256sum < "$path")"
    if [ "$source_digest" != "$package_digest" ]; then
      echo "Error: SHA-256 mismatch for $path against $3" >&2
      exit 1
    fi
  fi
  local actual
  actual="$(stat -c '%a' "$path")"
  if [ "$actual" != "$expected" ]; then
    echo "Error: expected mode $expected on $path, got $actual" >&2
    exit 1
  fi
}

# Verify membership and reject links before extracting any archive.
inventory_args=()
if [ "$EXPECT_EBPF" = 0 ]; then inventory_args+=(--no-ebpf); fi
python3 "$ROOT/scripts/release_inventory.py" "$DIST_DIR" "$CLEAN_VER" --target "$TARGET" --verify "${inventory_args[@]}"

# Keep extraction private and preserve recorded modes even for non-root callers.
TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

# 1. Verify standalone .tar.gz
BUNDLE_NAME="uarf-v${CLEAN_VER}-${TARGET}"
TARBALL="$DIST_DIR/${BUNDLE_NAME}.tar.gz"
if [ ! -f "$TARBALL" ]; then
  echo "Error: tarball missing: $TARBALL" >&2
  exit 1
fi

mkdir -p "$TMP_WORK/tarball"
tar --same-permissions -xzf "$TARBALL" -C "$TMP_WORK/tarball"

BUNDLE_ROOT="$TMP_WORK/tarball/$BUNDLE_NAME"
assert_file "$BUNDLE_ROOT/uarf-core" "755" "$BIN_PATH"
assert_file "$BUNDLE_ROOT/openwrt/uarf.init" "755" "$ASSETS/uarf.init"
assert_file "$BUNDLE_ROOT/openwrt/95-uarf.hotplug" "755" "$ASSETS/95-uarf.hotplug"
assert_file "$BUNDLE_ROOT/openwrt/uarf.config" "644" "$ASSETS/uarf.config"

if [ -e "$BUNDLE_ROOT/openwrt/99-ua2f-offload.nft" ]; then
  echo "Error: obsolete 99-ua2f-offload.nft must not be packaged in $TARBALL" >&2
  exit 1
fi

if [ "$EXPECT_EBPF" -eq 1 ]; then
  assert_file "$BUNDLE_ROOT/uarf-ebpf" "644" "$EBPF_PATH"
else
  if [ -e "$BUNDLE_ROOT/uarf-ebpf" ]; then
    echo "Error: uarf-ebpf must be omitted from $TARBALL when eBPF is disabled" >&2
    exit 1
  fi
fi

# 2. Verify OpenWrt .ipk archive(s)
for arch in "${OPKG_ARCHS[@]}"; do
  IPK="$DIST_DIR/uarf_${CLEAN_VER}_${arch}.ipk"
  if [ ! -f "$IPK" ]; then
    echo "Error: ipk missing: $IPK" >&2
    exit 1
  fi

  OUTER_MEMBERS="$(tar -tzf "$IPK" | LC_ALL=C sort | tr '\n' ' ')"
  if [ "$OUTER_MEMBERS" != "./control.tar.gz ./data.tar.gz ./debian-binary " ]; then
    echo "Error: unexpected outer members in $IPK: $OUTER_MEMBERS" >&2
    exit 1
  fi

  IPK_WORK="$TMP_WORK/ipk-${arch}"
  mkdir -p "$IPK_WORK/outer" "$IPK_WORK/control" "$IPK_WORK/data"
  tar --same-permissions -xzf "$IPK" -C "$IPK_WORK/outer"

  for member in debian-binary control.tar.gz data.tar.gz; do
    assert_file "$IPK_WORK/outer/$member" "644"
  done
  if [ "$(cat "$IPK_WORK/outer/debian-binary")" != "2.0" ]; then
    echo "Error: invalid debian-binary in $IPK" >&2
    exit 1
  fi

  tar --same-permissions -xzf "$IPK_WORK/outer/control.tar.gz" -C "$IPK_WORK/control"
  assert_file "$IPK_WORK/control/control" "644"
  assert_file "$IPK_WORK/control/conffiles" "644"
  assert_file "$IPK_WORK/control/postinst" "755"
  assert_file "$IPK_WORK/control/prerm" "755"
  sh -n "$IPK_WORK/control/postinst"
  sh -n "$IPK_WORK/control/prerm"

  grep -qx "Package: uarf" "$IPK_WORK/control/control" || {
    echo "Error: missing Package header in $IPK" >&2
    exit 1
  }
  grep -Fqx "Version: ${CLEAN_VER}" "$IPK_WORK/control/control" || {
    echo "Error: Version mismatch in $IPK (expected ${CLEAN_VER})" >&2
    exit 1
  }
  grep -Fqx "Architecture: ${arch}" "$IPK_WORK/control/control" || {
    echo "Error: Architecture mismatch in $IPK (expected ${arch})" >&2
    exit 1
  }
  grep -qE '^Installed-Size: [1-9][0-9]*$' "$IPK_WORK/control/control" || {
    echo "Error: invalid Installed-Size in $IPK" >&2
    exit 1
  }
  grep -qx "/etc/config/uarf" "$IPK_WORK/control/conffiles" || {
    echo "Error: missing /etc/config/uarf in conffiles of $IPK" >&2
    exit 1
  }

  tar --same-permissions -xzf "$IPK_WORK/outer/data.tar.gz" -C "$IPK_WORK/data"
  assert_file "$IPK_WORK/data/usr/bin/uarf-core" "755" "$BIN_PATH"
  assert_file "$IPK_WORK/data/etc/init.d/uarf" "755" "$ASSETS/uarf.init"
  assert_file "$IPK_WORK/data/etc/hotplug.d/iface/95-uarf" "755" "$ASSETS/95-uarf.hotplug"
  assert_file "$IPK_WORK/data/etc/config/uarf" "644" "$ASSETS/uarf.config"

  if [ "$EXPECT_EBPF" -eq 1 ]; then
    assert_file "$IPK_WORK/data/usr/lib/uarf/uarf-ebpf" "644" "$EBPF_PATH"
  else
    if [ -e "$IPK_WORK/data/usr/lib/uarf/uarf-ebpf" ]; then
      echo "Error: uarf-ebpf must be omitted from $IPK when eBPF is disabled" >&2
      exit 1
    fi
  fi
done

echo "[verify] verified packages for ${TARGET} (version=${CLEAN_VER}, ebpf=${EXPECT_EBPF})"
