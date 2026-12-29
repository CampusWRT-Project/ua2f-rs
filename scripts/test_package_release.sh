#!/usr/bin/env bash
# Automated test suite for scripts/package_release.sh and scripts/verify_package_release.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

bash -n "$ROOT/scripts/package_release.sh"
bash -n "$ROOT/scripts/verify_package_release.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

export SOURCE_DATE_EPOCH=1798553770
FAKE_BIN="$TMP_DIR/uarf-core"
FAKE_EBPF="$TMP_DIR/uarf-ebpf"
printf '\177ELFmock-uarf-core\n' > "$FAKE_BIN"
chmod 0755 "$FAKE_BIN"
printf '\177ELFmock-uarf-ebpf\n' > "$FAKE_EBPF"

# 1. x86_64 with eBPF + leading 'v' version normalization
bash "$ROOT/scripts/package_release.sh" \
  --target x86_64-unknown-linux-musl \
  --version v0.1.0-git.abc1234 \
  --bin "$FAKE_BIN" \
  --ebpf "$FAKE_EBPF" \
  --out-dir "$TMP_DIR/dist-x86"
bash "$ROOT/scripts/verify_package_release.sh" \
  --bin "$FAKE_BIN" \
  --target x86_64-unknown-linux-musl \
  --version v0.1.0-git.abc1234 \
  --ebpf "$FAKE_EBPF" \
  --dist-dir "$TMP_DIR/dist-x86"

args=(--target x86_64-unknown-linux-musl --version v0.1.0-git.abc1234 --bin "$FAKE_BIN")
verify_x86() {
  bash "$ROOT/scripts/verify_package_release.sh" "${args[@]}" --ebpf "$FAKE_EBPF" --dist-dir "$1"
}
for mask in 022 027 077; do
  (umask "$mask"; verify_x86 "$TMP_DIR/dist-x86")
  echo "[test_package_release] recorded modes verified under umask $mask"
done

# Export only the files the packager needs. Do not inherit a parent checkout's epoch.
export_dir="$TMP_DIR/export"
mkdir -p "$export_dir/scripts" "$export_dir/openwrt/uarf"
cp "$ROOT/scripts/package_release.sh" "$export_dir/scripts/"
cp -R "$ROOT/openwrt/uarf/files" "$export_dir/openwrt/uarf/"
pack="$export_dir/scripts/package_release.sh"
if env -u SOURCE_DATE_EPOCH bash "$pack" "${args[@]}" --no-ebpf 2>"$TMP_DIR/error"; then
  echo 'FAIL: missing release timestamp accepted' >&2
  exit 1
fi
grep -q 'set SOURCE_DATE_EPOCH' "$TMP_DIR/error"
if CARGO_TARGET_DIR="$TMP_DIR/external" bash "$pack" "${args[@]}" 2>"$TMP_DIR/error"; then
  echo 'FAIL: missing eBPF object silently omitted' >&2
  exit 1
fi
grep -q -- '--no-ebpf' "$TMP_DIR/error"
obj_dir="$TMP_DIR/external/bpfel-unknown-none/release"
mkdir -p "$obj_dir"
cp "$FAKE_EBPF" "$obj_dir/uarf-ebpf"
CARGO_TARGET_DIR="$TMP_DIR/external" bash "$pack" "${args[@]}"
CARGO_TARGET_DIR="$TMP_DIR/external" bash "$ROOT/scripts/verify_package_release.sh" \
  "${args[@]}" --dist-dir "$export_dir/dist"
for archive in "$TMP_DIR"/dist-x86/*; do
  cmp "$archive" "$export_dir/dist/${archive##*/}"
done

# Corrupt each container independently, keeping the executable's content intact.
for kind in bundle ipk; do
  bad="$TMP_DIR/bad-$kind"
  cp -R "$TMP_DIR/dist-x86" "$bad"
  mkdir "$bad/data"
  bundles=("$bad"/*.tar.gz)
  packages=("$bad"/*.ipk)
  if [ "$kind" = bundle ]; then
    tar --same-permissions -xzf "$bad"/*.tar.gz -C "$bad/data"
    chmod 0700 "$bad"/data/*/uarf-core
    tar -czf "${bundles[0]}" -C "$bad/data" .
  else
    mkdir "$bad/outer"
    tar --same-permissions -xzf "$bad"/*.ipk -C "$bad/outer"
    tar --same-permissions -xzf "$bad/outer/data.tar.gz" -C "$bad/data"
    chmod 0700 "$bad/data/usr/bin/uarf-core"
    tar -czf "$bad/outer/data.tar.gz" -C "$bad/data" .
    tar -czf "${packages[0]}" -C "$bad/outer" ./debian-binary ./control.tar.gz ./data.tar.gz
  fi
  if verify_x86 "$bad" 2>"$TMP_DIR/error"; then
    echo "FAIL: wrong $kind mode accepted" >&2
    exit 1
  fi
  grep -q 'expected mode 755' "$TMP_DIR/error"
  echo "[test_package_release] rejected recorded mode 700 in $kind"
done

# Rebuild with unrelated file timestamps and a different umask.
touch -d @123456789 "$FAKE_BIN" "$FAKE_EBPF"
(umask 077
  bash "$ROOT/scripts/package_release.sh" --target x86_64-unknown-linux-musl \
    --version v0.1.0-git.abc1234 --bin "$FAKE_BIN" --ebpf "$FAKE_EBPF" \
    --out-dir "$TMP_DIR/rebuilt")
for archive in "$TMP_DIR"/dist-x86/*; do
  cmp "$archive" "$TMP_DIR/rebuilt/${archive##*/}"
done
for input in "$FAKE_BIN" "$FAKE_EBPF"; do
  cp -p "$input" "$input.orig"
  printf 'X' | dd of="$input" bs=1 seek=5 conv=notrunc status=none
  if bash "$ROOT/scripts/verify_package_release.sh" --target x86_64-unknown-linux-musl \
      --version v0.1.0-git.abc1234 --bin "$FAKE_BIN" --ebpf "$FAKE_EBPF" \
      --dist-dir "$TMP_DIR/dist-x86" 2>"$TMP_DIR/error"; then
    echo "FAIL: accepted different content for $input" >&2
    exit 1
  fi
  grep -q 'SHA-256 mismatch' "$TMP_DIR/error"
  mv "$input.orig" "$input"
done

# Negative check: --no-ebpf verifier must reject an archive that contains uarf-ebpf
if bash "$ROOT/scripts/verify_package_release.sh" \
  --bin "$FAKE_BIN" \
  --target x86_64-unknown-linux-musl \
  --version v0.1.0-git.abc1234 \
  --no-ebpf \
  --dist-dir "$TMP_DIR/dist-x86" >/dev/null 2>&1; then
  echo "FAIL: verifier did not catch unexpected uarf-ebpf when --no-ebpf was specified" >&2
  exit 1
fi

# 2. aarch64 dual-ipk (aarch64_generic + aarch64_cortex-a53) with eBPF
bash "$ROOT/scripts/package_release.sh" \
  --target aarch64-unknown-linux-musl \
  --version 0.1.0 \
  --bin "$FAKE_BIN" \
  --ebpf "$FAKE_EBPF" \
  --out-dir "$TMP_DIR/dist-aarch64"
bash "$ROOT/scripts/verify_package_release.sh" \
  --bin "$FAKE_BIN" \
  --target aarch64-unknown-linux-musl \
  --version 0.1.0 \
  --ebpf "$FAKE_EBPF" \
  --dist-dir "$TMP_DIR/dist-aarch64"

# 3. mipsel auto-forces NO_EBPF=1 even if --ebpf is supplied
bash "$ROOT/scripts/package_release.sh" \
  --target mipsel-unknown-linux-musl \
  --version v0.1.0 \
  --bin "$FAKE_BIN" \
  --ebpf "$FAKE_EBPF" \
  --out-dir "$TMP_DIR/dist-mipsel"
bash "$ROOT/scripts/verify_package_release.sh" \
  --bin "$FAKE_BIN" \
  --target mipsel-unknown-linux-musl \
  --version v0.1.0 \
  --no-ebpf \
  --dist-dir "$TMP_DIR/dist-mipsel"

for version in invalid 1/bad $'1\nbad'; do
  if bash "$ROOT/scripts/package_release.sh" --version "$version" \
      --target x86_64-unknown-linux-musl --bin "$FAKE_BIN" \
      --out-dir "$TMP_DIR/bad" --no-ebpf 2>"$TMP_DIR/error"; then
    echo "FAIL: invalid package version accepted" >&2
    exit 1
  fi
  grep -Fq "invalid package version or target" "$TMP_DIR/error"
done
if bash "$ROOT/scripts/verify_package_release.sh" --version 1 \
    --target x86_64-unknown-linux-musl/extra --dist-dir "$TMP_DIR" \
    2>"$TMP_DIR/error"; then
  echo "FAIL: invalid package target accepted" >&2
  exit 1
fi
grep -Fq "invalid package version or target" "$TMP_DIR/error"

if bash "$ROOT/scripts/package_apk.sh" --version 1/bad \
    --bin "$FAKE_BIN" --ebpf "$FAKE_EBPF" --out-dir "$TMP_DIR" \
    2>"$TMP_DIR/error"; then
  echo "FAIL: invalid APK version accepted" >&2
  exit 1
fi
grep -Fq "invalid APK version or architecture" "$TMP_DIR/error"

echo "[test_package_release] all packaging assertions passed"
