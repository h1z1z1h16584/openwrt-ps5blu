#!/usr/bin/env bash
set -euo pipefail

OPENWRT_VER="${OPENWRT_VER:-25.12.2}"
SDK_NAME="${SDK_NAME:-openwrt-sdk-${OPENWRT_VER}-x86-64_gcc-14.3.0_musl.Linux-x86_64}"
ARCHIVE_FILE="${SDK_NAME}.tar.zst"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE_DIR="$ROOT_DIR/_sdk_cache"
ARCHIVE_PATH="$CACHE_DIR/$ARCHIVE_FILE"
WORK_DIR="$ROOT_DIR/_apk_sandbox"
SDK_DIR="$WORK_DIR/sdk"
OUT_DIR="$ROOT_DIR/_apk_out"

for cmd in tar zstd make; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Missing required tool: $cmd" >&2
    exit 1
  fi
done

if [ ! -f "$ARCHIVE_PATH" ]; then
  echo "Cached SDK not found at $ARCHIVE_PATH. Run ./download-sdk.sh first." >&2
  exit 1
fi

zstd -t "$ARCHIVE_PATH" >/dev/null 2>&1

mkdir -p "$WORK_DIR" "$OUT_DIR"

if [ ! -f "$SDK_DIR/rules.mk" ]; then
  echo "Unpacking SDK into $SDK_DIR ..."
  rm -rf "$SDK_DIR"
  mkdir -p "$SDK_DIR"
  tar --zstd -xf "$ARCHIVE_PATH" -C "$SDK_DIR" --strip-components=1
fi

cd "$SDK_DIR"
export GIT_TERMINAL_PROMPT=0

if [ ! -f feeds.conf ] && [ -f feeds.conf.default ]; then
  cp feeds.conf.default feeds.conf
fi

rm -rf "$SDK_DIR/package/luci-app-ps5blu"
cp -r "$ROOT_DIR/luci-app-ps5blu" "$SDK_DIR/package/"

./scripts/feeds update -a
./scripts/feeds install -p luci luci-base || true
./scripts/feeds install luci-app-ps5blu

grep -v "^CONFIG_PACKAGE_luci-app-ps5blu=" .config > .config.tmp 2>/dev/null || true
mv .config.tmp .config
echo "CONFIG_PACKAGE_luci-app-ps5blu=m" >> .config
make defconfig

if ! make package/luci-app-ps5blu/compile -j"$(nproc)" V=s; then
  echo "=== Retrying single-threaded with V=sc ==="
  make package/luci-app-ps5blu/compile -j1 V=sc
fi

rm -f "$OUT_DIR"/*.apk
find "$SDK_DIR/bin" -type f -name "luci-app-ps5blu-*.apk" -exec cp -v {} "$OUT_DIR/" \;

if [ -n "${PS5BLU_APK_PRIVATE_KEY:-}" ]; then
  KEY_FILE="$WORK_DIR/signing-key.pem"
  trap 'rm -f "$KEY_FILE"' EXIT
  printf '%s\n' "$PS5BLU_APK_PRIVATE_KEY" > "$KEY_FILE"
  chmod 600 "$KEY_FILE"

  APK_FILE="$(find "$OUT_DIR" -maxdepth 1 -type f -name '*.apk' -print -quit)"
  if [ -n "$APK_FILE" ]; then
    export PATH="$SDK_DIR/staging_dir/host/bin:$PATH"
    apk --allow-untrusted adbsign --sign-key "$KEY_FILE" "$APK_FILE"
    apk verify --keys-dir "$ROOT_DIR/keys" "$APK_FILE"
    echo "APK signature verified: $APK_FILE"
  fi
fi

echo "Done. APK output:"
ls -lh "$OUT_DIR"

