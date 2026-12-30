#!/usr/bin/env bash
set -euo pipefail

OPENWRT_VER="${OPENWRT_VER:-25.12.2}"
SDK_NAME="${SDK_NAME:-openwrt-sdk-${OPENWRT_VER}-x86-64_gcc-14.3.0_musl.Linux-x86_64}"
ARCHIVE_FILE="${SDK_NAME}.tar.zst"
REL_PATH="releases/${OPENWRT_VER}/targets/x86/64/${ARCHIVE_FILE}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE_DIR="$ROOT_DIR/_sdk_cache"
ARCHIVE_PATH="$CACHE_DIR/$ARCHIVE_FILE"

mkdir -p "$CACHE_DIR"

MIRRORS=()
if [ -n "${OPENWRT_MIRROR:-}" ]; then
  MIRRORS+=("${OPENWRT_MIRROR%/}")
fi
MIRRORS+=(
  "https://downloads.openwrt.org"
  "https://mirror.leaseweb.com/openwrt"
  "https://sources.cdn.openwrt.org"
)

for cmd in curl zstd; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Missing required tool: $cmd" >&2
    exit 1
  fi
done

if [ -f "$ARCHIVE_PATH" ] && zstd -t "$ARCHIVE_PATH" >/dev/null 2>&1; then
  echo "SDK archive already cached and valid: $ARCHIVE_PATH"
  exit 0
fi

for base in "${MIRRORS[@]}"; do
  url="${base}/${REL_PATH}"
  echo "Downloading from: $url"

  if command -v aria2c >/dev/null 2>&1; then
    if aria2c -c -x 8 -s 8 -k 1M --file-allocation=none \
      -d "$CACHE_DIR" -o "$ARCHIVE_FILE" "$url"; then
      if zstd -t "$ARCHIVE_PATH" >/dev/null 2>&1; then
        echo "Saved valid SDK archive: $ARCHIVE_PATH"
        exit 0
      fi
      rm -f "$ARCHIVE_PATH"
    fi
  else
    # --speed-limit takes bytes/sec (51200 = 50 KB/s), not "50K"
    if curl -fL -C - --retry 6 --retry-delay 4 \
      --connect-timeout 15 --speed-limit 51200 --speed-time 25 \
      -o "$ARCHIVE_PATH" "$url"; then
      if zstd -t "$ARCHIVE_PATH" >/dev/null 2>&1; then
        echo "Saved valid SDK archive: $ARCHIVE_PATH"
        exit 0
      fi
      rm -f "$ARCHIVE_PATH"
    fi
  fi
done

echo "Download failed on all mirrors." >&2
echo "Check exact file name at: https://downloads.openwrt.org/releases/${OPENWRT_VER}/targets/x86/64/" >&2
exit 1
