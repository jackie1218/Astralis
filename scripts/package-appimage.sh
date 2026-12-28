#!/usr/bin/env bash
set -euo pipefail

# Packages a compiled Linux Astralis binary into a standalone, portable AppImage.
# Works in headless containers and GitHub Actions runners without FUSE by running
# appimagetool via `--appimage-extract`.
#
# Usage:
#   scripts/package-appimage.sh <binary_path> <output_appimage_path> [arch]

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <binary_path> <output_appimage_path> [arch]" >&2
  exit 1
fi

BIN_PATH="$(realpath "$1")"
OUT_PATH="$2"
ARCH_NAME="${3:-x86_64}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ ! -x "$BIN_PATH" ]]; then
  echo "error: Astralis binary not found or not executable: $BIN_PATH" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT_PATH")"
OUT_PATH="$(realpath -m "$OUT_PATH")"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

APPDIR="$WORK_DIR/Astralis.AppDir"
mkdir -p \
  "$APPDIR/usr/bin" \
  "$APPDIR/usr/lib" \
  "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/icons/hicolor/scalable/apps" \
  "$APPDIR/usr/share/icons/hicolor/256x256/apps" \
  "$APPDIR/usr/share/doc/astralis"

cp "$BIN_PATH" "$APPDIR/usr/bin/astralis"
chmod 0755 "$APPDIR/usr/bin/astralis"

cp "$REPO_ROOT/LICENSE" "$APPDIR/usr/share/doc/astralis/LICENSE"
cp "$REPO_ROOT/README.md" "$APPDIR/usr/share/doc/astralis/README.md"

cp "$REPO_ROOT/assets/linux/org.astralis.Browser.desktop" \
  "$APPDIR/usr/share/applications/org.astralis.Browser.desktop"
cp "$REPO_ROOT/assets/linux/org.astralis.Browser.desktop" \
  "$APPDIR/org.astralis.Browser.desktop"

cp "$REPO_ROOT/assets/linux/astralis.svg" \
  "$APPDIR/usr/share/icons/hicolor/scalable/apps/astralis.svg"
cp "$REPO_ROOT/assets/linux/astralis.svg" "$APPDIR/astralis.svg"

# Generate a clean 256x256 PNG icon using Python stdlib (zero external image deps)
# so desktop environments that require raster .DirIcon / PNG icons display it properly.
python3 - "$APPDIR/astralis.png" <<'PY'
import math
import struct
import sys
import zlib

out_path = sys.argv[1]
w, h = 256, 256

def png_chunk(tag: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + tag
        + data
        + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    )

rows = bytearray()
cx, cy = 128.0, 128.0
for y in range(h):
    rows.append(0)  # filter type 0
    for x in range(w):
        # Rounded square mask (margin 12, radius 52)
        dx = max(abs(x - cx) - (116.0 - 52.0), 0.0)
        dy = max(abs(y - cy) - (116.0 - 52.0), 0.0)
        dist_corner = math.hypot(dx, dy)
        if dist_corner > 52.0:
            rows.extend((0, 0, 0, 0))
            continue

        # Background gradient (#131629 -> #1e2444)
        t = (x + y) / (w + h)
        r = int(0x13 + (0x1E - 0x13) * t)
        g = int(0x16 + (0x24 - 0x16) * t)
        b = int(0x29 + (0x44 - 0x29) * t)
        a = 255

        # Border stroke
        if dist_corner > 46.0:
            r, g, b = 0x3B, 0x45, 0x78

        # 4-point star compass polygon check
        px, py = abs(x - cx), abs(y - cy)
        # Star arms: (px/90 + py/20 <= 1) or (py/90 + px/20 <= 1)
        if (px / 90.0 + py / 20.0 <= 1.0) or (py / 90.0 + px / 20.0 <= 1.0):
            r = int(0x7C + (0x38 - 0x7C) * t)
            g = int(0x8C + (0xBD - 0x8C) * t)
            b = int(0xFF + (0xF8 - 0xFF) * t)

        d_center = math.hypot(x - cx, y - cy)
        if d_center <= 18.0:
            r, g, b = 0x0F, 0x12, 0x21
        if d_center <= 8.0:
            r, g, b = 0xE2, 0xE8, 0xF0

        rows.extend((r, g, b, a))

ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
idat = zlib.compress(bytes(rows), level=9)
png = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")
with open(out_path, "wb") as f:
    f.write(png)
PY

cp "$APPDIR/astralis.png" "$APPDIR/usr/share/icons/hicolor/256x256/apps/astralis.png"
cp "$APPDIR/astralis.png" "$APPDIR/.DirIcon"

cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
set -eu
SELF="$(readlink -f "$0")"
APPDIR="${APPDIR:-$(dirname "$SELF")}"
export APPDIR
if [ -d "$APPDIR/usr/lib" ] && [ -n "$(ls -A "$APPDIR/usr/lib" 2>/dev/null)" ]; then
  export LD_LIBRARY_PATH="$APPDIR/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
exec "$APPDIR/usr/bin/astralis" "$@"
EOF
chmod 0755 "$APPDIR/AppRun"

# Acquire appimagetool (or reuse APPIMAGETOOL env var if pre-cached).
TOOL_BIN=""
if [[ -n "${APPIMAGETOOL:-}" ]] && [[ -x "${APPIMAGETOOL}" ]]; then
  TOOL_BIN="$APPIMAGETOOL"
elif command -v appimagetool >/dev/null 2>&1; then
  TOOL_BIN="$(command -v appimagetool)"
else
  TOOL_URL="https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${ARCH_NAME}.AppImage"
  TOOL_DL="$WORK_DIR/appimagetool.AppImage"
  echo "Downloading appimagetool from $TOOL_URL..."
  curl -fsSL "$TOOL_URL" -o "$TOOL_DL"
  chmod 0755 "$TOOL_DL"
  (
    cd "$WORK_DIR"
    "$TOOL_DL" --appimage-extract >/dev/null
  )
  TOOL_BIN="$WORK_DIR/squashfs-root/AppRun"
fi

echo "Building AppImage: $OUT_PATH (ARCH=$ARCH_NAME)"
ARCH="$ARCH_NAME" "$TOOL_BIN" --no-appstream "$APPDIR" "$OUT_PATH"
chmod 0755 "$OUT_PATH"

echo "Smoke-testing AppImage (--appimage-extract-and-run --version)..."
"$OUT_PATH" --appimage-extract-and-run --version
ls -lh "$OUT_PATH"
