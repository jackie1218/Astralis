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
  "$APPDIR/usr/lib/gstreamer-1.0" \
  "$APPDIR/usr/lib/gio/modules" \
  "$APPDIR/usr/libexec/gstreamer-1.0" \
  "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/icons/hicolor/scalable/apps" \
  "$APPDIR/usr/share/icons/hicolor/256x256/apps" \
  "$APPDIR/usr/share/doc/astralis"

cp "$BIN_PATH" "$APPDIR/usr/bin/astralis"
chmod 0755 "$APPDIR/usr/bin/astralis"

# Bundle GStreamer runtime libraries, curated plugins (including OpenGL/VA-API/NVDEC HW paths),
# gst-plugin-scanner, and non-system transitive shared library dependencies while strictly
# excluding host kernel/GPU/display/audio/glibc/libstdc++/dbus/udev/systemd ABI libraries.
python3 - "$APPDIR" "$BIN_PATH" <<'PY'
import os
import re
import shutil
import subprocess
import sys

appdir = sys.argv[1]
bin_path = sys.argv[2]
appdir_lib = os.path.join(appdir, "usr", "lib")
appdir_plugins = os.path.join(appdir_lib, "gstreamer-1.0")
appdir_libexec = os.path.join(appdir, "usr", "libexec", "gstreamer-1.0")

def pkg_config_var(var: str) -> str:
    try:
        return subprocess.check_output(
            ["pkg-config", f"--variable={var}", "gstreamer-1.0"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return ""

bin_ldd = subprocess.check_output(["ldd", bin_path], text=True, stderr=subprocess.DEVNULL)
links_gstreamer = "libgstreamer-1.0.so" in bin_ldd

gst_libdir = pkg_config_var("libdir")
gst_plugins_dir = pkg_config_var("pluginsdir")
gst_libexecdir = pkg_config_var("libexecdir")

if not gst_libdir:
    for candidate in ("/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib"):
        if os.path.exists(os.path.join(candidate, "libgstreamer-1.0.so.0")):
            gst_libdir = candidate
            break

if not gst_plugins_dir and gst_libdir:
    candidate = os.path.join(gst_libdir, "gstreamer-1.0")
    if os.path.isdir(candidate):
        gst_plugins_dir = candidate

scanner_candidates = []
if gst_libexecdir:
    scanner_candidates.append(os.path.join(gst_libexecdir, "gstreamer-1.0", "gst-plugin-scanner"))
if gst_libdir:
    scanner_candidates.append(os.path.join(gst_libdir, "gstreamer1.0", "gstreamer-1.0", "gst-plugin-scanner"))
scanner_candidates.extend([
    "/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-plugin-scanner",
    "/usr/lib/aarch64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-plugin-scanner",
    "/usr/libexec/gstreamer-1.0/gst-plugin-scanner",
])
gst_scanner = next((p for p in scanner_candidates if os.path.isfile(p) and os.access(p, os.X_OK)), "")

if not gst_plugins_dir or not gst_libdir:
    if links_gstreamer:
        sys.exit("error: binary links libgstreamer-1.0 but host GStreamer libraries/plugins were not found")
    print("GStreamer not linked and not installed; skipping GStreamer AppImage bundling.")
    sys.exit(0)

CURATED_PLUGINS = [
    # Core, playback & base pipeline elements
    "libgstcoreelements.so",
    "libgstplayback.so",
    "libgsttypefindfunctions.so",
    "libgstapp.so",
    "libgstaudioconvert.so",
    "libgstaudioresample.so",
    "libgstaudiomixer.so",
    "libgstaudiorate.so",
    "libgstvolume.so",
    "libgstvideoconvertscale.so",
    "libgstvideorate.so",
    "libgstgio.so",
    "libgstautodetect.so",
    "libgstaudiofx.so",
    "libgstaudioparsers.so",
    "libgstdeinterlace.so",
    "libgstid3demux.so",
    "libgstinterleave.so",
    "libgstvideofilter.so",
    "libgstwavparse.so",
    "libgstaudiobuffersplit.so",
    "libgstid3tag.so",
    "libgstproxy.so",
    "libgstvideoparsersbad.so",
    "libgstautoconvert.so",
    # Demuxers & software codecs
    "libgstisomp4.so",
    "libgstmatroska.so",
    "libgstogg.so",
    "libgstvpx.so",
    "libgstaom.so",
    "libgstopenh264.so",
    "libgstlibav.so",
    "libgstopus.so",
    "libgstvorbis.so",
    "libgsttheora.so",
    "libgstflac.so",
    "libgstmpg123.so",
    "libgstavi.so",
    "libgstflv.so",
    "libgstadaptivedemux2.so",
    "libgstdash.so",
    "libgsthls.so",
    # WebRTC
    "libgstwebrtc.so",
    "libgstnice.so",
    "libgstdtls.so",
    "libgstrtp.so",
    "libgstrtpmanager.so",
    "libgstsrtp.so",
    # Audio output sinks
    "libgstpulseaudio.so",
    "libgstalsa.so",
    "libgstpipewire.so",
    # Hardware acceleration & zero-copy OpenGL presentation
    "libgstopengl.so",
    "libgstva.so",
    "libgstnvcodec.so",
]

REQUIRED_PLUGINS = {
    "libgstcoreelements.so",
    "libgstplayback.so",
    "libgstopengl.so",
}

bundled_plugins = []
missing_required = []
for plugin in CURATED_PLUGINS:
    src = os.path.join(gst_plugins_dir, plugin)
    if os.path.isfile(src):
        dst = os.path.join(appdir_plugins, plugin)
        shutil.copy2(os.path.realpath(src), dst)
        os.chmod(dst, 0o644)
        bundled_plugins.append(dst)
    elif plugin in REQUIRED_PLUGINS:
        missing_required.append(plugin)

if links_gstreamer and missing_required:
    sys.exit(f"error: required GStreamer plugins missing from {gst_plugins_dir}: {', '.join(missing_required)}")

bundled_scanner = ""
if gst_scanner:
    bundled_scanner = os.path.join(appdir_libexec, "gst-plugin-scanner")
    shutil.copy2(os.path.realpath(gst_scanner), bundled_scanner)
    os.chmod(bundled_scanner, 0o755)
elif links_gstreamer:
    sys.exit("error: gst-plugin-scanner not found on host")

CORE_GST_LIBS = [
    "libgstreamer-1.0.so.0",
    "libgstbase-1.0.so.0",
    "libgstcontroller-1.0.so.0",
    "libgstnet-1.0.so.0",
    "libgstapp-1.0.so.0",
    "libgstaudio-1.0.so.0",
    "libgstfft-1.0.so.0",
    "libgstgl-1.0.so.0",
    "libgstpbutils-1.0.so.0",
    "libgstplay-1.0.so.0",
    "libgstplayer-1.0.so.0",
    "libgstriff-1.0.so.0",
    "libgstrtp-1.0.so.0",
    "libgstrtsp-1.0.so.0",
    "libgstsctp-1.0.so.0",
    "libgstsdp-1.0.so.0",
    "libgsttag-1.0.so.0",
    "libgstvideo-1.0.so.0",
    "libgstcodecparsers-1.0.so.0",
    "libgstcodecs-1.0.so.0",
    "libgstallocators-1.0.so.0",
    "libgstwebrtc-1.0.so.0",
    "libgstwebrtcnice-1.0.so.0",
    "libgstva-1.0.so.0",
    "libgstcuda-1.0.so.0",
    "libgstadaptivedemux-1.0.so.0",
    "libgstisoff-1.0.so.0",
    "libgsturidownloader-1.0.so.0",
    "libgstbadaudio-1.0.so.0",
]

# Strictly exclude host kernel/GPU/display/audio/glibc/libstdc++/dbus/udev/systemd/font ABI libs
# so host Mesa/Intel/AMD/NVIDIA GPU & VA-API drivers work cleanly across Linux distributions.
# Note: Ubuntu 24.04 GStreamer 1.24.2 calls GLib 2.80 symbols (`g_once_init_enter_pointer`), while
# none of the excluded host GPU/display/audio/dbus libs link GLib, so bundling the coherent GLib
# quartet (`libglib/libgobject/libgmodule/libgio`) with an isolated `GIO_MODULE_DIR` avoids symbol
# mismatches on hosts with older GLib without conflicting with host drivers.
EXCLUDE_PREFIXES = (
    # Core C/C++/dynamic linker/glibc runtime
    "libc.so",
    "libm.so",
    "libmvec.so",
    "libpthread.so",
    "libdl.so",
    "librt.so",
    "libresolv.so",
    "ld-linux",
    "libstdc++.so",
    "libgcc_s.so",
    "libanl.so",
    "libBrokenLocale.so",
    "libcrypt.so",
    "libnsl.so",
    "libnss_",
    "libutil.so",
    "libthread_db.so",
    "libatomic.so",
    # GPU / OpenGL / Vulkan / DRM / GBM / VA-API / VDPAU / CUDA / OpenCL
    "libGL",
    "libEGL",
    "libGLES",
    "libGLX",
    "libGLdispatch",
    "libOpenGL",
    "libvulkan",
    "libdrm",
    "libgbm",
    "libva",
    "libvdpau",
    "libOpenCL",
    "libcuda",
    # Display servers & input
    "libX11",
    "libXau",
    "libXdmcp",
    "libXext",
    "libXfixes",
    "libXrender",
    "libXi",
    "libXrandr",
    "libXcursor",
    "libXinerama",
    "libXss",
    "libXtst",
    "libXdamage",
    "libXcomposite",
    "libXv",
    "libxcb",
    "libwayland",
    "libxkbcommon",
    # Host audio daemons & IPC
    "libasound",
    "libpulse",
    "libpipewire",
    "libspa-",
    "libjack",
    # Host system daemons, fonts & base security/system libs
    "libdbus",
    "libudev",
    "libsystemd",
    "libfontconfig",
    "libfreetype",
    "libmount",
    "libblkid",
    "libcap",
    "libgcrypt",
    "libgpg-error",
    "libcom_err",
    "libkeyutils",
    "libkrb5",
    "libk5crypto",
    "libgssapi_krb5",
    "libp11-kit",
    "libexpat",
)

def is_excluded(soname: str) -> bool:
    return any(soname.startswith(prefix) for prefix in EXCLUDE_PREFIXES)

ldd_re = re.compile(r"^\s*(\S+)\s+=>\s+(\S+)\s+\(0x")
collected: dict[str, str] = {}
queue = [bin_path] + bundled_plugins
if bundled_scanner:
    queue.append(bundled_scanner)

for lib_name in CORE_GST_LIBS:
    lib_path = os.path.join(gst_libdir, lib_name)
    if os.path.exists(lib_path):
        resolved = os.path.realpath(lib_path)
        collected[lib_name] = resolved
        queue.append(resolved)

visited = set()
while queue:
    item = queue.pop()
    if item in visited or not os.path.exists(item):
        continue
    visited.add(item)
    try:
        out = subprocess.check_output(["ldd", item], text=True, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        continue
    for line in out.splitlines():
        m = ldd_re.match(line)
        if not m:
            continue
        soname, resolved = m.group(1), m.group(2)
        if is_excluded(soname) or not os.path.exists(resolved):
            continue
        real = os.path.realpath(resolved)
        if soname not in collected:
            collected[soname] = real
            queue.append(real)

for soname, src in sorted(collected.items()):
    dst = os.path.join(appdir_lib, soname)
    if not os.path.exists(dst):
        shutil.copy2(src, dst)
        os.chmod(dst, 0o644)

print(
    f"Bundled GStreamer for AppImage: {len(bundled_plugins)} plugins, "
    f"{len(collected)} shared libs, scanner={'yes' if bundled_scanner else 'no'}"
)
PY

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
if [ -d "$APPDIR/usr/lib/gstreamer-1.0" ] && [ -n "$(ls -A "$APPDIR/usr/lib/gstreamer-1.0" 2>/dev/null)" ]; then
  export GST_PLUGIN_SYSTEM_PATH_1_0="$APPDIR/usr/lib/gstreamer-1.0"
  export GST_PLUGIN_SYSTEM_PATH="$APPDIR/usr/lib/gstreamer-1.0"
fi
if [ -x "$APPDIR/usr/libexec/gstreamer-1.0/gst-plugin-scanner" ]; then
  export GST_PLUGIN_SCANNER_1_0="$APPDIR/usr/libexec/gstreamer-1.0/gst-plugin-scanner"
  export GST_PLUGIN_SCANNER="$APPDIR/usr/libexec/gstreamer-1.0/gst-plugin-scanner"
fi
if [ -d "$APPDIR/usr/lib/gio/modules" ]; then
  export GIO_MODULE_DIR="$APPDIR/usr/lib/gio/modules"
fi
ASTRALIS_GST_CACHE_DIR="${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/astralis"
if mkdir -p "$ASTRALIS_GST_CACHE_DIR" 2>/dev/null && [ -w "$ASTRALIS_GST_CACHE_DIR" ]; then
  export GST_REGISTRY_1_0="$ASTRALIS_GST_CACHE_DIR/gstreamer-1.0-registry.bin"
else
  export GST_REGISTRY_1_0="/tmp/astralis-gstreamer-1.0-registry-$(id -u).bin"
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
