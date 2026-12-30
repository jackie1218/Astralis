# Media Playback, Hardware Acceleration, W3C EME & DRM Architecture

This guide explains what HTML5 media, hardware video/page rendering acceleration, and Digital Rights Management (DRM / EME) capabilities Astralis supports today, platform GStreamer dependencies, how Astralis's pluggable Widevine CDM readiness works, and the legal and architectural requirements for commercial Widevine streaming (Netflix, Disney+, Spotify, Prime Video, etc.).

---

## 1. Current Capabilities

| Capability | Status | Details |
| --- | --- | --- |
| **HTML5 `<audio>` / `<video>` Playback** | **Enabled by default (`media-gstreamer`)** | Default builds enable Servo's GStreamer media backend (`media-gstreamer`) across Linux, macOS, and Windows with lazy initialization (zero startup cost until media APIs are used). |
| **Hardware Page & Video Acceleration** | **Enabled by default (headed desktop)** | Headed rendering runs on the hardware GPU via WebRender (`EGL` on Linux Wayland/X11, Metal-backed Core OpenGL on macOS, ANGLE D3D11 on Windows) with zero CPU readback. Video playback enables zero-copy GL texture presentation (`media_glvideo_enabled = true` in headed single-process mode) plus modern Linux VA-API (`va`) / NVDEC, macOS VideoToolbox (`gstapplemedia`), and Windows D3D11/DXVA (`gstd3d11`) hardware decoding with automatic software fallback. Live GPU and video acceleration status is displayed in `astralis://settings` and the **Media, DRM & System** drawer. |
| **W3C EME (`org.w3.clearkey`)** | **Supported** | Full `navigator.requestMediaKeySystemAccess`, `MediaKeySystemAccess`, `MediaKeys`, `MediaKeySession`, `MediaKeyStatusMap`, `MediaKeyMessageEvent`, `MediaEncryptedEvent`, and `HTMLMediaElement.setMediaKeys()` enabled by default (`dom_encrypted_media_enabled = true`). Supports `"keyids"`, `"cenc"`, and `"webm"` init data with JWK license updates. |
| **W3C Media Capabilities (`navigator.mediaCapabilities`)** | **Supported** | `decodingInfo()` and `encodingInfo()` enabled by default (`dom_media_capabilities_enabled = true`), reporting honest codec support backed by GStreamer. |
| **W3C Media Source Extensions (MSE)** | **Not yet supported** | `window.MediaSource` and `SourceBuffer` (required by DASH/HLS adaptive streaming players such as Shaka Player, dash.js, and hls.js) are not yet implemented in Servo. |
| **Google Widevine (`com.widevine.alpha`)** | **Not supported (honest `NotSupportedError`)** | Astralis NEVER bundles, auto-downloads, or spoofs a Widevine CDM. `requestMediaKeySystemAccess("com.widevine.alpha", ...)` honestly rejects with `DOMException("NotSupportedError")` per W3C EME §3.1. |

---

## 2. GStreamer Dependencies & Runtime Notes

Because `media-gstreamer` is enabled by default, building from source requires GStreamer 1.22+ development packages and plugins:

```bash
# Ubuntu 24.04 / Debian build & runtime packages
sudo apt-get install -y \
  libgstreamer1.0-dev libgstreamer-plugins-base1.0-dev libgstreamer-plugins-bad1.0-dev \
  gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-plugins-bad \
  gstreamer1.0-plugins-ugly gstreamer1.0-libav gstreamer1.0-gl \
  gstreamer1.0-nice gstreamer1.0-pulseaudio gstreamer1.0-alsa gstreamer1.0-pipewire \
  gstreamer1.0-tools

cargo build --release -p astralis-browser
```

- **Prebuilt releases**: The Linux AppImage bundles GStreamer runtime libraries, curated plugins (including `libgstopengl.so`, `libgstva.so`, and `libgstnvcodec.so`), and `gst-plugin-scanner`; the macOS `.tar.gz` bundles relocated & ad-hoc codesigned `lib/*.dylib` plugins (including VideoToolbox `libgstapplemedia.dylib`); and the Windows `.zip` bundles all required GStreamer runtime and plugin DLLs (including `gstd3d11.dll`) alongside `astralis.exe`. The lean Linux `.tar.gz` links against system GStreamer packages.
- **Escape hatches**: Pass `--pref media_glvideo_enabled=false` to disable zero-copy GL video presentation, or set `ASTRALIS_DISABLE_GST_VA=1` on Linux to disable modern VA-API (`va`) decoders. GL video is automatically kept disabled in `--headless` and `--multiprocess` modes.

---

## 3. Pluggable Widevine CDM Readiness (Read-Only Detection)

Astralis exposes live GPU/video acceleration diagnostics and a read-only Widevine CDM status inspector in both:

- **`astralis://settings`** (*Graphics & Hardware Acceleration* and *Media & DRM* cards)
- **Side Drawer -> `Media, DRM & System`** (accessible from the `⋮` overflow menu or `Ctrl/Cmd+,`)

Users or downstream packagers can point Astralis at a locally installed Widevine CDM library (`libwidevinecdm.so` on Linux, `libwidevinecdm.dylib` on macOS, `widevinecdm.dll` on Windows) in either of two ways:

1. **Environment variable (highest precedence):**
   ```bash
   export ASTRALIS_WIDEVINE_CDM_PATH=/path/to/libwidevinecdm.so
   ```
2. **Encrypted profile setting (`widevine_cdm_path`):** Configurable directly from the **Media, DRM & System** drawer (persisted in `settings.aenc`).

Astralis verifies whether the configured path points to a regular file and reports one of three honest states:

- **Not configured** — No path is set via environment variable or profile settings.
- **Path not found** — A path was configured, but does not exist or is not a regular file.
- **Detected (inactive)** — A library file exists at the configured path, but `com.widevine.alpha` remains inactive and continues to return `NotSupportedError` to web pages until the prerequisites below are fulfilled.

---

## 4. Why Commercial Widevine Streaming Does Not Work Yet

Playing Widevine-protected commercial streams (Netflix, Spotify Web Player, Disney+, Amazon Prime Video, Max, Apple TV+) in an independent open-source Rust browser requires **five distinct legal, cryptographic, and engineering layers** beyond EME JavaScript bindings:

1. **Google Widevine CWIP License & NDA**
   - Distributing or commercially integrating Google's proprietary Widevine Content Decryption Module (CDM) requires signing Google's Certified Widevine Implementation Partner (CWIP) agreement. An open-source project cannot legally redistribute Google's binary CDM without authorization.
2. **Verified Media Path (VMP) Binary Signing**
   - Modern Widevine L3/L1 license servers enforce **VMP** attestation: the CDM cryptographically hashes the host browser executable and its companion signature file (`.sig`) using a Google-issued VMP certificate chain.
   - Because VMP requires signing each exact release binary against a private key under NDA, user-compiled binaries and arbitrary open-source builds fail remote license server VMP verification even if a CDM shared library is present locally.
3. **Sandboxed Chromium CDM `Host_11` C++ ABI & IPC Bridge**
   - `libwidevinecdm` implements Chromium's proprietary C++ `cdm::ContentDecryptionModule_11` / `cdm::Host_11` interface.
   - For security, the untrusted closed-source binary must run inside a tightly restricted OS sandbox process (Linux `seccomp-bpf` + namespaces, macOS Seatbelt, Windows AppContainer/Restricted Token) communicating with Servo over IPC for license exchange and decrypted video frame/audio buffer handoff.
4. **W3C Media Source Extensions (MSE)**
   - Virtually all commercial DRM streaming services deliver encrypted fragmented MP4 (fMP4 / CENC) or WebM segments through JavaScript ABR engines (`MediaSource` + `SourceBuffer`) rather than direct `<video src="...">` progressive downloads. Servo must implement full MSE buffering, track parsing, and demuxing first.
5. **Codec Licensing & Demuxer / Decryptor Pipeline**
   - Commercial streams predominantly use H.264/AVC, HEVC, AV1, and AAC/EC-3 with Common Encryption (`cenc` AES-CTR / `cbcs` AES-CBC subsample encryption). Decrypting subsamples in-pipeline requires wiring CDM decryption callbacks directly into the GStreamer/FFmpeg demuxer and decoder pipeline.

---

## 5. Future Roadmap for Commercial DRM & Adaptive Media

Astralis tracks media & DRM enablement in phased milestones:

- **Phase 1 (Complete):** W3C EME JavaScript API (`org.w3.clearkey` end-to-end), `navigator.mediaCapabilities`, honest `NotSupportedError` for Widevine, read-only CDM path readiness, and automated headless compliance tests (`browser_features_compliance`).
- **Phase 2 (Planned):** W3C Media Source Extensions (`MediaSource`, `SourceBuffer`, `SourceBufferList`) backed by GStreamer `appsrc` / fMP4 demuxing, plus ClearKey `cenc` subsample decryption in the GStreamer pipeline.
- **Phase 3 (Future / Downstream):** Isolated sandboxed CDM utility process speaking Chromium's `ContentDecryptionModule_11` / `Host_11` ABI for user-supplied CDMs or CWIP-licensed downstream builds with VMP attestation.
