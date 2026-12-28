<p align="center">
  <img src="assets/blood-header.gif" alt="BloodDesk — Fast, lightweight remote desktop" width="100%" />
</p>

<p align="center">
  <strong>Control your PC from your phone or browser — fast, private, and ridiculously light.</strong><br/>
  One <code>1.6 MB</code> desktop app. One <code>165 KB</code> Android app. No account, no bloat, end-to-end encrypted.<br/>
  Works over Wi-Fi, 4G/5G, Tailscale, or your own relay — in <strong>8 languages</strong>.
</p>

<p align="center">
  <a href="https://github.com/Dafenxz0/blooddesk/releases/download/v1.2.0/blooddesk-windows-x86_64.exe"><img src="https://img.shields.io/badge/Download_Windows-1.63_MB-d9143a?style=for-the-badge" alt="Download Windows" /></a>
  <a href="https://github.com/Dafenxz0/blooddesk/releases/download/v1.2.0/blooddesk-android.apk"><img src="https://img.shields.io/badge/Download_Android-165_KB-111319?style=for-the-badge" alt="Download Android APK" /></a>
  <a href="https://github.com/Dafenxz0/blooddesk/releases/download/v1.2.0/blooddesk-linux-x86_64"><img src="https://img.shields.io/badge/Download_Linux-1.48_MB-111319?style=for-the-badge" alt="Download Linux" /></a>
  <a href="https://github.com/Dafenxz0/blooddesk/releases/tag/v1.2.0"><img src="https://img.shields.io/badge/Release-v1.2.0-111319?style=for-the-badge" alt="Release v1.2.0" /></a>
</p>

<p align="center">
  <img src="assets/blood-divider.gif" alt="" width="100%" />
</p>

## Ready in 10 Seconds

| 1. Open on your PC | 2. Scan on your phone | 3. Control anything |
| :--- | :--- | :--- |
| Download and run [`blooddesk-windows-x86_64.exe`](https://github.com/Dafenxz0/blooddesk/releases/download/v1.2.0/blooddesk-windows-x86_64.exe) (no installer). Your permanent 9-digit ID, QR code, and 4G/5G link appear instantly. | Install [`blooddesk-android.apk`](https://github.com/Dafenxz0/blooddesk/releases/download/v1.2.0/blooddesk-android.apk) and point the camera at the QR — or set an **unattended password** to connect anytime without touching your PC. | Smooth 60/120 FPS fullscreen video, system audio, multi-monitor switching, clipboard sync, file drop, and a **radial wheel + WASD game pad** built for touchscreens. |

<p align="center">
  <img src="assets/blood-showcase.jpg" alt="BloodDesk on Desktop and Android" width="100%" />
</p>

**Linux desktop (source build)** — The [optional native X11 window](desktop/README.md) starts and stops the host, shows pairing details and opens the existing viewer. Use only on a trusted network. The viewer serves pairing information over HTTP on all interfaces.

## Why People Switch to BloodDesk

- **60.0 FPS even across the planet (`240 ms` WAN, `0` freezes):** BDP-adaptive pipelining + queueing-delay bitrate control keeps video locked at 60 FPS on intercontinental links where traditional remote desktop apps stall or drop to 12–33 FPS.
- **Tiny footprint — zero Electron, zero bloat:** The CLI host sits at **`0.30 MB` RSS (`3.45 MB` private)** when idle, the native Windows GUI + host uses **`5.38 MB` RSS (`9.15 MB` private)**, and the entire Android app is **`165 KB`**.
- **Private by default:** Every session runs a 256-bit random challenge (your PIN or password is never sent in plaintext) and encrypts every frame end-to-end with **X25519 + hardware AES-256-GCM** plus brute-force lockout and auto-release of held keys on disconnect.
- **Built for real work *and* games on mobile:** Edge-to-edge fullscreen in landscape, pinch-to-zoom (`1×–8×`), CS:GO-style 6-wedge shortcut wheel, multi-touch holdable WASD/Space/L/R pad with real PS/2 hardware scancodes, and 8 languages (`EN / ES / FR / DE / PT / IT / JA / ZH`).

<p align="center">
  <img src="assets/blood-benchmark.jpg" alt="BloodDesk v1.2.0 — 240 ms WAN Speed & Idle RAM Benchmark" width="100%" />
</p>

<p align="center">
  <img src="assets/blood-divider.gif" alt="" width="100%" />
</p>

## Technical Deep Dive

<details>
<summary><strong>Architecture &amp; Stack</strong> — Written in Blood, C11, and pure Java</summary>

<br/>

- **Core engine ([`src/`](src/))** — Written in [**Blood**](https://blood-lang.org): zero-alloc `BDK1` 16-byte wire protocol, X25519 + HKDF-SHA256 + AES-256-GCM E2EE transport, BDP/BBR WAN pacing (`compute_bdp_window` + `adapt_h264_bitrate`), 64×64 dirty-tile &amp; JPEG codecs, RFC 6455 WebSocket server, embedded browser viewer, and bidirectional Rendezvous + Relay server (`blooddesk server`).
- **Native OS / GPU / Audio / UI ([`native/`](native/))** — Zero-dependency C11:
  - **Windows:** Multi-monitor DXGI Desktop Duplication with persistent GDI fallback, 1-pass BGRA→NV12 straight into Windows Media Foundation GPU H.264 (NVENC / QuickSync / AMF / SW fallback), WASAPI loopback audio (`24 kHz` IMA-ADPCM, `~12 KB/s`), PS/2 hardware scancodes (`KEYEVENTF_SCANCODE`), automatic clipboard sync (excluding password-manager clipboard formats), sandboxed file receiver (`Downloads/BloodDesk/`), and a pure Win32 darkroom GUI.
  - **Linux:** Runtime `dlopen` X11 MIT-SHM (`libXext.so.6`) + XTest keyboard/mouse + `xclip`/`wl-copy` clipboard (compiles cleanly with zero X11 dev packages).
- **Android Client ([`android/`](android/))** — Pure Java (`165 KB` APK, zero Gradle/AndroidX), hardware `MediaCodec` H.264 decoding onto `TextureView`, `Camera2` + stripped ZXing QR scanner, `AudioTrack` playback, radial menu (`RadialMenuView`), and multi-touch game pad (`GamePadOverlayView`).

</details>

<details>
<summary><strong>Platform Feature Matrix &amp; Honest Roadmap</strong></summary>

<br/>

| Capability | Windows Host | Linux Host | Android APK (`165 KB`) | Web Viewer (Embedded) |
| :--- | :---: | :---: | :---: | :---: |
| **Screen Capture** | Multi-monitor DXGI + GDI fallback | X11 MIT-SHM + `XGetImage` *(Wayland planned)* | Hardware `MediaCodec` H.264 | WebCodecs H.264 / JPEG / DeflateRaw |
| **Video &amp; WAN Pacing** | 1-pass GPU H.264 (`60/120 FPS`) + BDP/BBR WAN | Dirty-rect JPEG + 64×64 Tiles | Stale-frame drop · `1×–8×` zoom | Adaptive 4G / HD / Lossless |
| **Wire Security** | X25519 + AES-256-GCM E2EE + SHA-256 CR + Lockout | Same Blood core | Full X25519 + AES-256-GCM E2EE | SHA-256 CR + `Origin` check + TLS |
| **Input &amp; Gaming** | PS/2 scancodes + auto-release on disconnect | XTest keysym map + auto-release | Radial wheel + holdable WASD/L/R pad | Mouse, touch, keyboard + shortcuts |
| **Audio / Clipboard / Files** | WASAPI audio · Auto-clipboard · Sandboxed uploads | `xclip`/`wl-copy` · Sandboxed uploads | Live `AudioTrack` · Clipboard | Web Audio · Clipboard · Drag-drop upload |
| **Network** | LAN · Tailscale P2P · Self-hosted relay · Optional 4G tunnel* | LAN · Tailscale P2P · Self-hosted relay | Direct LAN / Tailscale / TLS WAN | Zero-install browser |

*\*Optional automatic 4G Quick Tunnel uses `cloudflared.exe`; LAN, Tailscale P2P, and self-hosted `blooddesk server` require zero extra binaries.*  
*Still on the roadmap:* macOS host (`ScreenCaptureKit`/`VideoToolbox`), native Wayland Portal/PipeWire capture, iOS client, multi-viewer concurrent sessions, and UDP/WebRTC transport.

</details>

<details>
<summary><strong>Reproducible Benchmarks &amp; Verification</strong> — Run them yourself in 20 seconds</summary>

<br/>

```powershell
# Reproduces the exact 240 ms RTT WAN (60 fps target, E2EE ON) + Idle/Active RAM benchmark:
powershell -ExecutionPolicy Bypass -File scripts/wan_bench.ps1

# Reproduces in-RAM codec, AES-256-GCM / ChaCha20-Poly1305, ML-KEM-768, and live capture benchmarks:
.\blooddesk.exe bench
```

| Benchmark | Measured Result | Scope / Conditions |
| :--- | :---: | :--- |
| **240 ms WAN Stream (60 fps target)** | **`60.0 fps` · `0 frz` · `35.1 ms` max gap** | `scripts/wan_bench.ps1` · `3440×1440` DXGI→NV12 NVENC, X25519+AES-256-GCM E2EE, `252 ms` measured RTT, 900 frames / 15 s (`994 KB/s`) |
| **Idle CLI Host RAM (`blooddesk host`)** | **`0.30 MB` RSS (`3.45 MB` private)** | Windows x86_64, trimmed on idle and reclaimed to `0.36 MB` RSS after disconnect |
| **Idle Native Windows GUI + Host** | **`5.38 MB` RSS (`9.15 MB` private)** | Native Win32 GUI (`5.07 MB` RSS) + CLI host child (`0.31 MB` RSS); active `3440×1440` NVENC session adds NVIDIA driver working set (`~105 MB` RSS) |
| **AES-256-GCM HW AEAD / ChaCha20** | **`5,728 MB/s`** / **`3,711 MB/s`** | 64 KiB seal+open (`blooddesk bench`, AES-NI) |
| **Pure-Blood ML-KEM-768 (`src/pqc.blood`)** | **`25 µs` keygen · `27 µs` enc · `34 µs` dec** | NIST FIPS 203 module (`0 unsafe`, tested in CI, ready for PQC wire negotiation) |
| **Automated CI Verification** | **33/33 Blood tests + Android `BdkSelfTest`** | Runs on Linux, Windows &amp; Android CI; includes `pkg/verify` model check on `SessionState` and RFC 7748 X25519 vectors |

</details>

<details>
<summary><strong>CLI Usage, Self-Hosted Relay &amp; Build from Source</strong></summary>

<br/>

```bash
# Start a 60 or 120 FPS host with persistent Ed25519 ID + unattended password
./blooddesk host --fps 60 --password "YourPermanentPassword"

# Start the unified Rendezvous + bidirectional TCP Relay server
./blooddesk server --port 21116

# Verify types, 0 lint findings, all 33 tests, and build native binary
blood check --all-errors && blood lint && blood test && blood build -o blooddesk
```

```powershell
# Build & sign the 165 KB Android APK (also built automatically in GitHub Actions)
powershell -ExecutionPolicy Bypass -File android/build.ps1
```

</details>

<br/>

<p align="center">
  <sub>All release binaries are built directly by GitHub Actions CI. Blood is early pre-alpha with unaudited crypto — use over trusted networks or with strong unattended passwords. MIT © <a href="https://github.com/Dafenxz0">Dafenxz0</a> · QR decode via Apache-2.0 <a href="https://github.com/zxing/zxing">ZXing Core</a>.</sub>
</p>
