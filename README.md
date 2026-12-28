<p align="center">
  <img src="assets/blood-header.gif" alt="BloodDesk — Fast, lightweight remote desktop" width="100%" />
</p>

<p align="center">
  <strong>Control your PC from your phone or browser — fast, private, and ridiculously light.</strong><br/>
  One <code>1.11 MiB</code> desktop binary. One <code>165 KB</code> Android app. End-to-end encrypted over <strong>UDP + Reed-Solomon FEC</strong>.<br/>
  Works over Wi-Fi, 4G/5G, Tailscale, or your own relay — in <strong>8 languages</strong>.
</p>

<p align="center">
  <a href="https://github.com/Dafenxz0/blooddesk/releases/download/v1.3.0/blooddesk-windows-x86_64.exe"><img src="https://img.shields.io/badge/Download_Windows-1.11_MiB-d9143a?style=for-the-badge" alt="Download Windows" /></a>
  <a href="https://github.com/Dafenxz0/blooddesk/releases/download/v1.3.0/blooddesk-android.apk"><img src="https://img.shields.io/badge/Download_Android-165_KB-111319?style=for-the-badge" alt="Download Android APK" /></a>
  <a href="https://github.com/Dafenxz0/blooddesk/releases/download/v1.3.0/blooddesk-linux-x86_64"><img src="https://img.shields.io/badge/Download_Linux-1.0_MiB-111319?style=for-the-badge" alt="Download Linux" /></a>
  <a href="https://github.com/Dafenxz0/blooddesk/releases/tag/v1.3.0"><img src="https://img.shields.io/badge/Release-v1.3.0-111319?style=for-the-badge" alt="Release v1.3.0" /></a>
</p>

<p align="center">
  <img src="assets/blood-divider.gif" alt="" width="100%" />
</p>

## Ready in 10 Seconds

| 1. Open on your PC | 2. Scan on your phone | 3. Control anything |
| :--- | :--- | :--- |
| Download and run [`blooddesk-windows-x86_64.exe`](https://github.com/Dafenxz0/blooddesk/releases/download/v1.3.0/blooddesk-windows-x86_64.exe) (no installer). Your permanent 9-digit ID, QR code, and 4G/5G link appear instantly. | Install [`blooddesk-android.apk`](https://github.com/Dafenxz0/blooddesk/releases/download/v1.3.0/blooddesk-android.apk) and point the camera at the QR — or set an **unattended password** to connect anytime without touching your PC. | Smooth 60/120 FPS fullscreen video over **UDP + RS-FEC**, system audio, multi-monitor switching, clipboard sync, file drop, and a **radial wheel + WASD game pad** built for touchscreens. |

<p align="center">
  <img src="assets/blood-showcase.jpg" alt="BloodDesk on Desktop and Android" width="100%" />
</p>

**Linux desktop (source build)** — The [optional native X11 window](desktop/README.md) starts and stops the host, shows pairing details and opens the existing viewer. Use only on a trusted network. The viewer serves pairing information over HTTP on all interfaces.

## Why People Switch to BloodDesk

- **60.0 FPS · 0 freezes even with `1.5–2.0%` real packet loss (`240 ms` WAN):** Instead of waiting a full `240 ms` round-trip for TCP or WebRTC NACK retransmissions, BloodDesk's **UDP + Cauchy GF(256) Reed-Solomon FEC** recovers lost datagrams in **`0 ms` extra RTT** with zero head-of-line blocking (and falls back seamlessly to TCP/WebSocket over strict firewalls/tunnels).
- **Smaller &amp; lighter than TailRemote on Windows:** One self-contained **`1.11 MiB`** `.exe` (`1,161 KB` uncompressed, vs TailRemote's `1.15 MiB` exe + `242 KB` `Web/` = `1.44 MB`), **`0.30 MB` RSS (`3.35 MB` private)** idle CLI host (`49–56 MB` RSS on TailRemote headless), **`7.1 MB` RSS** native Win32 GUI + host, and a **`165 KB`** Android APK.
- **Private by default:** Every session runs a 256-bit random `AuthChallenge` (zero plaintext PIN/password on the wire) and encrypts every frame end-to-end with **X25519 + hardware AES-256-GCM** (RFC 6479 64-bit sliding anti-replay window for out-of-order UDP), brute-force lockout, and auto-release of held keys on disconnect.
- **Built for real work *and* games on mobile:** Edge-to-edge fullscreen in landscape, pinch-to-zoom (`1×–8×`), CS:GO-style 6-wedge shortcut wheel, multi-touch holdable WASD/Space/L/R pad with real PS/2 hardware scancodes, and 8 languages (`EN / ES / FR / DE / PT / IT / JA / ZH`).

<p align="center">
  <img src="assets/blood-benchmark.jpg" alt="BloodDesk v1.3.0 vs TailRemote — Calibrated 240 ms Lossy WAN & Footprint Shootout" width="100%" />
</p>

<p align="center">
  <img src="assets/blood-divider.gif" alt="" width="100%" />
</p>

## Technical Deep Dive

<details>
<summary><strong>Same-PC Calibrated Head-to-Head vs TailRemote (Official <code>rd-bench</code> · <code>3440×1440</code> · <code>240 ms</code> RTT)</strong></summary>

<br/>

Both hosts were run on the **same Windows x86_64 PC** capturing the **same live official [`rd-bench`](https://github.com/LewisOrton/remote-desktop-benchmark) 4-stage 60 Hz workload** (`Code` + `UI` + `3D` + `Texture`) at native **`3440×1440`**, routed through a 1 ms-calibrated (`timeBeginPeriod(1)`) bidirectional UDP impairment proxy (`freeze > 200 ms`, matching `rd-bench`).

| Condition (`3440×1440` · `240 ms` RTT) | BloodDesk `v1.3.0` (`UDP + Cauchy RS-FEC`) | TailRemote (`TailRTC` WebRTC) |
| :--- | :---: | :---: |
| **`0%` loss (proxy calibration baseline)** | **`60.0 fps`** · `0 frz` | **`59.0` pres / `61.0` dec fps** · `0 frz` (`0` lost) |
| **`1.5%` pure loss (`0 ms` jitter)** | **`60.0 fps`** · **`0 frz`** *(even w/ ±10 ms jitter)* | **`27.5` pres / `42.0` dec fps** · **`14 frz`** (`max 558 ms`) |
| **`1.5%` loss + `±10 ms` jitter** | **`60.0 fps`** · **`0 frz`** (`p95 31.4 ms`, `max 46.3 ms`) | **`9.5` pres / `17.8` dec fps** · **`35 frz`** (`max 1,576 ms`) |
| **`2.0%` loss + `±12 ms` jitter** | **`59.9 fps`** · **`0 frz`** (`p95 31.4 ms`, `max 45.5 ms`) | **`5.6` pres / `9.9` dec fps** · **`26 frz`** (`max 3,861 ms`) |
| **Idle Host RAM (CLI / Headless)** | **`0.30 MB` RSS (`3.35 MB` private)** | `48.7–56.5 MB` RSS (`14.8–34.2 MB` private) |
| **Active `3440×1440` NVENC Streaming RAM** | `108–111 MB` RSS (`188 MB` private)* | `95–101 MB` RSS (`190–192 MB` private)* |
| **Windows Uncompressed Footprint** | **`1.11 MiB`** (`1,161 KB`, 1 single `.exe`) | `1.15 MiB` exe + `242 KB` `Web/` (`1.44 MB`) |

*\*Active streaming RAM on Windows is dominated by NVIDIA's D3D11/NVENC driver DLLs (`~90–100 MB` in both apps); BloodDesk reclaims idle RSS back to `0.38 MB` immediately on disconnect.*

```powershell
# Reproduce BloodDesk's 240 ms RTT + +/-10 ms jitter + 1.5% real UDP packet-loss + RAM benchmark:
powershell -ExecutionPolicy Bypass -File scripts/wan_bench.ps1

# Reproduce in-RAM codec, AES-256-GCM / ChaCha20-Poly1305, ML-KEM-768, and live capture microbenchmarks:
.\blooddesk.exe bench
```

</details>

<details>
<summary><strong>Architecture &amp; Stack</strong> — Written in Blood, C11, and pure Java</summary>

<br/>

- **Core engine ([`src/`](src/))** — Written in [**Blood**](https://blood-lang.org): zero-alloc `BDK1` 16-byte wire protocol, **`BDU1` UDP + Cauchy GF(256) Reed-Solomon FEC** ([`src/fec.blood`](src/fec.blood)), X25519 + HKDF-SHA256 + AES-256-GCM E2EE transport, BDP/BBR WAN pacing, 64×64 dirty-tile &amp; JPEG codecs, RFC 6455 WebSocket server, embedded browser viewer, and bidirectional Rendezvous + Relay server (`blooddesk server`).
- **Native OS / GPU / Audio / UI ([`native/`](native/))** — Zero-dependency C11:
  - **Windows:** Multi-monitor DXGI Desktop Duplication with persistent GDI fallback, 1-pass BGRA→NV12 straight into Windows Media Foundation GPU H.264 (NVENC / QuickSync / AMF / SW fallback), non-blocking UDP sockets (`ws2_32`), WASAPI loopback audio (`24 kHz` IMA-ADPCM, `~12 KB/s`), PS/2 hardware scancodes (`KEYEVENTF_SCANCODE`), automatic clipboard sync (excluding password-manager clipboard formats), sandboxed file receiver (`Downloads/BloodDesk/`), and a pure Win32 darkroom GUI.
  - **Linux:** Runtime `dlopen` X11 MIT-SHM (`libXext.so.6`) + XTest keyboard/mouse + POSIX UDP + `xclip`/`wl-copy` clipboard (compiles cleanly with zero X11 dev packages).
- **Android Client ([`android/`](android/))** — Pure Java (`165 KB` APK, zero Gradle/AndroidX), hardware `MediaCodec` H.264 decoding onto `TextureView`, Cauchy GF(256) RS-FEC UDP receiver ([`BdkFec.java`](android/src/com/blooddesk/app/BdkFec.java)), RFC 6479 64-bit sliding anti-replay AES-256-GCM, `Camera2` + stripped ZXing QR scanner, `AudioTrack` playback, radial menu, and multi-touch game pad.

</details>

<details>
<summary><strong>Platform Feature Matrix &amp; Honest Roadmap</strong></summary>

<br/>

| Capability | Windows Host | Linux Host | Android APK (`165 KB`) | Web Viewer (Embedded) |
| :--- | :---: | :---: | :---: | :---: |
| **Screen Capture** | Multi-monitor DXGI + GDI fallback | X11 MIT-SHM + `XGetImage` *(Wayland planned)* | Hardware `MediaCodec` H.264 | WebCodecs H.264 / JPEG / DeflateRaw |
| **Video &amp; Lossy WAN** | 1-pass GPU H.264 (`60/120 FPS`) + **UDP/RS-FEC** | Dirty-rect JPEG + Tiles + UDP | **UDP/RS-FEC** · Stale drop · `1×–8×` zoom | Adaptive 4G / HD / Lossless (TCP/WS) |
| **Wire Security** | X25519 + AES-256-GCM E2EE + SHA-256 CR + Lockout | Same Blood core | Full X25519 + AES-256-GCM (64-bit replay window) | SHA-256 CR + `Origin` check + TLS |
| **Input &amp; Gaming** | PS/2 scancodes + auto-release on disconnect | XTest keysym map + auto-release | Radial wheel + holdable WASD/L/R pad | Mouse, touch, keyboard + shortcuts |
| **Audio / Clipboard / Files** | WASAPI audio · Auto-clipboard · Sandboxed uploads | `xclip`/`wl-copy` · Sandboxed uploads | Live `AudioTrack` · Clipboard | Web Audio · Clipboard · Drag-drop upload |
| **Network** | LAN · Tailscale P2P · Self-hosted relay · Optional 4G tunnel* | LAN · Tailscale P2P · Self-hosted relay | Direct UDP+FEC / TCP / TLS WAN | Zero-install browser |

*\*Optional automatic 4G Quick Tunnel uses `cloudflared.exe`; LAN, Tailscale P2P, and self-hosted `blooddesk server` require zero extra binaries.*  
*Still on the roadmap:* macOS host (`ScreenCaptureKit`/`VideoToolbox`), native Wayland Portal/PipeWire capture, iOS client, browser WebRTC/WebTransport UDP, and multi-viewer concurrent sessions.

</details>

<details>
<summary><strong>CLI Usage, Self-Hosted Relay &amp; Build from Source</strong></summary>

<br/>

```bash
# Start a 60 or 120 FPS host with persistent Ed25519 ID + unattended password
./blooddesk host --fps 60 --password "YourPermanentPassword"

# Start the unified Rendezvous + bidirectional TCP Relay server
./blooddesk server --port 21116

# Verify types, 0 lint findings, all 35 Blood tests, and build size-optimized native binary
blood check --all-errors && blood lint && blood test && blood build --release --opt z --lto thin -o blooddesk
```

```powershell
# Build & sign the 165 KB Android APK (also built automatically in GitHub Actions)
powershell -ExecutionPolicy Bypass -File android/build.ps1
```

</details>

<br/>

<p align="center">
  <sub>All release binaries are built directly by GitHub Actions CI (`35/35` Blood tests + Android `BdkSelfTest` including RFC 7748 X25519 &amp; GF(256) RS-FEC vectors). Blood is early pre-alpha with unaudited crypto — use over trusted networks or with strong unattended passwords. MIT © <a href="https://github.com/Dafenxz0">Dafenxz0</a> · QR decode via Apache-2.0 <a href="https://github.com/zxing/zxing">ZXing Core</a>.</sub>
</p>
