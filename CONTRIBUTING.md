# Contributing to BloodDesk

Thank you for helping improve BloodDesk! Contributions — bug fixes, platform improvements, docs, and security reports — are very welcome.

## Project Layout

- `src/` — Blood (`v0.0.28`) core protocol, crypto, E2EE, TLS 1.3, WebRTC/FEC, relay server, web viewer, and unit tests (`*_tests.blood`).
- `native/` — Zero-dependency C11 OS layers (capture, GPU H.264/HEVC, audio, input, native GUIs, and native viewers for Windows, Linux, and macOS).
- `android/` — Pure-Java native Android viewer (`minSdk 24`, `targetSdk 34`, zero Gradle/AndroidX bloat) + `BdkSelfTest.java`.
- `scripts/` — CLI build scripts and standalone C smoke tests.

## Toolchain & Verification

Please keep Blood pinned to **`v0.0.28`** in feature/bug-fix PRs. Toolchain upgrades should be submitted as separate PRs so CI can validate all platforms independently.

### Blood core (Windows / Linux / macOS)
```sh
blood check --all-errors
blood lint
blood test
```
On Windows, point `BLOOD_CC` at `clang.exe` if needed.

### Native C checks
- Windows: `clang -fsyntax-only -std=c11 -D_CRT_SECURE_NO_WARNINGS -Wall -Wextra native/platform_win32.c native/h264_win32.c native/audio_win32.c native/bd_jpeg.c native/viewer_win32.c native/gui_win32.c`
- Linux & macOS changes are verified by GitHub Actions CI on `ubuntu-latest` (`x86_64`), `ubuntu-24.04-arm` (`aarch64`), and macOS Universal (`arm64 + x86_64`).

### Android viewer
```powershell
powershell -ExecutionPolicy Bypass -File android/build.ps1
```
Run the offline crypto/protocol/decoder self-tests (`BdkSelfTest.java`) whenever touching `android/src/`.

## Pull Request Guidelines

- Keep PRs small, focused, and easy to review — one bug or feature per PR.
- Add a focused regression test for any non-trivial logic, parser, crypto, or security fix.
- Never commit untracked local media, keys, or build outputs.
- For security issues, follow [SECURITY.md](SECURITY.md) instead of opening a public PR or issue.
- Be explicit in the PR description about what you tested locally vs. what needs CI or hardware testing.

## Release Channels

- **Stable (`v4.0.0+`):** Production-ready releases marked `Latest` on GitHub.
- **Nightly / Experimental (`<= v3.5.2`):** Prior pre-releases kept for history and compatibility.
