# Security Policy

## Supported Versions

BloodDesk **v4.1.0** is the latest official **Stable** release. All prior releases (`v0.x` – `v3.5.2`) and `v4.0.1-nightly` are labeled **Nightly (Experimental)** pre-releases and are kept for history and link compatibility only.

| Channel | Versions | Security Fixes |
| --- | --- | --- |
| **Stable** | `v4.1.0` (latest) | Supported |
| **Nightly (Experimental)** | `<= v3.5.2`, `*-nightly` | Unsupported — upgrade to Stable |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

- Use GitHub **Private Vulnerability Reporting** under the repository's **Security** tab (**Report a vulnerability**).
- Include the affected version, OS/architecture, minimal reproduction steps, and impact.
- We aim to acknowledge reports within **72 hours** and coordinate a fix before public disclosure.

## Security Model & Known Limits

- **End-to-end encryption (E2EE v2):** All remote desktop sessions require `X25519 + AES-256-GCM` with `AuthProof` bound to `(flags, host_nonce, host_pk, cli_pk)` (including the web viewer via WebCrypto). Sessions fail closed on downgrade or plaintext injection.
- **Transport (TLS 1.3 & TOFU pinning):** Public hosts (e.g. `*.trycloudflare.com` and custom domains) enforce strict CA + hostname verification. Direct LAN and Tailscale connections use ephemeral TLS 1.3 certificates verified via SHA-256 **TOFU fingerprint pinning** after first trust.
- **Host permissions:** Access limits (`--view-only`, `--no-keyboard`, `--no-clipboard`, `--no-files`, `--no-shell`, `--ask`) are enforced server-side on the host. `BloodDeskService` (`LocalSystem` on Windows) refuses installation outside `%ProgramFiles%` / `%ProgramW6432%`.
- **Passwords & tokens:** Unattended passwords use a salted slow KDF (`PBKDF2-SHA256`), and HTTP API tokens (`X-BloodDesk-Token`) rotate per authenticated session and fail closed on RNG error.
- **Release integrity & free Sigstore provenance:** Every `v4.x` release publishes `SHA256SUMS`, and upcoming builds also publish **free keyless GitHub Artifact Attestations** (`actions/attest-build-provenance`, Sigstore/Fulcio/Rekor). Verify any downloaded binary with:
  ```bash
  gh attestation verify <downloaded-file> --repo Dafenxz0/blooddesk
  ```
  Built-in updaters and `install.sh`/`install.ps1` verify SHA-256 digests over HTTPS-only redirects. All GitHub Actions are SHA-pinned, Blood's installer script is pinned by commit SHA + SHA-256, and LLVM's APT key fingerprint is verified on Linux builds.
- **Commercial OS code signing status:** Windows `.exe` binaries do not yet carry an EV/OV Authenticode certificate (we plan to apply for free open-source signing via SignPath Foundation) and macOS `.dmg` builds are ad-hoc signed rather than Apple-notarized (funding goal via GitHub Sponsors). Until then, Windows SmartScreen and macOS Gatekeeper may warn on first launch.
- **v5.0 Protocol Security Roadmap (breaking wire changes):**
  - Ed25519-signed `AuthChallenge` + PAKE (SPAKE2/SRP) to eliminate offline PIN brute-force on unpinned/MITM transports.
  - Per-host authorization / nonce challenge-response for `RelayBind` and `--relay-key` (plus mandatory TLS when `--relay-key` is set).
  - Sign `hdr.flags` and tighten clock-skew bounds in `RendezvousRegister`.
  - TLS 1.3 + TOFU pinning in `blooddesk shell`.
- **Language maturity:** The core protocol, host networking, and web server are written in [Blood](https://github.com/anomalyco/blood) (`v0.0.28`, pre-alpha). While covered by unit tests and CI across Windows, Linux (`x86_64` + `aarch64`), macOS (Universal), and Android, BloodDesk has **not** undergone a formal third-party cryptographic audit.
