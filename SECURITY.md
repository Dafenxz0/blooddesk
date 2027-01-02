# Security Policy

## Supported Versions

BloodDesk **v4.0.0** is the first official **Stable** release. All prior releases (`v0.x` – `v3.5.2`) are labeled **Nightly (Experimental)** pre-releases and are kept for history and link compatibility only.

| Channel | Versions | Security Fixes |
| --- | --- | --- |
| **Stable** | `v4.0.0` (latest) | Supported |
| **Nightly (Experimental)** | `<= v3.5.2` | Unsupported — upgrade to Stable |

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
- **Release integrity:** Every `v4.0.0+` release publishes `SHA256SUMS`; built-in updaters and `install.sh` verify SHA-256 digests over HTTPS-only redirects. Desktop binaries are not yet commercially code-signed / Apple-notarized.
- **Language maturity:** The core protocol, host networking, and web server are written in [Blood](https://github.com/anomalyco/blood) (`v0.0.28`, pre-alpha). While covered by unit tests and CI across Windows, Linux (`x86_64` + `aarch64`), macOS (Universal), and Android, BloodDesk has **not** undergone a formal third-party cryptographic audit.
