# Security Policy

## Supported Versions

Security updates and bug fixes are provided for the latest release series:

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report security issues privately via GitHub Private Vulnerability Reporting:
- https://github.com/caceresjayder/rusty-vpnclient/security/advisories/new

Please include as much of the following as possible:
- Affected version (`rusty-vpnclient --version`) and Linux distribution/kernel version.
- VPN provider mode (`fortinet`, `wireguard`, `anyconnect`, `globalprotect`, or `f5`) and routing scope (`Selected apps` vs `Entire PC`).
- Clear reproduction steps or a minimal proof of concept (with all real credentials, cookies, IPs, and keys redacted).
- Potential security impact and any suggested remediation.

### Response Timeline

- **Acknowledgment**: Within 3 business days.
- **Initial triage & severity assessment**: Within 7 business days.
- **Fix & coordinated disclosure**: Patches are validated, released with updated SHA-256 checksums and build provenance attestations, and disclosed once a fixed version is published.

## Scope & Security Model

Security reports are especially welcome for issues affecting:
- **Privilege boundaries**: root systemd daemon, `/run/rusty-vpnclient/control.sock` `SO_PEERCRED` verification, and unprivileged cgroup `attach`/`detach` UID checks.
- **Secret handling**: GNOME Keyring / Secret Service integration (`oo7`), stripping passwords/WireGuard keys before persisting `config.toml`, and avoiding secret leakage via CLI args or logs.
- **Transport security**: TLS certificate validation/pinning, WireGuard Noise_IKpsk2 handling, and wire-protocol parsers.
- **Leak prevention**: `nftables` kill-switch enforcement, policy routing (`table 220`), IPv6 blocking, and DNS forwarder isolation.
- **Supply chain & installer**: `install.sh` TLS/checksum verification and GitHub Release artifact integrity.
