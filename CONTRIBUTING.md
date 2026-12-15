# Contributing to Rusty VPNClient

Thank you for contributing to **Rusty VPNClient**!

## Prerequisites

- **Rust toolchain**: MSRV `1.88` or newer (`rustup toolchain install stable`) with `clippy` and `rustfmt` components.
- **Linux runtime testing** (only needed for live tunnel tests; unit and mocked E2E tests run unprivileged):
  - Kernel with **cgroup v2** (`/sys/fs/cgroup`), `/dev/net/tun`, **`nftables`** (`nft`), **`iproute2`** (`ip`), and `systemd`.
  - FreeDesktop Secret Service (`gnome-keyring-daemon` or KeePassXC) for desktop keyring tests.

## Local Verification

Run these checks before opening a pull request:

```sh
sh -n install.sh
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

If `shellcheck` is installed locally, also run:

```sh
shellcheck -s sh install.sh
```

## Pull Request Guidelines

- Keep PRs focused on a single feature, provider fix, or cleanup.
- Use **Conventional Commits** (`feat:`, `fix:`, `docs:`, `chore:`, `ci:`, `refactor:`, `test:`).
- Add or update unit/integration tests for protocol parsers, routing/nftables rules, or UI/IPC changes.
- Update [README.md](README.md) or [examples/config.toml](examples/config.toml) when changing CLI flags, config keys, or install behavior.

## Privacy & Secret Hygiene

**Never commit real VPN configurations, internal hostnames/IPs, passwords, OTP tokens, `SVPNCOOKIE`/`MRHSession` cookies, TLS private keys, or WireGuard private/preshared keys** in code, tests, logs, screenshots, or issues. Always use RFC documentation ranges (`198.51.100.0/24`, `10.x.y.z`, `example.org`) in fixtures and reports.

## Security Issues

Do not open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) to submit a private advisory.
