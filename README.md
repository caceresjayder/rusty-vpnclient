<p align="center">
  <img src="docs/logo.png" alt="Rusty VPNClient Logo" width="128" height="128"/>
</p>

<h1 align="center">Rusty VPNClient</h1>

<p align="center">
  <strong>100% Pure-Rust multi-provider Linux VPN client with per-app cgroup v2 isolation, mapped subnets, Full PC routing, native GUI, and GNOME top-bar tray widget.</strong>
</p>

<p align="center">
  <a href="https://github.com/caceresjayder/rusty-vpnclient/actions/workflows/ci.yml"><img src="https://github.com/caceresjayder/rusty-vpnclient/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://github.com/caceresjayder/rusty-vpnclient/actions/workflows/release.yml"><img src="https://github.com/caceresjayder/rusty-vpnclient/actions/workflows/release.yml/badge.svg" alt="Release"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"/></a>
</p>

---

**Rusty VPNClient** (`rusty-vpnclient`) unifies **5 pure-Rust VPN engines** behind one fast, self-contained Linux binary—zero external VPN client packages required. Choose whether to route **only selected applications** (via cgroup v2 + `nftables`), **specific internal subnets for all apps**, or **your entire PC** with one click.

---

## Supported Pure-Rust Providers

| Provider | CLI / Config Slug | Wire Protocol | Auth / 2FA | Works With |
| :--- | :--- | :--- | :--- | :--- |
| **FortiGate SSL-VPN** | `fortinet` | HTTPS + `0x5050` PPP LCP/IPCP | User/Pass, Realm, OTP & Push, Cookie, Cert Pin | FortiGate appliances |
| **WireGuard** | `wireguard` | Noise_IKpsk2 (`boringtun`) over UDP | PrivateKey + optional PresharedKey + `.conf` import | ProtonVPN, Mullvad, Surfshark, IVPN, NordLynx, custom WG |
| **Cisco AnyConnect** | `anyconnect` | `<config-auth>` XML + `STF\x01` CSTP | User/Pass, Group, 2FA/OTP, Cookie, Cert Pin | Cisco ASA/FTD, OpenConnect Server (`ocserv`) |
| **Palo Alto GlobalProtect** | `globalprotect` | `.esp` XML/`<jnlp>` + `0x1a2b3c4d` SSL | User/Pass, Portal/Gateway discovery, Domain, 2FA | Palo Alto GlobalProtect Portals & Gateways |
| **F5 BIG-IP APM** | `f5` | `/my.policy` + `/myvpn` PPP (length / HDLC) | User/Pass, 2FA Challenge, `MRHSession` Cookie | F5 BIG-IP Access Policy Manager |

---

## Quick Install (Latest Release)

Install the latest release (`x86_64` or `aarch64` Linux) with SHA-256 checksum verification:

```sh
curl -fsSL https://github.com/caceresjayder/rusty-vpnclient/releases/latest/download/install.sh | sh
```

This downloads the verified release tarball from GitHub Releases and runs `rusty-vpnclient install`, setting up:
1. `/usr/local/bin/rusty-vpnclient`
2. The persistent systemd background daemon (`rusty-vpnclient.service`) for passwordless UI/CLI control & auto-reconnect
3. The desktop application launcher (`rusty-vpnclient.desktop`) & original SVG icon ([logo.svg](assets/logo.svg))
4. The Ubuntu GNOME top-bar tray widget (`rusty-vpnclient tray`) + login autostart (`~/.config/autostart/rusty-vpnclient-tray.desktop`)

### Debian / Ubuntu (`.deb` Package)

Download the `.deb` for your architecture from [GitHub Releases](https://github.com/caceresjayder/rusty-vpnclient/releases/latest) (`amd64` or `arm64`) and install with `apt`:

```sh
sudo apt install ./rusty-vpnclient_0.1.1_amd64.deb
```

### Standalone Binary (Direct Download)

Every release also publishes stripped standalone binaries (`rusty-vpnclient-x86_64-unknown-linux-gnu` and `rusty-vpnclient-aarch64-unknown-linux-gnu`):

```sh
curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/caceresjayder/rusty-vpnclient/releases/latest/download/rusty-vpnclient-x86_64-unknown-linux-gnu
curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/caceresjayder/rusty-vpnclient/releases/latest/download/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
chmod +x rusty-vpnclient-x86_64-unknown-linux-gnu
sudo ./rusty-vpnclient-x86_64-unknown-linux-gnu install
```

### Windows 10 / 11 (`x86_64`)

Download `rusty-vpnclient-x86_64-pc-windows-msvc.zip` from [GitHub Releases](https://github.com/caceresjayder/rusty-vpnclient/releases/latest) (contains `rusty-vpnclient.exe` and `wintun.dll`), extract it, and run from an elevated PowerShell prompt to install the Windows Service (`RustyVPNClient`), Start Menu shortcut, and Win32 system tray widget:

```powershell
.\rusty-vpnclient.exe install
.\rusty-vpnclient.exe ui
```

On Windows, Rusty VPNClient supports **Full PC routing**, **Mapped Subnets** (`mapped_cidrs` / `--map-cidr`), and **Split Tunnel** via **Wintun** + Windows IP Helper routes, stores credentials in **Windows Credential Manager**, and supports manual `check-update` / `self-update`.

### Installer Options

- **Pin a specific version**:
  ```sh
  curl -fsSL https://github.com/caceresjayder/rusty-vpnclient/releases/latest/download/install.sh | RUSTY_VPNCLIENT_VERSION=v0.1.0 sh
  ```
- **Binary-only install (no `sudo`, `~/.local/bin/rusty-vpnclient`)**:
  ```sh
  curl -fsSL https://github.com/caceresjayder/rusty-vpnclient/releases/latest/download/install.sh | RUSTY_VPNCLIENT_BIN_ONLY=1 sh
  ```
- **Uninstall everything** (daemon, desktop launcher, tray autostart, and binary):
  ```sh
  sudo rusty-vpnclient uninstall
  ```
- **Manual Update Check & Self-Update**:
  ```sh
  rusty-vpnclient check-update      # manually check GitHub Releases (no background polling)
  rusty-vpnclient self-update       # download, verify SHA-256, and update binary / .deb + daemon
  ```
  You can also check and install updates manually from **Status & Logs** in the GUI or **"Check for Updates"** in the GNOME top-bar tray menu.

---

## Screenshots

### Multi-Provider Connection & Routing Scope (`rusty-vpnclient ui`)
Pick your **VPN Provider**, import WireGuard `.conf` profiles or enter enterprise gateway credentials, pin SHA-256 TLS certificates, and toggle **Routing Scope** (`Selected apps only` vs `Entire PC`) and **Mapped VPN Subnets**:

![Connection Tab](docs/screenshots/connection.png)

### Apps & Isolation
Launch commands directly in the isolated VPN cgroup, manage favorite apps, or attach/detach already-running PIDs:

![Apps and Isolation Tab](docs/screenshots/apps.png)

### Status, Daemon & Top-Bar Widget Controls
Inspect provider telemetry, daemon state, live TX/RX metrics, install/update the service & desktop launcher, or launch/autostart the GNOME top-bar widget:

![Status and Logs Tab](docs/screenshots/status.png)

---

## Features

- **100% Pure-Rust Engine (Zero External Binaries)**:
  - No `openfortivpn`, `wg-quick`, `openconnect`, `pppd`, or `openvpn` binaries required—the single statically linked-deps binary talks directly to TLS (`rustls` + `ring`), WireGuard Noise_IKpsk2 (`boringtun`), and Linux TUN/cgroup/nftables.
  - WireGuard `.conf` importer reads standard `[Interface]` / `[Peer]` files (including ProtonVPN, Mullvad, and Surfshark dual-stack configs) directly into the GUI or CLI `--wg-conf`.
- **Three Flexible Routing Modes (All Providers)**:
  1. **Per-App Isolation (Default)**: only apps launched with `rusty-vpnclient run` (or attached via GUI/CLI) enter `/sys/fs/cgroup/rusty-vpnclient` and route via the VPN.
  2. **Mapped VPN Subnets (`mapped_cidrs` / `--map-cidr`)**: route specific internal subnets or IPs (e.g., `10.10.0.0/16`) over the VPN for **all apps on your PC**, while everything else stays direct.
  3. **Full PC Routing (`route_all_host` / `--all-traffic`)**: route all host IPv4 traffic and DNS through the VPN while automatically preserving `localhost`, local LAN/Docker bridges, DHCP, and gateway TCP/UDP sockets (`SO_MARK` bypass).
- **Persistent Systemd Daemon (`rusty-vpnclient.service`)**:
  - Unix socket (`/run/rusty-vpnclient/control.sock`) authenticated by kernel `SO_PEERCRED` (only your UID and root allowed).
  - **Automatic Reconnect** with exponential backoff and cached session token/IP reuse while keeping the fail-closed `nftables` kill-switch active.
- **Native Desktop GUI & GNOME Top-Bar Widget**:
  - Passwords and WireGuard Private/Preshared keys are stored securely in GNOME Keyring / FreeDesktop Secret Service (`org.freedesktop.secrets`)—never written as plaintext to `config.toml`.
  - Connect/switch/disconnect profiles across any provider, toggle **Route Entire PC**, launch favorite VPN apps straight from the GNOME top bar, and manually check/install SHA-256 verified updates (script, `.deb`, and user installs).

---

## How It Works

```mermaid
flowchart LR
    AppVPN["Isolated App<br/>(/sys/fs/cgroup/rusty-vpnclient)"] -->|"socket cgroupv2 match"| Nft["nftables<br/>(table inet rusty_vpnclient)"]
    AppMapped["Any Host App<br/>(daddr in mapped_cidrs or Full PC)"] -->|"ip daddr / meta mark 0"| Nft
    DnsApp["DNS Query (:53)"] -->|"output_nat DNAT"| DnsFwd["Local DNS Forwarder<br/>(SO_BINDTODEVICE + SO_MARK)"]
    Nft -->|"fwmark 0x5650<br/>ip rule prio 100"| Table220["Routing Table 220<br/>(default dev rvpn0)"]
    DnsFwd --> Table220
    Table220 --> Tun["TUN Device (rvpn0)<br/>-> FortiGate / WireGuard / AnyConnect / GP / F5"]
    DaemonGw["Daemon Gateway Socket<br/>(bypass mark 0x5651)"] -->|"Host main table"| Wan["Physical NIC / Direct"]
```

- **No `main` routing table or `/etc/resolv.conf` edits**: VPN routes live strictly in `table 220` (`prio 100`, `fwmark 0x5650`), sitting cleanly alongside Tailscale (`0x80000`) and external WireGuard (`0x493e0`) interfaces.
- **Fail-closed leak protection**: `postrouting_filter` drops any marked packet attempting to exit outside `lo`/`rvpn0`, while `output_filter` blocks IPv6 leaks and the local DNS forwarder answers `AAAA` queries with empty `NODATA`.

---

## System Requirements

- **Linux**: kernel with **cgroup v2** unified hierarchy (`/sys/fs/cgroup`), **TUN** device (`/dev/net/tun`), **`nftables`** (`nft`), **`iproute2`** (`ip`), **`systemd`**, FreeDesktop Secret Service (`gnome-keyring-daemon` or KeePassXC) for GUI keyring, and an SNI host (such as `ubuntu-appindicators`) for the GNOME top-bar widget.
- **Windows 10 / 11 (`x86_64`)**: **Wintun** (`wintun.dll`, bundled in the release `.zip`) and Administrator privileges (or the installed `RustyVPNClient` Windows Service) to create the Wintun adapter and configure IP Helper routes. Supports Full PC routing, Mapped Subnets (`mapped_cidrs`), and Split Tunnel (per-app cgroup v2 isolation is Linux-only).

---

## Usage

### Desktop GUI & Top-Bar Tray

Launch as your normal user (never with `sudo`):

```sh
rusty-vpnclient ui        # open full GUI
rusty-vpnclient tray &    # start GNOME top-bar widget (auto-started after `install`)
```

1. Select a **VPN Provider** (`FortiGate`, `WireGuard`, `AnyConnect`, `GlobalProtect`, or `F5 BIG-IP`).
2. Fill gateway credentials (or click **Import WireGuard .conf...** for WireGuard configs) with **Remember securely in System Keyring** checked.
3. Choose **Routing Scope** (`Selected apps only` or `Entire PC`) and optional **Mapped VPN Subnets** (e.g. `10.10.0.0/16`).
4. Click **Save & Connect**, then launch or attach apps from **Apps & Isolation** or the GNOME top bar.

### CLI Commands

| Command | Root needed? | Description |
| :--- | :--- | :--- |
| `sudo rusty-vpnclient install` | Yes | Install `/usr/local/bin/rusty-vpnclient`, `rusty-vpnclient.service`, `.desktop` UI entry, and tray autostart + start tray |
| `sudo rusty-vpnclient uninstall` | Yes | Remove daemon, UI launcher, tray autostart, and binary (`--keep-binary` preserves binary) |
| `rusty-vpnclient ui` | No | Open the native desktop GUI |
| `rusty-vpnclient tray` | No | Run the Ubuntu GNOME top-bar system tray indicator |
| `rusty-vpnclient install-desktop` | No | Install only `~/.local/share/applications/rusty-vpnclient.desktop` and icon |
| `rusty-vpnclient install-tray-autostart` | No | Enable tray login autostart (`~/.config/autostart/rusty-vpnclient-tray.desktop`) |
| `rusty-vpnclient uninstall-tray-autostart` | No | Disable tray login autostart |
| `sudo rusty-vpnclient up [GATEWAY] [FLAGS]` | Yes | Connect foreground daemon (`--provider`, `--wg-conf`, `--all-traffic`, `--map-cidr`, `--split`, `--route`, `--trusted-cert`, `-u`) |
| `rusty-vpnclient run -- <CMD...>` | No | Launch a command inside the isolated VPN cgroup |
| `rusty-vpnclient attach <PID>` | No | Move an existing PID (and children unless `--no-tree`) into the VPN cgroup |
| `rusty-vpnclient detach <PID>` | No | Move an existing PID (and children unless `--no-tree`) out of the VPN cgroup |
| `rusty-vpnclient ps` | No | List processes currently inside the VPN cgroup |
| `rusty-vpnclient status` | No | Show provider, tunnel status, IP, DNS forwarder, mapped subnets, and TX/RX counters |
| `rusty-vpnclient down` | No | Gracefully disconnect and restore clean host state |
| `sudo rusty-vpnclient cleanup` | Yes | Clean up stale kernel state (`nftables`, `table 220`, TUN, cgroup) after a crash |
| `rusty-vpnclient init` | No | Write starter `~/.config/rusty-vpnclient/config.toml` (permissions `0600`) |
| `rusty-vpnclient check-update` | No | Manually check GitHub Releases for a newer version (`--json` supported) |
| `rusty-vpnclient self-update` | If system install | Download, SHA-256 verify, and apply release update (`--version`, `--bin-only`, `--pkexec`, `--yes`) |

### Examples

```sh
# 1. FortiGate corporate VPN with mapped subnet (no full PC routing):
sudo rusty-vpnclient up --provider fortinet vpn.company.com:10443 -u alice --map-cidr 10.10.0.0/16
rusty-vpnclient run curl -s https://ifconfig.me          # exits through VPN
curl -s https://ifconfig.me                             # exits through your normal ISP

# 2. WireGuard (.conf from ProtonVPN / Mullvad / Surfshark / custom):
sudo rusty-vpnclient up --wg-conf ~/Downloads/mullvad-se.conf
rusty-vpnclient run firefox --no-remote -P vpn

# 3. Cisco AnyConnect / Palo Alto GlobalProtect / F5 BIG-IP:
sudo rusty-vpnclient up --provider anyconnect vpn.eu.company.com -u alice --realm Employees
sudo rusty-vpnclient up --provider globalprotect gp.company.com -u alice --all-traffic
sudo rusty-vpnclient up --provider f5 bigip.company.com -u alice
```

---

## Configuration (`~/.config/rusty-vpnclient/config.toml`)

See [examples/config.toml](examples/config.toml) for a multi-provider template. Passwords and WireGuard keys are stored in the system keyring via `oo7` and stripped whenever `rusty-vpnclient` writes `config.toml` (mode `0600`).

| Key | Default | Description |
| :--- | :--- | :--- |
| `provider` | `"fortinet"` | `"fortinet"`, `"wireguard"`, `"anyconnect"`, `"globalprotect"`, or `"f5"` |
| `host` | — | Gateway hostname or WireGuard endpoint IP |
| `port` | `443` / `51820` | Gateway HTTPS port (`443`) or WireGuard UDP port (`51820`) |
| `username` | — | VPN username (TLS providers) |
| `realm` | `None` | FortiGate realm, AnyConnect group, or GlobalProtect domain |
| `trusted_cert` | `None` | Pinned SHA-256 hex fingerprint of gateway leaf certificate |
| `insecure` | `false` | Skip TLS certificate verification (not recommended) |
| `wireguard.*` | — | WireGuard `address`, `peer_public_key`, `dns_servers`, `allowed_ips`, `persistent_keepalive` |
| `route_all_host` | `false` | `true` routes entire PC through VPN; `false` routes selected apps + `mapped_cidrs` |
| `mapped_cidrs` | `[]` | IPv4 CIDRs/IPs routed via VPN for all host apps (e.g. `["10.10.0.0/16"]`) |
| `split_tunnel` | `false` | `false` = full-tunnel; `true` = only gateway split routes / `allowed_ips` + `extra_routes` + `mapped_cidrs` |
| `extra_routes` | `[]` | Extra IPv4 CIDRs routed when `split_tunnel = true` |
| `dns_capture` | `"resolv"` | `"resolv"` (captured systemd-resolved/resolv.conf servers), `"all"`, or `"none"` |
| `allow_ipv6` | `false` | `false` blocks IPv6 leaks & `AAAA` DNS answers |
| `auto_reconnect` | `true` | Automatically reconnect on drops while keeping the kill-switch active |
| `mtu` | `1354` / `1420` | Tunnel MTU (`576..=9000`) |
| `iface` / `cgroup` / `table` / `fwmark` / `rule_prio` | `rvpn0` / `rusty-vpnclient` / `220` / `0x5650` / `100` | Kernel isolation parameters |

---

## Building from Source & Cutting a Release

### Local Build

Requires a stable Rust toolchain (`rustc` / `cargo`):

```sh
git clone https://github.com/caceresjayder/rusty-vpnclient.git
cd rusty-vpnclient
cargo build --release
sudo ./target/release/rusty-vpnclient install
```

### Automated GitHub Releases

CI (`.github/workflows/ci.yml`) runs `sh -n` + `shellcheck`, `cargo fmt --check`, `cargo check --all-targets`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` on every push to `main` and pull request.

Tagging a version triggers `.github/workflows/release.yml` to build and publish SLSA provenance-attested assets for `x86_64-unknown-linux-gnu` (`amd64`, `ubuntu-24.04`) and `aarch64-unknown-linux-gnu` (`arm64`, `ubuntu-24.04-arm`): standalone stripped binaries, `.tar.gz` archives, `.deb` packages, `SHA256SUMS.txt`, and `install.sh`:

```sh
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

---

## Security & Trademarks

- Root privileges remain confined to the network/cgroup daemon; desktop apps run strictly unprivileged via `rusty-vpnclient run`.
- Unix control socket `/run/rusty-vpnclient/control.sock` is `0660` owned by your UID and double-checked per connection with `SO_PEERCRED`.
- `rusty-vpnclient attach` / `detach` verify `/proc/<pid>` UID ownership when called by non-root.
- Secrets (passwords, WireGuard private & preshared keys) are stored in the user's Secret Service keyring or passed over stdin/env—never CLI arguments or `config.toml`.
- **Trademark & Affiliation Notice**: *FortiGate*, *Cisco AnyConnect*, *Palo Alto GlobalProtect*, *F5 BIG-IP*, *WireGuard*, *ProtonVPN*, *Mullvad*, and *Surfshark* are trademarks of their respective owners. **Rusty VPNClient** is an independent, unofficial open-source project not affiliated with or endorsed by any VPN vendor.
