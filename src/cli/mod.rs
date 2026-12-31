pub mod commands;
pub mod scoped_launcher;
pub mod update;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

use rusty_vpnclient::config::{
    default_user_config_path, invoking_user_identity, load_config, passwd_info_for_uid,
    resolve_config_path, select_profile, uid_gid_for_username, DnsCaptureMode, ProfileConfig,
    VpnProvider, DEFAULT_SOCKET_PATH,
};
use rusty_vpnclient::systemd::DEFAULT_INSTALL_BIN;
use rusty_vpnclient::ui::desktop::{
    install_desktop_entry, install_tray_autostart, uninstall_tray_autostart,
};
use rusty_vpnclient::ui::{run_ui, UiTab};

#[derive(Debug, Parser)]
#[command(
    name = "rusty-vpnclient",
    version,
    about = "Pure-Rust multi-provider Linux VPN client with per-app cgroup v2 isolation"
)]
pub struct Cli {
    /// Path to TOML config file (default: ~/.config/rusty-vpnclient/config.toml)
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Config profile name
    #[arg(short, long, global = true, value_name = "NAME")]
    pub profile: Option<String>,

    /// Override Unix control socket path
    #[arg(long, global = true, value_name = "PATH")]
    pub socket: Option<PathBuf>,

    /// Enable verbose debug logging
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Install binary, persistent daemon (`rusty-vpnclient.service`), desktop UI launcher, and GNOME top-bar tray widget
    Install(InstallDaemonArgs),

    /// Remove daemon, desktop UI launcher, top-bar tray autostart, and installed binary
    Uninstall(UninstallArgs),

    /// Launch the native desktop GUI to manage profiles, providers, credentials, and VPN apps
    Ui(UiArgs),

    /// Run the Ubuntu GNOME top-bar system tray indicator to connect profiles & launch apps
    Tray,

    /// Install a desktop launcher (.desktop) and icon for `rusty-vpnclient ui`
    InstallDesktop,

    /// Enable automatic startup of the top-bar tray widget on desktop login
    InstallTrayAutostart,

    /// Disable automatic startup of the top-bar tray widget on desktop login
    UninstallTrayAutostart,

    /// Run persistent background control daemon with auto-reconnect (used by systemd, requires root)
    Daemon(DaemonArgs),

    /// Install and enable the persistent systemd daemon (`rusty-vpnclient.service`) for passwordless UI control
    InstallDaemon(InstallDaemonArgs),

    /// Stop, disable, and remove the persistent systemd daemon (`rusty-vpnclient.service`)
    UninstallDaemon,

    /// Connect to a VPN gateway/peer and start per-app isolation daemon (requires sudo)
    Up(Box<UpArgs>),

    /// Launch a command inside the isolated VPN cgroup (no sudo required)
    Run(RunArgs),

    /// Move an existing PID (and its child processes by default) into the VPN cgroup
    Attach(AttachArgs),

    /// Move an existing PID (and its child processes by default) out of the VPN cgroup
    Detach(DetachArgs),

    /// List processes currently inside the VPN cgroup
    Ps,

    /// Show active tunnel status, provider, IP, DNS, and byte counters
    Status,

    /// Gracefully disconnect and tear down the running rusty-vpnclient daemon
    Down,

    /// Idempotently clean stale nftables/ip-rule/route/TUN/cgroup after an unclean kill (requires sudo)
    Cleanup(CleanupArgs),

    /// Create a starter ~/.config/rusty-vpnclient/config.toml (permissions 0600)
    Init(InitArgs),

    /// Manually check GitHub Releases for a newer version of rusty-vpnclient
    CheckUpdate(CheckUpdateArgs),

    /// Download, verify, and install an update from GitHub Releases
    SelfUpdate(Box<SelfUpdateArgs>),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProviderArg {
    Fortinet,
    Wireguard,
    Anyconnect,
    Globalprotect,
    F5,
}

impl From<ProviderArg> for VpnProvider {
    fn from(v: ProviderArg) -> Self {
        match v {
            ProviderArg::Fortinet => VpnProvider::Fortinet,
            ProviderArg::Wireguard => VpnProvider::WireGuard,
            ProviderArg::Anyconnect => VpnProvider::AnyConnect,
            ProviderArg::Globalprotect => VpnProvider::GlobalProtect,
            ProviderArg::F5 => VpnProvider::F5,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DnsCaptureArg {
    Resolv,
    All,
    None,
}

impl From<DnsCaptureArg> for DnsCaptureMode {
    fn from(v: DnsCaptureArg) -> Self {
        match v {
            DnsCaptureArg::Resolv => DnsCaptureMode::Resolv,
            DnsCaptureArg::All => DnsCaptureMode::All,
            DnsCaptureArg::None => DnsCaptureMode::None,
        }
    }
}

#[derive(Debug, Args)]
pub struct UpArgs {
    /// VPN provider protocol (overrides config profile)
    #[arg(long, value_enum)]
    pub provider: Option<ProviderArg>,

    /// VPN gateway / WireGuard endpoint host[:port] (overrides config profile)
    #[arg(value_name = "GATEWAY")]
    pub gateway: Option<String>,

    /// VPN gateway / WireGuard endpoint host[:port]
    #[arg(long, value_name = "HOST[:PORT]")]
    pub host: Option<String>,

    /// Import WireGuard settings & keys directly from a `.conf` file
    #[arg(long, value_name = "PATH")]
    pub wg_conf: Option<PathBuf>,

    /// WireGuard local interface IPv4 address/CIDR (e.g. 10.66.0.2/32)
    #[arg(long, value_name = "CIDR")]
    pub wg_address: Option<String>,

    /// WireGuard peer public key (Base64)
    #[arg(long, value_name = "BASE64")]
    pub wg_peer_public_key: Option<String>,

    /// WireGuard private key (Base64; exposed in process list/env — prefer keyring or config)
    #[arg(long, env = "RUSTY_VPNCLIENT_WG_PRIVATE_KEY")]
    pub wg_private_key: Option<String>,

    /// Optional WireGuard preshared key (Base64; exposed in process list/env — prefer keyring or config)
    #[arg(long, env = "RUSTY_VPNCLIENT_WG_PRESHARED_KEY")]
    pub wg_preshared_key: Option<String>,

    /// WireGuard DNS IPv4 server (repeatable)
    #[arg(long = "wg-dns", value_name = "IP")]
    pub wg_dns: Vec<String>,

    /// WireGuard AllowedIPs IPv4 CIDR (repeatable)
    #[arg(long = "wg-allowed-ip", value_name = "CIDR")]
    pub wg_allowed_ips: Vec<String>,

    /// WireGuard persistent keepalive interval in seconds
    #[arg(long, value_name = "SECS")]
    pub wg_keepalive: Option<u16>,

    /// VPN username
    #[arg(short, long, env = "RUSTY_VPNCLIENT_USERNAME")]
    pub username: Option<String>,

    /// VPN password (omit to prompt securely or pass --password-stdin)
    #[arg(long, env = "RUSTY_VPNCLIENT_PASSWORD")]
    pub password: Option<String>,

    /// Read VPN password from the first line of stdin (avoids exposing it in ps/env)
    #[arg(long)]
    pub password_stdin: bool,

    /// Optional FortiGate realm, AnyConnect group, or GlobalProtect domain
    #[arg(long)]
    pub realm: Option<String>,

    /// Optional 2FA / OTP token code (omit to prompt on challenge)
    #[arg(long)]
    pub otp: Option<String>,

    /// Pre-obtained session cookie / token (skips interactive login)
    #[arg(long, env = "RUSTY_VPNCLIENT_COOKIE")]
    pub cookie: Option<String>,

    /// Expected SHA-256 hex fingerprint of gateway TLS certificate
    #[arg(long, value_name = "SHA256")]
    pub trusted_cert: Option<String>,

    /// Skip TLS certificate verification (NOT recommended)
    #[arg(long)]
    pub insecure: bool,

    /// Linux TUN interface name
    #[arg(long)]
    pub iface: Option<String>,

    /// Linux cgroup v2 name under /sys/fs/cgroup/
    #[arg(long)]
    pub cgroup: Option<String>,

    /// Dedicated Linux policy routing table ID
    #[arg(long)]
    pub table: Option<u32>,

    /// Packet fwmark (hex e.g. 0x5650 or decimal)
    #[arg(long, value_parser = parse_u32_hex_or_dec)]
    pub fwmark: Option<u32>,

    /// Policy ip rule priority
    #[arg(long)]
    pub rule_prio: Option<u32>,

    /// DNS capture mode for isolated apps
    #[arg(long, value_enum)]
    pub dns_capture: Option<DnsCaptureArg>,

    /// Fallback to public DNS (1.1.1.1 / 8.8.8.8) when VPN DNS returns NXDOMAIN for public domains
    #[arg(long)]
    pub dns_fallback_on_nxdomain: bool,

    /// Disable public DNS fallback when VPN DNS returns NXDOMAIN
    #[arg(long, conflicts_with = "dns_fallback_on_nxdomain")]
    pub no_dns_fallback_on_nxdomain: bool,

    /// Keep Tailscale peers (100.64.0.0/10, fd7a:115c:a1e0::/48) & MagicDNS direct in Full-PC mode (default)
    #[arg(long)]
    pub bypass_tailscale: bool,

    /// Do not exempt Tailscale traffic in Full-PC mode
    #[arg(long, conflicts_with = "bypass_tailscale")]
    pub no_bypass_tailscale: bool,

    /// Route the entire PC through the VPN instead of only selected apps
    #[arg(long)]
    pub all_traffic: bool,

    /// Only route VPN subnets/routes through the VPN for isolated apps (default: full-tunnel for isolated apps)
    #[arg(long)]
    pub split: bool,

    /// Additional IPv4 CIDR route to push via VPN in split mode (repeatable)
    #[arg(long = "route", value_name = "CIDR")]
    pub routes: Vec<String>,

    /// IPv4 CIDR or IP routed through VPN for ALL host apps (repeatable, e.g. 10.10.0.0/16)
    #[arg(long = "map-cidr", value_name = "CIDR")]
    pub map_cidrs: Vec<String>,

    /// Allow IPv6 traffic & AAAA queries instead of blocking IPv6 leaks
    #[arg(long)]
    pub allow_ipv6: bool,

    /// Tunnel MTU
    #[arg(long)]
    pub mtu: Option<u16>,

    /// Internal JSON-line bridge over stdin/stdout for `rusty-vpnclient ui`
    #[arg(long, hide = true)]
    pub ui_bridge: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Command and arguments to execute inside the VPN cgroup
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub cmd: Vec<String>,
}

#[derive(Debug, Args)]
pub struct AttachArgs {
    /// Target process ID
    pub pid: u32,

    /// Only move the specified PID (do not include descendant processes)
    #[arg(long)]
    pub no_tree: bool,
}

#[derive(Debug, Args)]
pub struct DetachArgs {
    /// Target process ID
    pub pid: u32,

    /// Only move the specified PID (do not include descendant processes)
    #[arg(long)]
    pub no_tree: bool,
}

#[derive(Debug, Args)]
pub struct CleanupArgs {
    #[arg(long)]
    pub iface: Option<String>,
    #[arg(long)]
    pub cgroup: Option<String>,
    #[arg(long)]
    pub table: Option<u32>,
    #[arg(long, value_parser = parse_u32_hex_or_dec)]
    pub fwmark: Option<u32>,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Output path (defaults to ~/.config/rusty-vpnclient/config.toml)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Overwrite existing config file
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// UID allowed to control the daemon over the Unix socket
    #[arg(long)]
    pub allowed_uid: Option<u32>,

    /// GID for socket ownership
    #[arg(long)]
    pub allowed_gid: Option<u32>,
}

#[derive(Debug, Args)]
pub struct InstallDaemonArgs {
    /// Desktop username or numeric UID allowed to control the daemon (defaults to invoking sudo/pkexec user)
    #[arg(long)]
    pub user: Option<String>,

    /// Target binary path referenced by the systemd unit
    #[arg(long, default_value = DEFAULT_INSTALL_BIN)]
    pub binary: PathBuf,

    /// Do not copy the current executable to --binary (use --binary as-is)
    #[arg(long)]
    pub no_copy_binary: bool,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Desktop username or numeric UID whose desktop/autostart entries should be removed (defaults to invoking sudo/pkexec user)
    #[arg(long)]
    pub user: Option<String>,

    /// Installed binary path to remove
    #[arg(long, default_value = DEFAULT_INSTALL_BIN)]
    pub binary: PathBuf,

    /// Keep the installed binary on disk while removing service, UI launcher, and tray autostart
    #[arg(long)]
    pub keep_binary: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum UiTabArg {
    Connection,
    Apps,
    Status,
}

impl From<UiTabArg> for UiTab {
    fn from(v: UiTabArg) -> Self {
        match v {
            UiTabArg::Connection => UiTab::Connection,
            UiTabArg::Apps => UiTab::Apps,
            UiTabArg::Status => UiTab::StatusLogs,
        }
    }
}

#[derive(Debug, Args)]
pub struct UiArgs {
    /// Initial tab to display (internal/automation)
    #[arg(long, hide = true, value_enum)]
    pub tab: Option<UiTabArg>,
}

#[derive(Debug, Args)]
pub struct CheckUpdateArgs {
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SelfUpdateArgs {
    /// Target release version or tag (defaults to latest release)
    #[arg(long, value_name = "TAG")]
    pub version: Option<String>,

    /// Reinstall even if already running the target version
    #[arg(long)]
    pub force: bool,

    /// Allow installing a release without a verified Ed25519 signature or build-provenance attestation
    #[arg(long)]
    pub allow_unsigned: bool,

    /// Allow installing a release older than the currently running version
    #[arg(long)]
    pub allow_downgrade: bool,

    /// Skip interactive confirmation prompt
    #[arg(short, long)]
    pub yes: bool,

    /// Replace only the binary without running .deb or systemd install steps
    #[arg(long)]
    pub bin_only: bool,

    /// Use PolicyKit (`pkexec`) instead of `sudo` when root privileges are needed
    #[arg(long)]
    pub pkexec: bool,

    /// Internal: path to verified staged artifact (privileged helper mode)
    #[arg(long, hide = true)]
    pub apply_staged: Option<PathBuf>,

    /// Internal: expected SHA-256 hex digest of staged artifact
    #[arg(long, hide = true)]
    pub expected_sha256: Option<String>,

    /// Internal: install method slug (`deb`, `system-full`, `system-bin`, `user-bin`)
    #[arg(long, hide = true)]
    pub install_method: Option<String>,

    /// Internal: target binary path
    #[arg(long, hide = true)]
    pub target_bin: Option<PathBuf>,

    /// Internal: target desktop UID/username
    #[arg(long, hide = true)]
    pub user: Option<String>,

    /// Internal: release tag for root cryptographic re-verification
    #[arg(long, hide = true)]
    pub release_tag: Option<String>,

    /// Internal: release asset filename inside SHA256SUMS.txt
    #[arg(long, hide = true)]
    pub asset_name: Option<String>,

    /// Internal: path to staged SHA256SUMS.txt manifest
    #[arg(long, hide = true)]
    pub checksums_file: Option<PathBuf>,

    /// Internal: path to detached Ed25519 signature (SHA256SUMS.txt.sig)
    #[arg(long, hide = true)]
    pub signature_file: Option<PathBuf>,

    /// Internal: path to Sigstore build-provenance attestation bundle JSON
    #[arg(long, hide = true)]
    pub attestation_bundle: Option<PathBuf>,
}

pub fn resolve_target_user(user_arg: Option<&str>) -> Result<(u32, u32)> {
    match user_arg {
        Some(u) => {
            if let Ok(uid) = u.parse::<u32>() {
                let (gid, _) = passwd_info_for_uid(uid)
                    .ok_or_else(|| anyhow::anyhow!("user UID {uid} does not exist in passwd"))?;
                Ok((uid, gid))
            } else {
                uid_gid_for_username(u)
            }
        }
        None => {
            let (uid, gid, _) = invoking_user_identity();
            Ok((uid, gid))
        }
    }
}

pub fn parse_u32_hex_or_dec(s: &str) -> std::result::Result<u32, String> {
    let t = s.trim();
    if let Some(hex_s) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex_s, 16).map_err(|e| format!("invalid hex integer '{s}': {e}"))
    } else {
        t.parse::<u32>()
            .map_err(|e| format!("invalid integer '{s}': {e}"))
    }
}

pub fn init_logging(verbose: bool) {
    let default_level = if verbose { "debug" } else { "info" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
}

pub fn load_selected_profile(cli: &Cli) -> Result<ProfileConfig> {
    if let Some(path) = resolve_config_path(cli.config.as_deref()) {
        let cfg = load_config(&path)?;
        select_profile(&cfg, cli.profile.as_deref())
    } else {
        if let Some(cfg_path) = &cli.config {
            bail!("config file {} not found", cfg_path.display());
        }
        if let Some(ref p) = cli.profile {
            bail!("profile '{p}' requested, but no config file was found");
        }
        Ok(ProfileConfig::default())
    }
}

pub fn resolve_socket_path(cli: &Cli) -> Result<PathBuf> {
    if let Some(ref s) = cli.socket {
        return Ok(s.clone());
    }
    if resolve_config_path(cli.config.as_deref()).is_some()
        || cli.config.is_some()
        || cli.profile.is_some()
    {
        let prof = load_selected_profile(cli)?;
        return Ok(PathBuf::from(prof.socket_path));
    }
    Ok(PathBuf::from(DEFAULT_SOCKET_PATH))
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    init_logging(cli.verbose);

    if let Commands::Ui(args) = &cli.command {
        let cfg_path = match cli.config.clone().or_else(|| resolve_config_path(None)) {
            Some(p) => p,
            None => default_user_config_path()?,
        };
        let rt = Arc::new(tokio::runtime::Runtime::new()?);
        return run_ui(rt, cfg_path, cli.profile.clone(), args.tab.map(Into::into));
    }

    if matches!(cli.command, Commands::InstallDesktop) {
        let (desktop_path, icon_path) = install_desktop_entry()?;
        println!(
            "Installed desktop launcher:\n  Desktop entry: {}\n  Icon         : {}",
            desktop_path.display(),
            icon_path.display()
        );
        return Ok(());
    }

    if matches!(cli.command, Commands::InstallTrayAutostart) {
        let path = install_tray_autostart()?;
        println!(
            "Enabled top-bar tray login autostart:\n  Desktop entry: {}",
            path.display()
        );
        return Ok(());
    }

    if matches!(cli.command, Commands::UninstallTrayAutostart) {
        if uninstall_tray_autostart()? {
            println!("Disabled top-bar tray login autostart.");
        } else {
            println!("Top-bar tray login autostart was not enabled.");
        }
        return Ok(());
    }

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(commands::dispatch_async(cli))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_target_user_rejects_nonexistent_uid() {
        assert!(resolve_target_user(Some("4294967290")).is_err());
        let my_uid = unsafe { libc::getuid() };
        let (uid, _gid) = resolve_target_user(Some(&my_uid.to_string())).unwrap();
        assert_eq!(uid, my_uid);
    }

    #[test]
    fn test_resolve_socket_path_surfaces_missing_explicit_config() {
        let cli = Cli {
            config: Some(PathBuf::from("/nonexistent/rusty-vpnclient-test.toml")),
            profile: None,
            socket: None,
            verbose: false,
            command: Commands::Ps,
        };
        assert!(resolve_socket_path(&cli).is_err());
    }
}
