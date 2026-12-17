use std::io::{IsTerminal, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

use rusty_vpnclient::config::{
    default_user_config_path, init_config_file, invoking_user_identity, load_config,
    resolve_config_path, select_profile, uid_gid_for_username, DnsCaptureMode, VpnProvider,
    DEFAULT_CGROUP, DEFAULT_FWMARK, DEFAULT_IFACE, DEFAULT_SOCKET_PATH, DEFAULT_TABLE,
    DEFAULT_WG_MTU,
};
use rusty_vpnclient::daemon::{run_daemon, DaemonRunOptions};
use rusty_vpnclient::ipc::{
    send_ipc_request, ConnectionPhase, IpcRequest, IpcResponse, StatusInfo,
};
use rusty_vpnclient::net::cgroup::{collect_process_tree, list_scope_pids, pid_cgroup_path};
use rusty_vpnclient::net::cleanup_stale;
use rusty_vpnclient::providers::wireguard::config_parser::{
    apply_parsed_conf_to_profile, parse_wireguard_conf,
};
use rusty_vpnclient::service::{run_persistent_daemon, ServiceOptions};
use rusty_vpnclient::systemd::{
    install_all, install_daemon, uninstall_all, uninstall_daemon, DEFAULT_INSTALL_BIN,
};
use rusty_vpnclient::ui::apps::{
    current_exe_sanitized, ensure_browser_profile_dir, is_flatpak_command, is_portal_launcher,
    is_self_scoping_app_command, is_snap_command, rewrite_dbus_terminal_argv,
    unwrap_command_prefixes,
};
use rusty_vpnclient::ui::desktop::{
    install_desktop_entry, install_tray_autostart, uninstall_tray_autostart,
};
use rusty_vpnclient::ui::tray::run_tray;
use rusty_vpnclient::ui::{run_ui, UiTab};
use rusty_vpnclient::updater::{
    apply_staged_update, apply_staged_with_privilege, check_for_updates, check_for_updates_with,
    default_target_user_ids, detect_install_method, stage_update, validate_tag_name, ArchTarget,
    ElevationMethod, InstallMethod, SemVer, UpdaterEndpoints, CURRENT_VERSION,
};

#[derive(Debug, Parser)]
#[command(
    name = "rusty-vpnclient",
    version,
    about = "Pure-Rust multi-provider Linux VPN client with per-app cgroup v2 isolation"
)]
struct Cli {
    /// Path to TOML config file (default: ~/.config/rusty-vpnclient/config.toml)
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Config profile name
    #[arg(short, long, global = true, value_name = "NAME")]
    profile: Option<String>,

    /// Override Unix control socket path
    #[arg(long, global = true, value_name = "PATH")]
    socket: Option<PathBuf>,

    /// Enable verbose debug logging
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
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

    /// Download, SHA-256 verify, and install an update from GitHub Releases
    SelfUpdate(SelfUpdateArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProviderArg {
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
enum DnsCaptureArg {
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
struct UpArgs {
    /// VPN provider protocol (overrides config profile)
    #[arg(long, value_enum)]
    provider: Option<ProviderArg>,

    /// VPN gateway / WireGuard endpoint host[:port] (overrides config profile)
    #[arg(value_name = "GATEWAY")]
    gateway: Option<String>,

    /// VPN gateway / WireGuard endpoint host[:port]
    #[arg(long, value_name = "HOST[:PORT]")]
    host: Option<String>,

    /// Import WireGuard settings & keys directly from a `.conf` file
    #[arg(long, value_name = "PATH")]
    wg_conf: Option<PathBuf>,

    /// WireGuard local interface IPv4 address/CIDR (e.g. 10.66.0.2/32)
    #[arg(long, value_name = "CIDR")]
    wg_address: Option<String>,

    /// WireGuard peer public key (Base64)
    #[arg(long, value_name = "BASE64")]
    wg_peer_public_key: Option<String>,

    /// WireGuard private key (Base64)
    #[arg(long, env = "RUSTY_VPNCLIENT_WG_PRIVATE_KEY")]
    wg_private_key: Option<String>,

    /// Optional WireGuard preshared key (Base64)
    #[arg(long, env = "RUSTY_VPNCLIENT_WG_PRESHARED_KEY")]
    wg_preshared_key: Option<String>,

    /// WireGuard DNS IPv4 server (repeatable)
    #[arg(long = "wg-dns", value_name = "IP")]
    wg_dns: Vec<String>,

    /// WireGuard AllowedIPs IPv4 CIDR (repeatable)
    #[arg(long = "wg-allowed-ip", value_name = "CIDR")]
    wg_allowed_ips: Vec<String>,

    /// WireGuard persistent keepalive interval in seconds
    #[arg(long, value_name = "SECS")]
    wg_keepalive: Option<u16>,

    /// VPN username
    #[arg(short, long, env = "RUSTY_VPNCLIENT_USERNAME")]
    username: Option<String>,

    /// VPN password (omit to prompt securely)
    #[arg(long, env = "RUSTY_VPNCLIENT_PASSWORD")]
    password: Option<String>,

    /// Optional FortiGate realm, AnyConnect group, or GlobalProtect domain
    #[arg(long)]
    realm: Option<String>,

    /// Optional 2FA / OTP token code (omit to prompt on challenge)
    #[arg(long)]
    otp: Option<String>,

    /// Pre-obtained session cookie / token (skips interactive login)
    #[arg(long, env = "RUSTY_VPNCLIENT_COOKIE")]
    cookie: Option<String>,

    /// Expected SHA-256 hex fingerprint of gateway TLS certificate
    #[arg(long, value_name = "SHA256")]
    trusted_cert: Option<String>,

    /// Skip TLS certificate verification (NOT recommended)
    #[arg(long)]
    insecure: bool,

    /// Linux TUN interface name
    #[arg(long)]
    iface: Option<String>,

    /// Linux cgroup v2 name under /sys/fs/cgroup/
    #[arg(long)]
    cgroup: Option<String>,

    /// Dedicated Linux policy routing table ID
    #[arg(long)]
    table: Option<u32>,

    /// Packet fwmark (hex e.g. 0x5650 or decimal)
    #[arg(long, value_parser = parse_u32_hex_or_dec)]
    fwmark: Option<u32>,

    /// Policy ip rule priority
    #[arg(long)]
    rule_prio: Option<u32>,

    /// DNS capture mode for isolated apps
    #[arg(long, value_enum)]
    dns_capture: Option<DnsCaptureArg>,

    /// Fallback to public DNS (1.1.1.1 / 8.8.8.8) when VPN DNS returns NXDOMAIN for public domains
    #[arg(long)]
    dns_fallback_on_nxdomain: bool,

    /// Disable public DNS fallback when VPN DNS returns NXDOMAIN
    #[arg(long, conflicts_with = "dns_fallback_on_nxdomain")]
    no_dns_fallback_on_nxdomain: bool,

    /// Keep Tailscale peers (100.64.0.0/10, fd7a:115c:a1e0::/48) & MagicDNS direct in Full-PC mode (default)
    #[arg(long)]
    bypass_tailscale: bool,

    /// Do not exempt Tailscale traffic in Full-PC mode
    #[arg(long, conflicts_with = "bypass_tailscale")]
    no_bypass_tailscale: bool,

    /// Route the entire PC through the VPN instead of only selected apps
    #[arg(long)]
    all_traffic: bool,

    /// Only route VPN subnets/routes through the VPN for isolated apps (default: full-tunnel for isolated apps)
    #[arg(long)]
    split: bool,

    /// Additional IPv4 CIDR route to push via VPN in split mode (repeatable)
    #[arg(long = "route", value_name = "CIDR")]
    routes: Vec<String>,

    /// IPv4 CIDR or IP routed through VPN for ALL host apps (repeatable, e.g. 10.10.0.0/16)
    #[arg(long = "map-cidr", value_name = "CIDR")]
    map_cidrs: Vec<String>,

    /// Allow IPv6 traffic & AAAA queries instead of blocking IPv6 leaks
    #[arg(long)]
    allow_ipv6: bool,

    /// Tunnel MTU
    #[arg(long)]
    mtu: Option<u16>,

    /// Internal JSON-line bridge over stdin/stdout for `rusty-vpnclient ui`
    #[arg(long, hide = true)]
    ui_bridge: bool,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Command and arguments to execute inside the VPN cgroup
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    cmd: Vec<String>,
}

#[derive(Debug, Args)]
struct AttachArgs {
    /// Target process ID
    pid: u32,

    /// Only move the specified PID (do not include descendant processes)
    #[arg(long)]
    no_tree: bool,
}

#[derive(Debug, Args)]
struct DetachArgs {
    /// Target process ID
    pid: u32,

    /// Only move the specified PID (do not include descendant processes)
    #[arg(long)]
    no_tree: bool,
}

#[derive(Debug, Args)]
struct CleanupArgs {
    #[arg(long)]
    iface: Option<String>,
    #[arg(long)]
    cgroup: Option<String>,
    #[arg(long)]
    table: Option<u32>,
    #[arg(long, value_parser = parse_u32_hex_or_dec)]
    fwmark: Option<u32>,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Output path (defaults to ~/.config/rusty-vpnclient/config.toml)
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Overwrite existing config file
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct DaemonArgs {
    /// UID allowed to control the daemon over the Unix socket
    #[arg(long)]
    allowed_uid: Option<u32>,

    /// GID for socket ownership
    #[arg(long)]
    allowed_gid: Option<u32>,
}

#[derive(Debug, Args)]
struct InstallDaemonArgs {
    /// Desktop username or numeric UID allowed to control the daemon (defaults to invoking sudo/pkexec user)
    #[arg(long)]
    user: Option<String>,

    /// Target binary path referenced by the systemd unit
    #[arg(long, default_value = DEFAULT_INSTALL_BIN)]
    binary: PathBuf,

    /// Do not copy the current executable to --binary (use --binary as-is)
    #[arg(long)]
    no_copy_binary: bool,
}

#[derive(Debug, Args)]
struct UninstallArgs {
    /// Desktop username or numeric UID whose desktop/autostart entries should be removed (defaults to invoking sudo/pkexec user)
    #[arg(long)]
    user: Option<String>,

    /// Installed binary path to remove
    #[arg(long, default_value = DEFAULT_INSTALL_BIN)]
    binary: PathBuf,

    /// Keep the installed binary on disk while removing service, UI launcher, and tray autostart
    #[arg(long)]
    keep_binary: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum UiTabArg {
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
struct UiArgs {
    /// Initial tab to display (internal/automation)
    #[arg(long, hide = true, value_enum)]
    tab: Option<UiTabArg>,
}

#[derive(Debug, Args)]
struct CheckUpdateArgs {
    /// Output machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SelfUpdateArgs {
    /// Target release version or tag (defaults to latest release)
    #[arg(long, value_name = "TAG")]
    version: Option<String>,

    /// Reinstall even if already running the target version
    #[arg(long)]
    force: bool,

    /// Skip interactive confirmation prompt
    #[arg(short, long)]
    yes: bool,

    /// Replace only the binary without running .deb or systemd install steps
    #[arg(long)]
    bin_only: bool,

    /// Use PolicyKit (`pkexec`) instead of `sudo` when root privileges are needed
    #[arg(long)]
    pkexec: bool,

    /// Internal: path to verified staged artifact (privileged helper mode)
    #[arg(long, hide = true)]
    apply_staged: Option<PathBuf>,

    /// Internal: expected SHA-256 hex digest of staged artifact
    #[arg(long, hide = true)]
    expected_sha256: Option<String>,

    /// Internal: install method slug (`deb`, `system-full`, `system-bin`, `user-bin`)
    #[arg(long, hide = true)]
    install_method: Option<String>,

    /// Internal: target binary path
    #[arg(long, hide = true)]
    target_bin: Option<PathBuf>,

    /// Internal: target desktop UID/username
    #[arg(long, hide = true)]
    user: Option<String>,
}

fn resolve_target_user(user_arg: Option<&str>) -> Result<(u32, u32)> {
    match user_arg {
        Some(u) => {
            if let Ok(uid) = u.parse::<u32>() {
                let gid = unsafe {
                    let pw = libc::getpwuid(uid as libc::uid_t);
                    if pw.is_null() {
                        uid
                    } else {
                        (*pw).pw_gid
                    }
                };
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

fn parse_u32_hex_or_dec(s: &str) -> std::result::Result<u32, String> {
    let t = s.trim();
    if let Some(hex_s) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex_s, 16).map_err(|e| format!("invalid hex integer '{s}': {e}"))
    } else {
        t.parse::<u32>()
            .map_err(|e| format!("invalid integer '{s}': {e}"))
    }
}

fn init_logging(verbose: bool) {
    let default_level = if verbose { "debug" } else { "info" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
}

fn load_selected_profile(cli: &Cli) -> Result<rusty_vpnclient::config::ProfileConfig> {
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
        Ok(rusty_vpnclient::config::ProfileConfig::default())
    }
}

fn resolve_socket_path(cli: &Cli) -> PathBuf {
    if let Some(ref s) = cli.socket {
        return s.clone();
    }
    if let Ok(prof) = load_selected_profile(cli) {
        return PathBuf::from(prof.socket_path);
    }
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

fn main() -> Result<()> {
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
    rt.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> Result<()> {
    match &cli.command {
        Commands::Ui(_)
        | Commands::InstallDesktop
        | Commands::InstallTrayAutostart
        | Commands::UninstallTrayAutostart => unreachable!(),

        Commands::Tray => {
            let cfg_path = match cli.config.clone().or_else(|| resolve_config_path(None)) {
                Some(p) => p,
                None => default_user_config_path()?,
            };
            run_tray(cfg_path, cli.socket.clone()).await
        }

        Commands::Daemon(args) => {
            let (def_uid, def_gid, _) = invoking_user_identity();
            let allowed_uid = args.allowed_uid.unwrap_or(def_uid);
            let allowed_gid = args.allowed_gid.unwrap_or(def_gid);
            let socket_path = resolve_socket_path(&cli);
            run_persistent_daemon(ServiceOptions {
                socket_path,
                allowed_uid,
                allowed_gid,
            })
            .await
        }

        Commands::Install(args) => {
            let (allowed_uid, allowed_gid) = resolve_target_user(args.user.as_deref())?;
            let socket_path = resolve_socket_path(&cli);
            let sock_str = socket_path.to_string_lossy().into_owned();
            let report = install_all(
                &args.binary,
                !args.no_copy_binary,
                allowed_uid,
                allowed_gid,
                &sock_str,
            )?;
            println!("Installed Rusty VPNClient (Daemon + Desktop UI + Top-Bar Tray):");
            println!("  Binary         : {}", report.binary.display());
            println!(
                "  Systemd daemon : rusty-vpnclient.service (socket={}, allowed_uid={})",
                report.socket_path, report.allowed_uid
            );
            println!(
                "  Desktop UI     : {} (icon: {})",
                report.desktop_entry.display(),
                report.icon_path.display()
            );
            println!("  Tray autostart : {}", report.tray_autostart.display());
            if report.stopped_ui_count > 0 {
                println!(
                    "  Stopped old UI : closed {} running window(s) before installing",
                    report.stopped_ui_count
                );
            }
            if report.tray_started {
                println!("  Top-bar tray   : running in your GNOME session");
            } else {
                println!("  Top-bar tray   : autostart enabled (run `rusty-vpnclient tray &` to start now if headless)");
            }
            Ok(())
        }

        Commands::Uninstall(args) => {
            let (allowed_uid, allowed_gid) = resolve_target_user(args.user.as_deref())?;
            uninstall_all(&args.binary, !args.keep_binary, allowed_uid, allowed_gid)?;
            println!(
                "Removed Rusty VPNClient daemon, desktop UI launcher, top-bar tray autostart{}.",
                if args.keep_binary {
                    ""
                } else {
                    ", and installed binary"
                }
            );
            Ok(())
        }

        Commands::InstallDaemon(args) => {
            let (allowed_uid, allowed_gid) = resolve_target_user(args.user.as_deref())?;
            let socket_path = resolve_socket_path(&cli);
            let sock_str = socket_path.to_string_lossy().into_owned();
            install_daemon(
                &args.binary,
                !args.no_copy_binary,
                allowed_uid,
                allowed_gid,
                &sock_str,
            )?;
            println!(
                "Installed and started rusty-vpnclient.service (binary={}, socket={}, allowed_uid={allowed_uid}).",
                args.binary.display(),
                sock_str
            );
            Ok(())
        }

        Commands::UninstallDaemon => {
            uninstall_daemon()?;
            println!("Stopped, disabled, and removed rusty-vpnclient.service.");
            Ok(())
        }

        Commands::Init(args) => {
            let path = match &args.output {
                Some(p) => p.clone(),
                None => default_user_config_path()?,
            };
            init_config_file(&path, args.force)?;
            println!("Created config template at {} (mode 0600)", path.display());
            Ok(())
        }

        Commands::Up(args) => {
            let mut prof = load_selected_profile(&cli)?;
            if let Some(ref wg_path) = args.wg_conf {
                let raw = std::fs::read_to_string(wg_path).with_context(|| {
                    format!("failed reading WireGuard config {}", wg_path.display())
                })?;
                let parsed = parse_wireguard_conf(&raw)?;
                apply_parsed_conf_to_profile(&parsed, &mut prof);
                prof.wireguard.private_key = Some(parsed.private_key);
                prof.wireguard.preshared_key = parsed.preshared_key;
            }
            if let Some(p) = args.provider {
                let new_p: VpnProvider = p.into();
                if prof.provider != new_p {
                    if prof.port == prof.provider.default_port() {
                        prof.port = new_p.default_port();
                    }
                    if prof.mtu == prof.provider.default_mtu() {
                        prof.mtu = new_p.default_mtu();
                    }
                    prof.provider = new_p;
                }
            }
            if let Some(ref s) = cli.socket {
                prof.socket_path = s.to_string_lossy().into_owned();
            }
            if let Some(gw) = args.host.as_ref().or(args.gateway.as_ref()) {
                prof.host = Some(gw.clone());
            }
            if let Some(ref a) = args.wg_address {
                prof.wireguard.address = Some(a.clone());
            }
            if let Some(ref pk) = args.wg_peer_public_key {
                prof.wireguard.peer_public_key = Some(pk.clone());
            }
            if let Some(ref privk) = args.wg_private_key {
                prof.wireguard.private_key = Some(privk.clone());
            }
            if let Some(ref psk) = args.wg_preshared_key {
                prof.wireguard.preshared_key = Some(psk.clone());
            }
            if !args.wg_dns.is_empty() {
                prof.wireguard.dns_servers = args.wg_dns.clone();
            }
            if !args.wg_allowed_ips.is_empty() {
                prof.wireguard.allowed_ips = args.wg_allowed_ips.clone();
            }
            if let Some(ka) = args.wg_keepalive {
                prof.wireguard.persistent_keepalive = Some(ka);
            }
            if let Some(ref u) = args.username {
                prof.username = Some(u.clone());
            }
            if let Some(ref p) = args.password {
                prof.password = Some(p.clone());
            }
            if let Some(ref r) = args.realm {
                prof.realm = Some(r.clone());
            }
            if let Some(ref cert) = args.trusted_cert {
                prof.trusted_cert = Some(cert.clone());
            }
            if args.insecure {
                prof.insecure = true;
            }
            if let Some(ref iface) = args.iface {
                prof.iface = iface.clone();
            }
            if let Some(ref cg) = args.cgroup {
                prof.cgroup = cg.clone();
            }
            if let Some(t) = args.table {
                prof.table = t;
            }
            if let Some(m) = args.fwmark {
                prof.fwmark = m;
            }
            if let Some(prio) = args.rule_prio {
                prof.rule_prio = prio;
            }
            if let Some(dc) = args.dns_capture {
                prof.dns_capture = dc.into();
            }
            if args.dns_fallback_on_nxdomain {
                prof.dns_fallback_on_nxdomain = true;
            } else if args.no_dns_fallback_on_nxdomain {
                prof.dns_fallback_on_nxdomain = false;
            }
            if args.bypass_tailscale {
                prof.bypass_tailscale = true;
            } else if args.no_bypass_tailscale {
                prof.bypass_tailscale = false;
            }
            if args.all_traffic {
                prof.route_all_host = true;
            }
            if args.split {
                prof.split_tunnel = true;
            }
            if !args.routes.is_empty() {
                prof.extra_routes.extend(args.routes.iter().cloned());
            }
            if !args.map_cidrs.is_empty() {
                prof.mapped_cidrs.extend(args.map_cidrs.iter().cloned());
            }
            if args.allow_ipv6 {
                prof.allow_ipv6 = true;
            }
            if let Some(mtu) = args.mtu {
                prof.mtu = mtu;
            } else if prof.provider == VpnProvider::WireGuard
                && args.wg_conf.is_none()
                && prof.mtu == 1354
            {
                prof.mtu = DEFAULT_WG_MTU;
            }

            let profile_name = if let Some(ref p) = cli.profile {
                p.clone()
            } else if let Some(path) = resolve_config_path(cli.config.as_deref()) {
                load_config(&path)
                    .ok()
                    .and_then(|c| c.default_profile)
                    .unwrap_or_else(|| "default".to_string())
            } else {
                "default".to_string()
            };

            run_daemon(DaemonRunOptions {
                profile_name,
                profile: prof,
                otp: args.otp.clone(),
                pre_cookie: args.cookie.clone(),
                ui_bridge: args.ui_bridge,
            })
            .await
        }

        Commands::Run(args) => {
            let unwrapped = unwrap_command_prefixes(&args.cmd);
            if unwrapped.argv.is_empty() {
                bail!("no executable command found after environment assignments");
            }
            let socket_path = resolve_socket_path(&cli);
            let exe = current_exe_sanitized()?;
            let shell = std::env::var("SHELL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "/bin/bash".to_string());

            if is_portal_launcher(&unwrapped.argv[0]) {
                eprintln!(
                    "warning: '{}' delegates via desktop D-Bus/portals and may escape per-app VPN isolation; launch the target app directly or enable Route Entire PC.",
                    unwrapped.argv[0]
                );
            }

            if let Some(rewritten) =
                rewrite_dbus_terminal_argv(&unwrapped.argv, &exe, &socket_path, &shell)
            {
                match send_ipc_request(&socket_path, &IpcRequest::DaemonState).await? {
                    IpcResponse::DaemonState(snap) => {
                        if !matches!(
                            snap.phase,
                            ConnectionPhase::Connected(_) | ConnectionPhase::Reconnecting { .. }
                        ) {
                            bail!("VPN is not connected; connect a VPN profile before launching a VPN terminal");
                        }
                    }
                    IpcResponse::Error { message } => bail!("{message}"),
                    _ => {}
                }
                let mut cmd = Command::new(&rewritten[0]);
                cmd.args(&rewritten[1..]);
                for (k, v) in &unwrapped.env_vars {
                    cmd.env(k, v);
                }
                let err = cmd.exec();
                return Err(anyhow::Error::new(err))
                    .with_context(|| format!("failed executing '{}'", rewritten[0]));
            }

            let caller_initial_cgroup = pid_cgroup_path(std::process::id());
            match send_ipc_request(&socket_path, &IpcRequest::JoinCgroup).await? {
                IpcResponse::Ok => {}
                IpcResponse::Error { message } => bail!("{message}"),
                other => bail!("unexpected IPC response: {other:?}"),
            }

            let prog = &unwrapped.argv[0];
            ensure_browser_profile_dir(&unwrapped.argv);

            if is_snap_command(prog)
                || is_flatpak_command(&unwrapped.argv)
                || is_self_scoping_app_command(&unwrapped.argv)
            {
                return run_scoped_command_in_cgroup(
                    prog,
                    &unwrapped.argv[1..],
                    &unwrapped.env_vars,
                    &socket_path,
                    caller_initial_cgroup.as_deref(),
                )
                .await;
            }

            let mut cmd = Command::new(prog);
            cmd.args(&unwrapped.argv[1..]);
            for (k, v) in &unwrapped.env_vars {
                cmd.env(k, v);
            }
            let err = cmd.exec();
            Err(anyhow::Error::new(err)).with_context(|| format!("failed executing '{prog}'"))
        }

        Commands::Attach(args) => {
            let socket_path = resolve_socket_path(&cli);
            match send_ipc_request(
                &socket_path,
                &IpcRequest::Attach {
                    pid: args.pid,
                    tree: !args.no_tree,
                },
            )
            .await?
            {
                IpcResponse::Ok => {
                    println!("Attached PID {} to VPN cgroup.", args.pid);
                    Ok(())
                }
                IpcResponse::Error { message } => bail!("{message}"),
                other => bail!("unexpected IPC response: {other:?}"),
            }
        }

        Commands::Detach(args) => {
            let socket_path = resolve_socket_path(&cli);
            let my_cgroup = pid_cgroup_path(std::process::id()).unwrap_or_default();
            match send_ipc_request(
                &socket_path,
                &IpcRequest::Detach {
                    pid: args.pid,
                    tree: !args.no_tree,
                    target_cgroup: my_cgroup,
                },
            )
            .await?
            {
                IpcResponse::Ok => {
                    println!("Detached PID {} from VPN cgroup.", args.pid);
                    Ok(())
                }
                IpcResponse::Error { message } => bail!("{message}"),
                other => bail!("unexpected IPC response: {other:?}"),
            }
        }

        Commands::Ps => {
            let socket_path = resolve_socket_path(&cli);
            match send_ipc_request(&socket_path, &IpcRequest::ListProcs).await? {
                IpcResponse::Procs { procs } => {
                    if procs.is_empty() {
                        println!("No processes currently in VPN cgroup.");
                    } else {
                        println!("{:<8} {:<18} CMDLINE", "PID", "COMM");
                        for p in procs {
                            println!("{:<8} {:<18} {}", p.pid, p.comm, p.cmdline);
                        }
                    }
                    Ok(())
                }
                IpcResponse::Error { message } => bail!("{message}"),
                other => bail!("unexpected IPC response: {other:?}"),
            }
        }

        Commands::Status => {
            let socket_path = resolve_socket_path(&cli);
            match send_ipc_request(&socket_path, &IpcRequest::DaemonState).await? {
                IpcResponse::DaemonState(snap) => {
                    let daemon_tag = if snap.persistent {
                        "persistent daemon"
                    } else {
                        "foreground daemon"
                    };
                    match snap.phase {
                        ConnectionPhase::Idle => {
                            println!("rusty-vpnclient: idle ({daemon_tag} ready)");
                        }
                        ConnectionPhase::Connecting {
                            profile_name,
                            gateway,
                        } => {
                            println!(
                                "rusty-vpnclient: connecting ({profile_name} -> {gateway}, {daemon_tag})"
                            );
                        }
                        ConnectionPhase::OtpRequired {
                            profile_name,
                            prompt,
                            ..
                        } => {
                            println!("rusty-vpnclient: awaiting 2FA ({profile_name}): {prompt}");
                        }
                        ConnectionPhase::CertUntrusted {
                            profile_name,
                            fingerprint,
                            ..
                        } => {
                            println!(
                                "rusty-vpnclient: untrusted gateway cert ({profile_name}): {fingerprint}"
                            );
                        }
                        ConnectionPhase::Reconnecting {
                            profile_name,
                            gateway,
                            attempt,
                            next_retry_secs,
                            last_error,
                        } => {
                            println!(
                                "rusty-vpnclient: reconnecting ({profile_name} -> {gateway}, attempt #{attempt}, retry in {next_retry_secs}s)"
                            );
                            println!("  Last error: {last_error}");
                            println!(
                                "  Kill-switch: active ({} processes in cgroup)",
                                snap.procs.len()
                            );
                        }
                        ConnectionPhase::Error {
                            profile_name,
                            message,
                        } => {
                            println!("rusty-vpnclient: error ({profile_name}): {message}");
                        }
                        ConnectionPhase::Connected(s) => {
                            print_status_info(&s, snap.reconnect_count, snap.auto_reconnect);
                        }
                    }
                    Ok(())
                }
                IpcResponse::Status(s) => {
                    print_status_info(&s, 0, false);
                    Ok(())
                }
                IpcResponse::Error { message } => bail!("{message}"),
                other => bail!("unexpected IPC response: {other:?}"),
            }
        }

        Commands::Down => {
            let socket_path = resolve_socket_path(&cli);
            match send_ipc_request(&socket_path, &IpcRequest::Disconnect).await? {
                IpcResponse::Ok => {
                    println!("Disconnect signal sent to rusty-vpnclient daemon.");
                    Ok(())
                }
                IpcResponse::Error { message } => bail!("{message}"),
                other => bail!("unexpected IPC response: {other:?}"),
            }
        }

        Commands::Cleanup(args) => {
            if unsafe { libc::geteuid() } != 0 {
                bail!("`rusty-vpnclient cleanup` requires root privileges (use `sudo rusty-vpnclient cleanup`)");
            }
            let prof = load_selected_profile(&cli).unwrap_or_default();
            let iface = args.iface.as_deref().unwrap_or(if prof.iface.is_empty() {
                DEFAULT_IFACE
            } else {
                &prof.iface
            });
            let cgroup = args.cgroup.as_deref().unwrap_or(if prof.cgroup.is_empty() {
                DEFAULT_CGROUP
            } else {
                &prof.cgroup
            });
            let table = args.table.unwrap_or(if prof.table == 0 {
                DEFAULT_TABLE
            } else {
                prof.table
            });
            let fwmark = args.fwmark.unwrap_or(if prof.fwmark == 0 {
                DEFAULT_FWMARK
            } else {
                prof.fwmark
            });
            let sock = cli
                .socket
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or(prof.socket_path);

            let (uid, _, _) = invoking_user_identity();
            cleanup_stale(iface, cgroup, table, fwmark, &sock, uid)?;
            println!("Cleaned up stale rusty-vpnclient resources (nftables, ip rule/table {table}, iface {iface}, cgroup {cgroup}).");
            Ok(())
        }

        Commands::CheckUpdate(args) => {
            let res = check_for_updates().await?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
                return Ok(());
            }
            println!("Current version : v{}", res.current_version);
            println!(
                "Latest version  : v{} ({})",
                res.latest_version, res.latest_tag
            );
            println!(
                "Install method  : {} ({})",
                res.install_method_label, res.binary_path
            );
            println!("Release asset   : {} ({})", res.asset_name, res.arch);
            println!("Release URL     : {}", res.release_url);
            if res.update_available {
                println!();
                println!(
                    "Update available: v{} -> v{}",
                    res.current_version, res.latest_version
                );
                if let Some(ref notes) = res.release_notes {
                    println!();
                    println!("Release notes:");
                    println!("{notes}");
                }
                println!();
                println!(
                    "Run `rusty-vpnclient self-update` to download, SHA-256 verify, and install."
                );
            } else {
                println!();
                println!("rusty-vpnclient is up to date.");
            }
            Ok(())
        }

        Commands::SelfUpdate(args) => {
            if let Some(ref staged_path) = args.apply_staged {
                let expected_sha256 = args
                    .expected_sha256
                    .as_deref()
                    .context("--expected-sha256 is required with --apply-staged")?;
                let method_slug = args
                    .install_method
                    .as_deref()
                    .context("--install-method is required with --apply-staged")?;
                let target_bin = args
                    .target_bin
                    .clone()
                    .context("--target-bin is required with --apply-staged")?;
                let install_method = InstallMethod::from_cli_slug(method_slug, target_bin)?;
                let (uid, gid) = resolve_target_user(args.user.as_deref())?;
                let report =
                    apply_staged_update(staged_path, expected_sha256, &install_method, uid, gid)?;
                println!(
                    "Applied update to {} (daemon restarted: {}, tray restarted: {}).",
                    install_method.binary_path().display(),
                    report.restarted_daemon,
                    report.restarted_tray
                );
                return Ok(());
            }

            let mut install_method = detect_install_method()?;
            if args.bin_only {
                let bin_path = install_method.binary_path().to_path_buf();
                install_method = if install_method.needs_root() {
                    InstallMethod::SystemInstall {
                        binary_path: bin_path,
                        daemon_installed: false,
                    }
                } else {
                    InstallMethod::UserBinary {
                        binary_path: bin_path,
                    }
                };
            }

            let arch = ArchTarget::current()?;
            let endpoints = UpdaterEndpoints::github_default();
            let current_sv = SemVer::parse(CURRENT_VERSION)?;

            let target_tag = if let Some(ref requested) = args.version {
                let tag = validate_tag_name(requested)?;
                let target_sv = SemVer::parse(&tag)?;
                if target_sv == current_sv && !args.force {
                    println!(
                        "rusty-vpnclient is already on v{} (pass --force to reinstall).",
                        CURRENT_VERSION
                    );
                    return Ok(());
                }
                tag
            } else {
                let check =
                    check_for_updates_with(&endpoints, install_method.clone(), arch).await?;
                if !check.update_available && !args.force {
                    println!(
                        "rusty-vpnclient v{} is already up to date (latest: {}).",
                        check.current_version, check.latest_tag
                    );
                    return Ok(());
                }
                check.latest_tag
            };

            let target_sv = SemVer::parse(&target_tag)?;
            let asset_name = install_method.asset_name(arch, &target_sv.to_string());
            println!("Update plan:");
            println!("  Version        : v{CURRENT_VERSION} -> v{target_sv} ({target_tag})");
            println!(
                "  Install method : {} ({})",
                install_method.display_label(),
                install_method.binary_path().display()
            );
            println!("  Asset          : {asset_name}");
            if matches!(
                install_method,
                InstallMethod::SystemInstall {
                    daemon_installed: true,
                    ..
                } | InstallMethod::DebianPackage { .. }
            ) {
                println!("  Note           : Active VPN sessions will disconnect while the daemon restarts.");
            }

            if !args.yes {
                if !std::io::stdin().is_terminal() {
                    bail!("confirmation required for self-update in non-interactive mode (pass --yes)");
                }
                print!("Proceed with download and installation? [y/N] ");
                std::io::stdout().flush().ok();
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                let ans = answer.trim().to_ascii_lowercase();
                if ans != "y" && ans != "yes" {
                    println!("Self-update cancelled.");
                    return Ok(());
                }
            }

            println!("Downloading {asset_name} and verifying SHA-256...");
            let staged =
                stage_update(&endpoints, &target_tag, install_method.clone(), arch).await?;
            println!("Verified SHA-256: {}", staged.sha256);

            let elevation = if !install_method.needs_root() || unsafe { libc::geteuid() } == 0 {
                ElevationMethod::Direct
            } else if args.pkexec {
                ElevationMethod::Pkexec
            } else {
                ElevationMethod::Sudo
            };
            let (uid, gid) = default_target_user_ids();
            let report = apply_staged_with_privilege(&staged, elevation, uid, gid)?;
            println!(
                "Updated rusty-vpnclient to v{} ({})! daemon restarted: {}, tray restarted: {}.",
                staged.version,
                install_method.display_label(),
                report.restarted_daemon,
                report.restarted_tray
            );
            Ok(())
        }
    }
}

fn print_status_info(s: &StatusInfo, reconnect_count: u32, auto_reconnect: bool) {
    println!("rusty-vpnclient: connected");
    if !s.provider.is_empty() {
        println!("  Provider  : {}", s.provider);
    }
    println!("  Gateway   : {}", s.gateway);
    println!(
        "  Interface : {} ({} -> {}, MTU {})",
        s.iface, s.local_ip, s.peer_ip, s.mtu
    );
    println!("  Mode      : {}", s.mode);
    if !s.mapped_cidrs.is_empty() {
        println!(
            "  Mapped    : {} (all host apps)",
            s.mapped_cidrs.join(", ")
        );
    }
    println!(
        "  DNS       : [{}] via 127.0.0.1:{}",
        if s.dns_servers.is_empty() {
            "fallback 1.1.1.1, 8.8.8.8".to_string()
        } else {
            s.dns_servers.join(", ")
        },
        s.dns_port
    );
    println!(
        "  Cgroup    : /sys/fs/cgroup/{} ({} processes)",
        s.cgroup, s.proc_count
    );
    println!(
        "  Uptime    : {}s (auto-reconnect: {}, reconnects: {})",
        s.uptime_secs,
        if auto_reconnect { "on" } else { "off" },
        reconnect_count
    );
    println!(
        "  Traffic   : TX {} bytes ({} pkts) | RX {} bytes ({} pkts)",
        s.tx_bytes, s.tx_packets, s.rx_bytes, s.rx_packets
    );
}

fn is_transient_app_scope(cg: &str) -> bool {
    let clean = cg.trim().trim_start_matches('/').trim_end_matches('/');
    let base = std::path::Path::new(clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    base.ends_with(".scope") && (base.starts_with("snap.") || base.starts_with("app-"))
}

fn is_bootstrap_comm(comm: &str) -> bool {
    matches!(
        comm,
        "snap"
            | "snap-confine"
            | "snap-exec"
            | "snap-update-ns"
            | "snap-discard-ns"
            | "snap-seccomp"
            | "snap-device-hel"
            | "flatpak"
            | "bwrap"
    )
}

fn ipc_is_disconnected_error(resp: &IpcResponse) -> bool {
    match resp {
        IpcResponse::Error { message } => message.to_ascii_lowercase().contains("not connected"),
        _ => false,
    }
}

/// Runs a Snap, Flatpak, or self-scoping app command while tracking any transient `.scope`
/// unit(s) it creates and moving processes back into the VPN cgroup without fighting later
/// manual `detach` or disconnect.
async fn run_scoped_command_in_cgroup(
    prog: &str,
    args: &[String],
    env_vars: &[(String, String)],
    socket_path: &std::path::Path,
    caller_initial_cgroup: Option<&str>,
) -> Result<()> {
    let mut cmd = Command::new(prog);
    cmd.args(args);
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed spawning '{prog}'"))?;
    let child_pid = child.id();
    let started = std::time::Instant::now();
    let caller_cg_norm = caller_initial_cgroup
        .map(|s| s.trim().trim_start_matches('/').trim_end_matches('/'))
        .filter(|s| !s.is_empty());

    let mut observed_scopes: Vec<String> = Vec::new();
    let mut attached_once = false;
    let mut last_scope_attach: Option<std::time::Instant> = None;
    let mut child_exit: Option<(std::process::ExitStatus, std::time::Instant)> = None;
    let mut stop_watching = false;

    loop {
        if child_exit.is_none() {
            if let Some(status) = child.try_wait()? {
                child_exit = Some((status, std::time::Instant::now()));
            }
        }

        if stop_watching {
            if let Some((status, _)) = child_exit {
                if !status.success() {
                    bail!("'{prog}' exited with {status}");
                }
                return Ok(());
            }
            let status = tokio::task::spawn_blocking(move || child.wait())
                .await
                .context("failed joining scoped app wait task")??;
            if !status.success() {
                bail!("'{prog}' exited with {status}");
            }
            return Ok(());
        }

        let tree = if child_exit.is_none() {
            collect_process_tree(child_pid)
        } else {
            Vec::new()
        };

        let any_bootstrap = tree.iter().any(|&p| {
            std::fs::read_to_string(format!("/proc/{p}/comm"))
                .map(|s| is_bootstrap_comm(s.trim()))
                .unwrap_or(false)
        });

        let mut tree_in_scope = false;
        for &p in &tree {
            if let Some(cg) = pid_cgroup_path(p) {
                let cg_norm = cg.trim().trim_start_matches('/').trim_end_matches('/');
                if caller_cg_norm == Some(cg_norm) {
                    continue;
                }
                if is_transient_app_scope(cg_norm) {
                    tree_in_scope = true;
                    if !observed_scopes.iter().any(|s| s == cg_norm) {
                        observed_scopes.push(cg_norm.to_string());
                    }
                }
            }
        }

        if !any_bootstrap {
            for scope in &observed_scopes {
                if !list_scope_pids(scope).unwrap_or_default().is_empty() {
                    match send_ipc_request(
                        socket_path,
                        &IpcRequest::AttachScope {
                            scope_cgroup: scope.clone(),
                        },
                    )
                    .await
                    {
                        Ok(ref resp) if ipc_is_disconnected_error(resp) => {
                            stop_watching = true;
                            break;
                        }
                        Ok(IpcResponse::Ok) => {
                            attached_once = true;
                            last_scope_attach = Some(std::time::Instant::now());
                        }
                        Err(_) => {
                            stop_watching = true;
                            break;
                        }
                        _ => {}
                    }
                }
            }

            if !stop_watching && child_exit.is_none() && tree_in_scope {
                match send_ipc_request(
                    socket_path,
                    &IpcRequest::Attach {
                        pid: child_pid,
                        tree: true,
                    },
                )
                .await
                {
                    Ok(ref resp) if ipc_is_disconnected_error(resp) => {
                        stop_watching = true;
                    }
                    Ok(IpcResponse::Ok) => {
                        attached_once = true;
                        last_scope_attach = Some(std::time::Instant::now());
                    }
                    Err(_) => {
                        stop_watching = true;
                    }
                    _ => {}
                }
            }
        }

        let scopes_empty = observed_scopes
            .iter()
            .all(|s| list_scope_pids(s).map(|v| v.is_empty()).unwrap_or(true));
        let settled = attached_once
            && scopes_empty
            && !tree_in_scope
            && last_scope_attach.is_some_and(|t| t.elapsed() >= std::time::Duration::from_secs(3));

        if let Some((status, exit_at)) = child_exit {
            if observed_scopes.is_empty()
                || settled
                || exit_at.elapsed() >= std::time::Duration::from_secs(5)
            {
                if !status.success() {
                    bail!("'{prog}' exited with {status}");
                }
                return Ok(());
            }
        } else if settled
            || (started.elapsed() >= std::time::Duration::from_secs(20) && scopes_empty)
        {
            stop_watching = true;
            continue;
        }

        let delay = if !attached_once && started.elapsed() < std::time::Duration::from_secs(3) {
            std::time::Duration::from_millis(5)
        } else if started.elapsed() < std::time::Duration::from_secs(6) {
            std::time::Duration::from_millis(50)
        } else {
            std::time::Duration::from_millis(250)
        };
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::is_transient_app_scope;

    #[test]
    fn test_is_transient_app_scope() {
        assert!(is_transient_app_scope(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-123.scope"
        ));
        assert!(is_transient_app_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-456.scope"
        ));
        assert!(is_transient_app_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-com.google.Chrome-677702.scope"
        ));

        assert!(!is_transient_app_scope(
            "user.slice/user-1000.slice/session-2.scope"
        ));
        assert!(!is_transient_app_scope(
            "user.slice/user-1000.slice/user@1000.service/init.scope"
        ));
        assert!(!is_transient_app_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/rusty-vpnclient-tray.service"
        ));
    }
}
