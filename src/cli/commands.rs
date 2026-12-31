use std::io::{self, BufRead};
use std::os::unix::process::CommandExt;
use std::process::Command;

use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

use rusty_vpnclient::config::{
    default_user_config_path, init_config_file, invoking_user_identity, load_config,
    resolve_config_path, VpnProvider, DEFAULT_CGROUP, DEFAULT_FWMARK, DEFAULT_IFACE, DEFAULT_MTU,
    DEFAULT_TABLE, DEFAULT_WG_MTU,
};
use rusty_vpnclient::daemon::{
    read_line_capped_zeroized, run_daemon, DaemonRunOptions, MAX_PROMPT_LINE_BYTES,
};
use rusty_vpnclient::ipc::{
    remove_socket_if_socket, send_ipc_request, ConnectionPhase, IpcRequest, IpcResponse, StatusInfo,
};
use rusty_vpnclient::net::cgroup::pid_cgroup_path;
use rusty_vpnclient::net::cleanup_stale_network;
use rusty_vpnclient::providers::wireguard::config_parser::{
    apply_parsed_conf_to_profile, parse_wireguard_conf,
};
use rusty_vpnclient::service::{run_persistent_daemon, ServiceOptions};
use rusty_vpnclient::systemd::{install_all, install_daemon, uninstall_all, uninstall_daemon};
use rusty_vpnclient::ui::apps::{
    current_exe_sanitized, ensure_browser_profile_dir, is_flatpak_command, is_portal_launcher,
    is_self_scoping_app_command, is_snap_command, rewrite_dbus_terminal_argv,
    unwrap_command_prefixes,
};
use rusty_vpnclient::ui::tray::run_tray;

use crate::cli::scoped_launcher::run_scoped_command_in_cgroup;
use crate::cli::{
    load_selected_profile, resolve_socket_path, resolve_target_user, update, Cli, Commands, UpArgs,
};

fn warn_plaintext_secret_flags(args: &UpArgs) {
    let mut warned = Vec::new();
    if args.password.is_some() {
        warned.push("--password / RUSTY_VPNCLIENT_PASSWORD");
    }
    if args.otp.is_some() {
        warned.push("--otp");
    }
    if args.cookie.is_some() {
        warned.push("--cookie / RUSTY_VPNCLIENT_COOKIE");
    }
    if args.wg_private_key.is_some() {
        warned.push("--wg-private-key / RUSTY_VPNCLIENT_WG_PRIVATE_KEY");
    }
    if args.wg_preshared_key.is_some() {
        warned.push("--wg-preshared-key / RUSTY_VPNCLIENT_WG_PRESHARED_KEY");
    }
    if !warned.is_empty() {
        eprintln!(
            "warning: secret supplied via CLI flag/env ({}) may be visible via /proc or shell history; prefer --password-stdin, interactive prompt, or the desktop keyring.",
            warned.join(", ")
        );
    }
}

fn read_password_from_stdin_from<R: BufRead>(reader: R) -> Result<Zeroizing<String>> {
    let Some(line) =
        read_line_capped_zeroized(reader, MAX_PROMPT_LINE_BYTES, "--password-stdin")?
    else {
        bail!("--password-stdin was passed, but stdin was empty");
    };
    if line.is_empty() {
        bail!("--password-stdin received an empty password line");
    }
    Ok(line)
}

fn read_password_from_stdin() -> Result<Zeroizing<String>> {
    read_password_from_stdin_from(io::stdin().lock())
}

pub async fn dispatch_async(cli: Cli) -> Result<()> {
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
            let socket_path = resolve_socket_path(&cli)?;
            run_persistent_daemon(ServiceOptions {
                socket_path,
                allowed_uid,
                allowed_gid,
            })
            .await
        }

        Commands::Install(args) => {
            let (allowed_uid, allowed_gid) = resolve_target_user(args.user.as_deref())?;
            let socket_path = resolve_socket_path(&cli)?;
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
            let socket_path = resolve_socket_path(&cli)?;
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
            if args.password_stdin && args.ui_bridge {
                bail!("--password-stdin cannot be combined with --ui-bridge");
            }
            if args.password_stdin && args.password.is_some() {
                bail!("--password-stdin cannot be combined with --password / RUSTY_VPNCLIENT_PASSWORD");
            }
            if !args.ui_bridge {
                warn_plaintext_secret_flags(args);
            }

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
            if args.password_stdin {
                let mut pw = read_password_from_stdin()?;
                prof.password = Some(std::mem::take(&mut *pw));
            } else if let Some(ref p) = args.password {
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
                && prof.mtu == DEFAULT_MTU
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
            let socket_path = resolve_socket_path(&cli)?;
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
                    other => bail!("unexpected IPC response checking daemon state: {other:?}"),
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
            let socket_path = resolve_socket_path(&cli)?;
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
            let socket_path = resolve_socket_path(&cli)?;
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
            let socket_path = resolve_socket_path(&cli)?;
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
            let socket_path = resolve_socket_path(&cli)?;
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
            let socket_path = resolve_socket_path(&cli)?;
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
            let prof = load_selected_profile(&cli)?;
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
                .cloned()
                .unwrap_or_else(|| std::path::PathBuf::from(&prof.socket_path));

            let (uid, _, _) = invoking_user_identity();
            cleanup_stale_network(iface, cgroup, table, fwmark, uid)?;
            remove_socket_if_socket(&sock)?;
            println!("Cleaned up stale rusty-vpnclient resources (nftables, ip rule/table {table}, iface {iface}, cgroup {cgroup}).");
            Ok(())
        }

        Commands::CheckUpdate(args) => update::run_check_update(args).await,
        Commands::SelfUpdate(args) => update::run_self_update(args).await,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_read_password_from_stdin_capped_and_validation() {
        assert!(read_password_from_stdin_from(Cursor::new(b"")).is_err());
        assert!(read_password_from_stdin_from(Cursor::new(b"\n")).is_err());
        assert!(read_password_from_stdin_from(Cursor::new(b"\r\n")).is_err());
        assert_eq!(
            read_password_from_stdin_from(Cursor::new(b"my-secret\r\n"))
                .unwrap()
                .as_str(),
            "my-secret"
        );
        let max_pw = format!("{}\n", "x".repeat(MAX_PROMPT_LINE_BYTES));
        assert_eq!(
            read_password_from_stdin_from(Cursor::new(max_pw.as_bytes()))
                .unwrap()
                .len(),
            MAX_PROMPT_LINE_BYTES
        );
        let over_pw = format!("{}\n", "y".repeat(MAX_PROMPT_LINE_BYTES + 1));
        assert!(read_password_from_stdin_from(Cursor::new(over_pw.as_bytes())).is_err());
    }
}
