use std::fmt;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::sync::{watch, Mutex};
use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{
    bypass_fwmark, canonicalize_mapped_cidrs, invoking_user_identity, normalize_cert_fingerprint,
    parse_host_port, ProfileConfig, VpnProvider,
};
use crate::ipc::{
    bind_control_socket, format_mode_label, remove_socket_if_socket, run_ipc_server,
    DaemonMetrics, IpcServerContext, MAX_IPC_REQUEST_BYTES,
};
use crate::net::cgroup::{
    is_valid_detach_dir, load_tracked_procs, pid_cgroup_path, reattach_tracked_procs,
    save_tracked_procs, snapshot_cgroup_tracked_procs, tracked_procs_path_for_socket,
};
use crate::net::tun::TunDevice;
use crate::net::{format_dns_list, NetGuard, NetSetupParams};
use crate::providers::tls::{extract_untrusted_cert_fingerprint, TlsVerifyMode};
use crate::providers::{AuthChallenge, ConnectContext, TunnelConfig, VpnSession};
use crate::secret::SecretString;

const UI_BRIDGE_OTP_TIMEOUT: Duration = Duration::from_secs(120);

fn redact_opt(val: &Option<String>) -> Option<&'static str> {
    val.as_ref().map(|_| "[REDACTED]")
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiBridgeInbound {
    Credentials {
        password: Option<String>,
        otp: Option<String>,
        cookie: Option<String>,
        #[serde(default)]
        wg_private_key: Option<String>,
        #[serde(default)]
        wg_preshared_key: Option<String>,
    },
    Otp {
        code: String,
    },
    Cancel,
}

impl fmt::Debug for UiBridgeInbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Credentials {
                password,
                otp,
                cookie,
                wg_private_key,
                wg_preshared_key,
            } => f
                .debug_struct("Credentials")
                .field("password", &redact_opt(password))
                .field("otp", &redact_opt(otp))
                .field("cookie", &redact_opt(cookie))
                .field("wg_private_key", &redact_opt(wg_private_key))
                .field("wg_preshared_key", &redact_opt(wg_preshared_key))
                .finish(),
            Self::Otp { .. } => f.debug_struct("Otp").field("code", &"[REDACTED]").finish(),
            Self::Cancel => f.write_str("Cancel"),
        }
    }
}

impl Zeroize for UiBridgeInbound {
    fn zeroize(&mut self) {
        match self {
            Self::Credentials {
                password,
                otp,
                cookie,
                wg_private_key,
                wg_preshared_key,
            } => {
                for s in [password, otp, cookie, wg_private_key, wg_preshared_key]
                    .into_iter()
                    .flatten()
                {
                    s.zeroize();
                }
            }
            Self::Otp { code } => code.zeroize(),
            Self::Cancel => {}
        }
    }
}

impl Drop for UiBridgeInbound {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum UiBridgeEvent {
    Connecting {
        gateway: String,
    },
    CertUntrusted {
        fingerprint: String,
        message: String,
    },
    OtpRequired {
        prompt: String,
        tokeninfo: String,
    },
    Connected {
        #[serde(default)]
        profile_name: String,
        #[serde(default)]
        provider: String,
        gateway: String,
        iface: String,
        local_ip: String,
        peer_ip: String,
        mtu: u16,
        dns_servers: Vec<String>,
        dns_port: u16,
        cgroup: String,
        mode: String,
        #[serde(default)]
        route_all_host: bool,
        #[serde(default)]
        mapped_cidrs: Vec<String>,
    },
    Error {
        message: String,
    },
    Disconnected {
        reason: String,
    },
}

fn emit_ui_event(ev: &UiBridgeEvent) {
    if let Ok(line) = serde_json::to_string(ev) {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

#[derive(Debug, Clone)]
pub struct DaemonRunOptions {
    pub profile_name: String,
    pub profile: ProfileConfig,
    pub otp: Option<String>,
    pub pre_cookie: Option<String>,
    pub ui_bridge: bool,
}

async fn read_bridge_line_capped<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
    timeout: Option<Duration>,
) -> Result<Option<Zeroizing<String>>> {
    let mut raw: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let read_fut = async {
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                break;
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if raw.len() + take > max_bytes {
                    reader.consume(take);
                    bail!("UI bridge message exceeds maximum size of {max_bytes} bytes");
                }
                raw.extend_from_slice(&chunk[..take]);
                reader.consume(take);
                break;
            }
            let len = chunk.len();
            if raw.len() + len > max_bytes {
                reader.consume(len);
                bail!("UI bridge message exceeds maximum size of {max_bytes} bytes");
            }
            raw.extend_from_slice(chunk);
            reader.consume(len);
        }
        Ok::<(), anyhow::Error>(())
    };
    match timeout {
        Some(dur) => tokio::time::timeout(dur, read_fut)
            .await
            .with_context(|| format!("2FA prompt timed out after {}s", dur.as_secs()))?
            .context("failed reading from UI bridge stdin")?,
        None => read_fut
            .await
            .context("failed reading from UI bridge stdin")?,
    }
    if raw.is_empty() {
        return Ok(None);
    }
    let s = String::from_utf8(std::mem::take(&mut *raw))
        .context("UI bridge message was not valid UTF-8")?;
    Ok(Some(Zeroizing::new(s)))
}

pub async fn run_daemon(opts: DaemonRunOptions) -> Result<()> {
    let ui_bridge = opts.ui_bridge;
    let res = run_daemon_inner(opts).await;
    if let Err(ref e) = res {
        if ui_bridge {
            let msg = format!("{e:#}");
            if let Some(fp) = extract_untrusted_cert_fingerprint(&msg) {
                emit_ui_event(&UiBridgeEvent::CertUntrusted {
                    fingerprint: fp,
                    message: msg,
                });
            } else {
                emit_ui_event(&UiBridgeEvent::Error { message: msg });
            }
        }
    }
    res
}

async fn run_daemon_inner(mut opts: DaemonRunOptions) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient up` requires root privileges (use `sudo rusty-vpnclient up ...`)");
    }

    opts.profile.validate()?;
    let raw_host = opts.profile.host.as_deref().context(
        "VPN gateway host is required (pass gateway argument, --host, or set in config.toml)",
    )?;
    let (host, port) = parse_host_port(raw_host, opts.profile.port)?;
    let host_header = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let tls_mode = if opts.profile.insecure {
        warn!("TLS certificate verification is DISABLED (--insecure)");
        TlsVerifyMode::Insecure
    } else if let Some(ref fp_str) = opts.profile.trusted_cert {
        let fp = normalize_cert_fingerprint(fp_str)?;
        TlsVerifyMode::PinnedSha256(fp)
    } else {
        TlsVerifyMode::SystemRoots
    };

    let (allowed_uid, allowed_gid, _) = invoking_user_identity();
    let fallback_cgroup = detect_invoking_cgroup(allowed_uid);

    if !std::path::Path::new("/dev/net/tun").exists() {
        bail!("/dev/net/tun does not exist; ensure the Linux `tun` kernel module is loaded");
    }

    // Register SIGINT/SIGTERM BEFORE connecting or mutating host networking via NetGuard::setup.
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    let ui_bridge = opts.ui_bridge;
    let bridge_stdin = if ui_bridge {
        Some(Arc::new(Mutex::new(BufReader::new(tokio::io::stdin()))))
    } else {
        None
    };

    let mut bridge_password: Option<SecretString> = None;
    let mut bridge_otp: Option<Zeroizing<String>> = None;
    let mut bridge_cookie: Option<SecretString> = None;
    let mut bridge_wg_priv: Option<SecretString> = None;
    let mut bridge_wg_psk: Option<SecretString> = None;

    if let Some(ref reader_arc) = bridge_stdin {
        let line = {
            let mut guard = reader_arc.lock().await;
            read_bridge_line_capped(&mut *guard, MAX_IPC_REQUEST_BYTES, None).await?
        };
        let Some(line) = line else {
            bail!("UI bridge closed stdin before sending credentials");
        };
        let mut inbound: UiBridgeInbound = serde_json::from_str(&line)
            .context("invalid JSON credentials message on UI bridge stdin")?;
        drop(line);
        match &mut inbound {
            UiBridgeInbound::Credentials {
                password,
                otp,
                cookie,
                wg_private_key,
                wg_preshared_key,
            } => {
                bridge_password = password.take().map(SecretString::from);
                bridge_otp = otp.take().map(Zeroizing::new);
                bridge_cookie = cookie.take().map(SecretString::from);
                bridge_wg_priv = wg_private_key.take().map(SecretString::from);
                bridge_wg_psk = wg_preshared_key.take().map(SecretString::from);
            }
            UiBridgeInbound::Cancel => bail!("connection cancelled by user"),
            UiBridgeInbound::Otp { .. } => {
                bail!("expected initial credentials message on UI bridge stdin")
            }
        }
    }

    let pre_cookie = bridge_cookie
        .or_else(|| opts.pre_cookie.take().map(SecretString::from))
        .filter(|c| !c.expose_secret().trim().is_empty());

    let wg_private_key = bridge_wg_priv
        .or_else(|| opts.profile.wireguard.private_key.take().map(SecretString::from))
        .filter(|k| !k.expose_secret().trim().is_empty());
    let wg_preshared_key = bridge_wg_psk
        .or_else(|| opts.profile.wireguard.preshared_key.take().map(SecretString::from))
        .filter(|k| !k.expose_secret().trim().is_empty());

    let (username, password, wg_private_key) = if opts.profile.provider == VpnProvider::WireGuard {
        let priv_k = match wg_private_key {
            Some(k) => k,
            None => {
                if ui_bridge {
                    bail!("WireGuard private key is required");
                }
                SecretString::from(prompt_secret("WireGuard PrivateKey (Base64): ")?)
            }
        };
        (String::new(), SecretString::default(), Some(priv_k))
    } else if pre_cookie.is_some() {
        (
            opts.profile.username.clone().unwrap_or_default(),
            SecretString::default(),
            None,
        )
    } else {
        let user = match opts
            .profile
            .username
            .clone()
            .filter(|u| !u.trim().is_empty())
        {
            Some(u) => u,
            None => {
                if ui_bridge {
                    bail!("VPN username is required");
                }
                prompt_line("VPN Username: ")?
            }
        };
        let pass = match bridge_password
            .or_else(|| opts.profile.password.take().map(SecretString::from))
            .filter(|p| !p.expose_secret().is_empty())
        {
            Some(p) => p,
            None => {
                if ui_bridge {
                    bail!("VPN password is required");
                }
                SecretString::from(prompt_secret(&format!("VPN Password for {user}: "))?)
            }
        };
        (user, pass, None)
    };

    let mut cli_otp = bridge_otp.or_else(|| opts.otp.take().map(Zeroizing::new));

    if ui_bridge {
        emit_ui_event(&UiBridgeEvent::Connecting {
            gateway: format!("{host}:{port}"),
        });
    }
    let provider_label = opts.profile.provider.short_name();
    info!("Connecting to {provider_label} {host}:{port}...");

    let connect_fut = VpnSession::connect(
        ConnectContext {
            profile: opts.profile.clone(),
            host: host.clone(),
            port,
            host_header: host_header.clone(),
            tls_mode,
            username,
            password: password.expose_secret().to_string(),
            pre_cookie: pre_cookie.as_ref().map(|c| c.expose_secret().to_string()),
            wg_private_key: wg_private_key
                .as_ref()
                .map(|k| k.expose_secret().to_string()),
            wg_preshared_key: wg_preshared_key
                .as_ref()
                .map(|k| k.expose_secret().to_string()),
            bypass_mark: Some(bypass_fwmark(opts.profile.fwmark)),
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        move |chal: AuthChallenge| {
            let supplied = cli_otp.take();
            let bridge_reader = bridge_stdin.clone();
            async move {
                if let Some(code) = supplied {
                    return Ok(code.to_string());
                }
                if let Some(reader_arc) = bridge_reader {
                    emit_ui_event(&UiBridgeEvent::OtpRequired {
                        prompt: chal.prompt,
                        tokeninfo: chal.tokeninfo,
                    });
                    let line = {
                        let mut guard = reader_arc.lock().await;
                        read_bridge_line_capped(
                            &mut *guard,
                            MAX_IPC_REQUEST_BYTES,
                            Some(UI_BRIDGE_OTP_TIMEOUT),
                        )
                        .await?
                    };
                    let Some(line) = line else {
                        bail!("2FA cancelled by user");
                    };
                    let mut inbound: UiBridgeInbound = serde_json::from_str(&line)
                        .context("invalid JSON OTP response on UI bridge stdin")?;
                    drop(line);
                    match &mut inbound {
                        UiBridgeInbound::Otp { code } => Ok(std::mem::take(code)),
                        UiBridgeInbound::Cancel => bail!("2FA cancelled by user"),
                        UiBridgeInbound::Credentials { .. } => {
                            bail!("unexpected credentials message during 2FA")
                        }
                    }
                } else {
                    prompt_line(&chal.prompt)
                }
            }
        },
    );
    drop(password);
    drop(pre_cookie);
    drop(wg_private_key);
    drop(wg_preshared_key);

    let session = tokio::select! {
        _ = sigint.recv() => {
            info!("Received SIGINT during connect; aborting cleanly.");
            return Ok(());
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM during connect; aborting cleanly.");
            return Ok(());
        }
        res = connect_fut => res?,
    };

    let tunnel_cfg = session.tunnel_config().clone();
    let gateway_ip = Some(session.resolved_addr().ip());
    let gateway_is_udp = session.gateway_is_udp();
    let canonical_mapped = canonicalize_mapped_cidrs(&opts.profile.mapped_cidrs)?;
    info!(
        "{provider_label} tunnel established: local_ip={}, peer_ip={}, mtu={}, dns=[{}]",
        tunnel_cfg.local_ip,
        tunnel_cfg.peer_ip,
        tunnel_cfg.mtu,
        format_dns_list(&tunnel_cfg.dns_servers)
    );

    let iface_req = opts.profile.iface.clone();
    let tun = Arc::new(
        tokio::task::spawn_blocking(move || TunDevice::open(&iface_req))
            .await
            .context("TUN open task panicked")??,
    );

    let net_params = NetSetupParams {
        iface: tun.name().to_string(),
        cgroup: opts.profile.cgroup.clone(),
        table_id: opts.profile.table,
        fwmark: opts.profile.fwmark,
        rule_prio: opts.profile.rule_prio,
        dns_capture: opts.profile.dns_capture,
        dns_fallback_on_nxdomain: opts.profile.dns_fallback_on_nxdomain,
        bypass_tailscale: opts.profile.bypass_tailscale,
        route_all_host: opts.profile.route_all_host,
        split_tunnel: opts.profile.split_tunnel,
        extra_routes: opts.profile.extra_routes.clone(),
        mapped_cidrs: canonical_mapped.clone(),
        gateway_ip,
        gateway_port: port,
        gateway_is_udp,
        allow_ipv6: opts.profile.allow_ipv6,
        fallback_cgroup: fallback_cgroup.clone(),
        fallback_uid: allowed_uid,
    };

    let setup_res = tokio::select! {
        _ = sigint.recv() => {
            info!("Received SIGINT during network setup; logging out.");
            session.logout().await;
            return Ok(());
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM during network setup; logging out.");
            session.logout().await;
            return Ok(());
        }
        res = NetGuard::setup(net_params, &tun, &tunnel_cfg) => res,
    };
    let net_guard = match setup_res {
        Ok(ng) => ng,
        Err(e) => {
            session.logout().await;
            return Err(e);
        }
    };
    let active_mtu = net_guard.effective_mtu();

    let socket_path = PathBuf::from(&opts.profile.socket_path);
    let tracked_path = tracked_procs_path_for_socket(&socket_path);
    {
        let tracked_c = tracked_path.clone();
        let cg_c = opts.profile.cgroup.clone();
        let reattached = tokio::task::spawn_blocking(move || {
            let mut store = load_tracked_procs(&tracked_c);
            let mut count = 0usize;
            if let Some(remembered) = store.by_cgroup.get(&cg_c).cloned() {
                let (re, surviving) = reattach_tracked_procs(&cg_c, allowed_uid, &remembered);
                count = re;
                if surviving.is_empty() {
                    store.by_cgroup.remove(&cg_c);
                } else {
                    store.by_cgroup.insert(cg_c, surviving);
                }
                let _ = save_tracked_procs(&tracked_c, &store);
            }
            count
        })
        .await
        .unwrap_or(0);
        if reattached > 0 {
            info!(
                "Re-attached {reattached} previously isolated process(es) into /sys/fs/cgroup/{}",
                opts.profile.cgroup
            );
        }
    }

    let ipc_listener = match bind_control_socket(&socket_path, allowed_uid, allowed_gid) {
        Ok(l) => l,
        Err(e) => {
            session.logout().await;
            net_guard.shutdown().await;
            return Err(e);
        }
    };

    let metrics = Arc::new(DaemonMetrics::default());
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let mode_label = format_mode_label(opts.profile.route_all_host, opts.profile.split_tunnel);

    let ipc_ctx = IpcServerContext {
        profile_name: opts.profile_name.clone(),
        provider: provider_label.to_string(),
        cgroup: opts.profile.cgroup.clone(),
        cgroup_ino: Some(net_guard.cgroup_ino),
        allowed_uid,
        fallback_cgroup,
        gateway: format!("{host}:{port}"),
        iface: tun.name().to_string(),
        local_ip: tunnel_cfg.local_ip.to_string(),
        peer_ip: tunnel_cfg.peer_ip.to_string(),
        mtu: active_mtu,
        dns_servers: tunnel_cfg
            .dns_servers
            .iter()
            .map(ToString::to_string)
            .collect(),
        dns_port: net_guard.dns_port,
        mode: mode_label.to_string(),
        route_all_host: opts.profile.route_all_host,
        mapped_cidrs: canonical_mapped.clone(),
        dns_capture: opts.profile.dns_capture.to_string(),
        split_tunnel: opts.profile.split_tunnel,
        allow_ipv6: opts.profile.allow_ipv6,
        metrics: Arc::clone(&metrics),
        shutdown_tx: shutdown_tx.clone(),
        allow_cgroup_ops: true,
    };

    let mut ipc_task = tokio::spawn(run_ipc_server(ipc_listener, ipc_ctx, shutdown_rx.clone()));

    if ui_bridge {
        emit_ui_event(&UiBridgeEvent::Connected {
            profile_name: opts.profile_name.clone(),
            provider: provider_label.to_string(),
            gateway: format!("{host}:{port}"),
            iface: tun.name().to_string(),
            local_ip: tunnel_cfg.local_ip.to_string(),
            peer_ip: tunnel_cfg.peer_ip.to_string(),
            mtu: active_mtu,
            dns_servers: tunnel_cfg
                .dns_servers
                .iter()
                .map(ToString::to_string)
                .collect(),
            dns_port: net_guard.dns_port,
            cgroup: opts.profile.cgroup.clone(),
            mode: mode_label.to_string(),
            route_all_host: opts.profile.route_all_host,
            mapped_cidrs: canonical_mapped.clone(),
        });
    } else {
        print_banner(
            &opts.profile,
            &tunnel_cfg,
            net_guard.dns_port,
            mode_label,
            &canonical_mapped,
            &host,
            port,
        );
    }

    let (pump_disc_tx, mut pump_disc_rx) = watch::channel(false);
    let tun_c = Arc::clone(&tun);
    let metrics_c = Arc::clone(&metrics);
    let mut session = session;
    let mut pump_task = tokio::spawn(async move {
        let reason = session
            .pump_session(tun_c, metrics_c, &mut pump_disc_rx)
            .await;
        session.logout().await;
        reason
    });

    let exit_reason = tokio::select! {
        _ = sigint.recv() => {
            info!("Received SIGINT; shutting down...");
            let _ = pump_disc_tx.send(true);
            if tokio::time::timeout(Duration::from_secs(3), &mut pump_task).await.is_err() {
                pump_task.abort();
                let _ = pump_task.await;
            }
            "VPN disconnected (SIGINT)".to_string()
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM; shutting down...");
            let _ = pump_disc_tx.send(true);
            if tokio::time::timeout(Duration::from_secs(3), &mut pump_task).await.is_err() {
                pump_task.abort();
                let _ = pump_task.await;
            }
            "VPN disconnected (SIGTERM)".to_string()
        }
        _ = shutdown_rx.changed() => {
            info!("Shutdown requested; tearing down...");
            let _ = pump_disc_tx.send(true);
            if tokio::time::timeout(Duration::from_secs(3), &mut pump_task).await.is_err() {
                pump_task.abort();
                let _ = pump_task.await;
            }
            "VPN disconnected cleanly".to_string()
        }
        res = &mut pump_task => {
            res.unwrap_or_else(|e| format!("tunnel task exited: {e}"))
        }
    };

    let _ = shutdown_tx.send(true);
    if tokio::time::timeout(Duration::from_secs(4), &mut ipc_task)
        .await
        .is_err()
    {
        warn!("Timed out draining foreground IPC server; aborting IPC task");
        ipc_task.abort();
        let _ = ipc_task.await;
    }

    {
        let tracked_c = tracked_path.clone();
        let cg_c = opts.profile.cgroup.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let live = snapshot_cgroup_tracked_procs(&cg_c, allowed_uid);
            let mut store = load_tracked_procs(&tracked_c);
            if live.is_empty() {
                store.by_cgroup.remove(&cg_c);
            } else {
                store.by_cgroup.insert(cg_c, live);
            }
            let _ = save_tracked_procs(&tracked_c, &store);
        })
        .await;
    }

    net_guard.set_tunnel_ready(false);
    net_guard.shutdown().await;

    let sock_rm = socket_path.clone();
    let rm_res = tokio::task::spawn_blocking(move || remove_socket_if_socket(&sock_rm))
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("socket cleanup task panicked: {e}")));
    if let Err(e) = &rm_res {
        warn!("failed removing control socket {}: {e:#}", socket_path.display());
    }

    if rm_res.is_ok() && !opts.profile.route_all_host {
        info!("rusty-vpnclient stopped cleanly; host network remains untouched.");
    } else if opts.profile.route_all_host {
        info!("rusty-vpnclient stopped; full-PC routing and firewall rules torn down.");
    } else {
        info!("rusty-vpnclient stopped with cleanup warnings (see logs above).");
    }

    if ui_bridge {
        emit_ui_event(&UiBridgeEvent::Disconnected {
            reason: exit_reason,
        });
    }

    Ok(())
}

fn detect_invoking_cgroup(_allowed_uid: u32) -> Option<String> {
    let ppid = unsafe { libc::getppid() } as u32;
    if let Some(p) = pid_cgroup_path(ppid) {
        if !p.is_empty() && !p.starts_with("system.slice") {
            let dir = std::path::Path::new("/sys/fs/cgroup").join(&p);
            if is_valid_detach_dir(&dir, None) {
                return Some(p);
            }
        }
    }
    None
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn prompt_secret(prompt: &str) -> Result<String> {
    rpassword::prompt_password(prompt).context("failed reading secret from terminal")
}

fn print_banner(
    prof: &ProfileConfig,
    tun: &TunnelConfig,
    dns_port: u16,
    mode: &str,
    mapped_cidrs: &[String],
    host: &str,
    port: u16,
) {
    println!();
    println!("=== Rusty VPNClient active ===");
    println!("  Provider  : {}", prof.provider.display_name());
    println!("  Gateway   : {host}:{port}");
    println!(
        "  Interface : {} ({} -> {}, MTU {})",
        prof.iface, tun.local_ip, tun.peer_ip, tun.mtu
    );
    println!("  Mode      : {mode}");
    if !mapped_cidrs.is_empty() {
        println!("  Mapped    : {} (all host apps)", mapped_cidrs.join(", "));
    }
    println!(
        "  DNS       : [{}] via 127.0.0.1:{dns_port} (capture: {})",
        format_dns_list(&tun.dns_servers),
        prof.dns_capture
    );
    println!("  Cgroup    : /sys/fs/cgroup/{}", prof.cgroup);
    println!("  Control   : {}", prof.socket_path);
    println!();
    println!("Run apps through the VPN (no sudo needed):");
    println!("  rusty-vpnclient run curl -s https://ifconfig.me");
    println!("  rusty-vpnclient run firefox --no-remote --new-instance --profile ~/.mozilla/firefox/rusty-vpn");
    println!("  rusty-vpnclient attach <pid>");
    println!("  rusty-vpnclient status | ps | down");
    println!();
}
