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
    bind_control_socket, format_mode_label, remove_socket_if_socket, run_ipc_server, DaemonMetrics,
    IpcServerContext, MAX_IPC_REQUEST_BYTES,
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
pub const MAX_PROMPT_LINE_BYTES: usize = 4096;

/// Returns `true` when the caller should issue `session.logout()` after `pump_session` returns.
/// All four TLS providers' `pump_session` implementations already call `logout()` on
/// `"disconnected by user"`, so calling it again would send a duplicate logout request.
pub(crate) fn should_logout_after_pump(reason: &str) -> bool {
    reason != "disconnected by user"
}

/// Reads a single line from `reader` capped at `max_bytes` (excluding trailing LF/CRLF) into a
/// zeroizing buffer. Returns `Ok(None)` on clean EOF and zeroizes raw bytes on invalid UTF-8.
pub fn read_line_capped_zeroized<R: BufRead>(
    reader: R,
    max_bytes: usize,
    label: &str,
) -> Result<Option<Zeroizing<String>>> {
    let mut raw: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut limited = reader.take((max_bytes.saturating_add(2)) as u64);
    let n = limited
        .read_until(b'\n', &mut raw)
        .with_context(|| format!("failed reading {label}"))?;
    if n == 0 {
        return Ok(None);
    }
    if raw.ends_with(b"\n") {
        raw.pop();
        if raw.ends_with(b"\r") {
            raw.pop();
        }
    }
    if raw.len() > max_bytes {
        bail!("{label} exceeds maximum size of {max_bytes} bytes");
    }
    match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(s) => Ok(Some(Zeroizing::new(s))),
        Err(e) => {
            let mut bad_bytes = e.into_bytes();
            bad_bytes.zeroize();
            bail!("{label} was not valid UTF-8");
        }
    }
}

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
    match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(s) => Ok(Some(Zeroizing::new(s))),
        Err(e) => {
            let mut bad_bytes = e.into_bytes();
            bad_bytes.zeroize();
            bail!("UI bridge message was not valid UTF-8");
        }
    }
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
        .or_else(|| {
            opts.profile
                .wireguard
                .private_key
                .take()
                .map(SecretString::from)
        })
        .filter(|k| !k.expose_secret().trim().is_empty());
    let wg_preshared_key = bridge_wg_psk
        .or_else(|| {
            opts.profile
                .wireguard
                .preshared_key
                .take()
                .map(SecretString::from)
        })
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

    // Spawn `NetGuard::setup` so SIGINT/SIGTERM never drops an in-flight `spawn_blocking`
    // routing/nftables/resolved step mid-execution and races it against `NetGuard::drop`.
    let tun_for_setup = Arc::clone(&tun);
    let tunnel_cfg_for_setup = tunnel_cfg.clone();
    let mut setup_task = tokio::spawn(async move {
        NetGuard::setup(net_params, &tun_for_setup, &tunnel_cfg_for_setup).await
    });
    let (setup_join, interrupted_sig) = tokio::select! {
        _ = sigint.recv() => {
            info!("Received SIGINT during network setup; waiting for setup to finish before teardown.");
            (setup_task.await, Some("SIGINT"))
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM during network setup; waiting for setup to finish before teardown.");
            (setup_task.await, Some("SIGTERM"))
        }
        res = &mut setup_task => (res, None),
    };
    let setup_res = setup_join.context("network setup task panicked")?;
    if let Some(sig) = interrupted_sig {
        if let Ok(ng) = setup_res {
            ng.set_tunnel_ready(false);
            ng.shutdown().await;
        }
        session.logout().await;
        if ui_bridge {
            emit_ui_event(&UiBridgeEvent::Disconnected {
                reason: format!("VPN disconnected ({sig})"),
            });
        }
        return Ok(());
    }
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
        if should_logout_after_pump(&reason) {
            session.logout().await;
        }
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
        warn!(
            "failed removing control socket {}: {e:#}",
            socket_path.display()
        );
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
    let line = read_line_capped_zeroized(io::stdin().lock(), MAX_PROMPT_LINE_BYTES, "stdin line")?;
    Ok(line
        .map(|mut s| std::mem::take(&mut *s))
        .unwrap_or_default())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_should_logout_after_pump() {
        assert!(!should_logout_after_pump("disconnected by user"));
        assert!(should_logout_after_pump(
            "TLS tunnel closed: unexpected EOF"
        ));
        assert!(should_logout_after_pump(
            "Host route to VPN gateway changed (now dev=wlan0 src=None); reconnecting immediately..."
        ));
    }

    #[test]
    fn test_read_line_capped_zeroized_bounds_and_utf8() {
        assert!(read_line_capped_zeroized(Cursor::new(b""), 16, "test")
            .unwrap()
            .is_none());
        assert_eq!(
            read_line_capped_zeroized(Cursor::new(b"\n"), 16, "test")
                .unwrap()
                .unwrap()
                .as_str(),
            ""
        );
        assert_eq!(
            read_line_capped_zeroized(Cursor::new(b"secret\r\n"), 16, "test")
                .unwrap()
                .unwrap()
                .as_str(),
            "secret"
        );
        let exact_lf = format!("{}\n", "a".repeat(16));
        assert_eq!(
            read_line_capped_zeroized(Cursor::new(exact_lf.as_bytes()), 16, "test")
                .unwrap()
                .unwrap()
                .len(),
            16
        );
        let exact_crlf = format!("{}\r\n", "b".repeat(16));
        assert_eq!(
            read_line_capped_zeroized(Cursor::new(exact_crlf.as_bytes()), 16, "test")
                .unwrap()
                .unwrap()
                .len(),
            16
        );
        let too_long = format!("{}\n", "c".repeat(17));
        assert!(read_line_capped_zeroized(Cursor::new(too_long.as_bytes()), 16, "test").is_err());
        let too_long_no_nl = "d".repeat(17);
        assert!(
            read_line_capped_zeroized(Cursor::new(too_long_no_nl.as_bytes()), 16, "test").is_err()
        );
        assert!(
            read_line_capped_zeroized(Cursor::new(&[0xffu8, 0xfe, b'\n'][..]), 16, "test").is_err()
        );
    }

    #[test]
    fn test_ui_bridge_inbound_debug_redacts_and_zeroizes() {
        let mut msg = UiBridgeInbound::Credentials {
            password: Some("pw-secret".into()),
            otp: Some("123456".into()),
            cookie: Some("ck-secret".into()),
            wg_private_key: Some("wg-priv".into()),
            wg_preshared_key: Some("wg-psk".into()),
        };
        let dbg = format!("{msg:?}");
        for s in ["pw-secret", "123456", "ck-secret", "wg-priv", "wg-psk"] {
            assert!(!dbg.contains(s), "Debug leaked {s}");
        }
        assert!(dbg.contains("[REDACTED]"));
        msg.zeroize();
        if let UiBridgeInbound::Credentials {
            password,
            otp,
            cookie,
            wg_private_key,
            wg_preshared_key,
        } = &msg
        {
            for field in [password, otp, cookie, wg_private_key, wg_preshared_key] {
                assert_eq!(field.as_deref(), Some(""));
            }
        }
    }

    #[tokio::test]
    async fn test_read_bridge_line_capped_errors_and_timeout() {
        let mut reader = BufReader::new(Cursor::new(b"0123456789abcdef\n".to_vec()));
        assert!(read_bridge_line_capped(&mut reader, 8, None).await.is_err());

        let mut bad_utf8 = BufReader::new(Cursor::new(vec![0xff, 0xfe, b'\n']));
        let err = read_bridge_line_capped(&mut bad_utf8, 32, None)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("UTF-8"));

        let (_tx, rx) = tokio::io::duplex(64);
        let mut pending = BufReader::new(rx);
        let err = read_bridge_line_capped(&mut pending, 32, Some(Duration::from_millis(20)))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("timed out"));
    }
}
