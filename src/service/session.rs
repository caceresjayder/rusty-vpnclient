use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use tokio::sync::{oneshot, watch, Notify};
use tracing::{debug, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{bypass_fwmark, canonicalize_mapped_cidrs, ProfileConfig};
use crate::daemon::should_logout_after_pump;
use crate::ipc::{format_mode_label, ConnectionPhase, DaemonMetrics, StatusInfo};
use crate::net::cgroup::list_pids;
use crate::net::netlink::NetlinkRouteWatcher;
use crate::net::routing::{probe_gateway_route, GatewayRouteInfo};
use crate::net::tun::TunDevice;
use crate::net::{format_dns_list, NetGuard, NetSetupParams};
use crate::providers::tls::{extract_untrusted_cert_fingerprint, TlsVerifyMode};
use crate::providers::{AuthChallenge, ConnectContext, VpnSession};
use crate::secret::SecretString;
use crate::service::retry::{is_retryable_connect_error, ReconnectState};
use crate::service::{ManagedTuple, ServiceManager};

fn is_lockout_or_rate_limit_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle = b"http 429";
    let has_http_429 = bytes.windows(needle.len()).enumerate().any(|(i, w)| {
        w == needle
            && bytes
                .get(i + needle.len())
                .is_none_or(|b| !b.is_ascii_digit())
    });
    has_http_429
        || [
            "too many",
            "rate limit",
            "rate-limit",
            "ratelimit",
            "account locked",
            "account blocked",
            "authentication blocked",
            "temporarily blocked",
            "lockout",
            "locked out",
        ]
        .iter()
        .any(|p| lower.contains(p))
}

pub(crate) fn should_retry_without_cookie(
    has_cookie: bool,
    has_password: bool,
    disconnected: bool,
    err_msg: &str,
) -> bool {
    !disconnected
        && has_cookie
        && has_password
        && !is_retryable_connect_error(err_msg)
        && !is_lockout_or_rate_limit_error(err_msg)
        && extract_untrusted_cert_fingerprint(err_msg).is_none()
}

pub(crate) struct SessionSecrets {
    pub(crate) password: SecretString,
    pub(crate) last_cookie: Option<SecretString>,
    pub(crate) wg_private_key: Option<SecretString>,
    pub(crate) wg_preshared_key: Option<SecretString>,
}

impl fmt::Debug for SessionSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSecrets")
            .field("password", &self.password)
            .field("last_cookie", &self.last_cookie)
            .field("wg_private_key", &self.wg_private_key)
            .field("wg_preshared_key", &self.wg_preshared_key)
            .finish()
    }
}

impl Zeroize for SessionSecrets {
    fn zeroize(&mut self) {
        self.password.zeroize();
        if let Some(ref mut c) = self.last_cookie {
            c.zeroize();
        }
        if let Some(ref mut k) = self.wg_private_key {
            k.zeroize();
        }
        if let Some(ref mut k) = self.wg_preshared_key {
            k.zeroize();
        }
    }
}

pub(crate) struct ManagedSessionConfig {
    pub(crate) profile_name: String,
    pub(crate) profile: ProfileConfig,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) tls_mode: TlsVerifyMode,
    pub(crate) username: String,
    pub(crate) secrets: SessionSecrets,
    pub(crate) initial_otp: Option<Zeroizing<String>>,
    pub(crate) auto_reconnect: bool,
    pub(crate) metrics: Arc<DaemonMetrics>,
    pub(crate) disconnect_rx: watch::Receiver<bool>,
    pub(crate) reconnect_now: Arc<Notify>,
}

async fn teardown_guard_preserving_procs(
    mgr: &ServiceManager,
    session_id: u64,
    cgroup: &str,
    net_guard: &mut Option<NetGuard>,
) {
    if let Some(ng) = net_guard.take() {
        mgr.snapshot_and_remember_cgroup(cgroup).await;
        ng.shutdown().await;
    }
    mgr.clear_active_cgroup_ino_if_current(session_id).await;
}

fn route_diverged(
    initial: &Option<GatewayRouteInfo>,
    current: &Option<GatewayRouteInfo>,
    session_local_ip: Option<IpAddr>,
) -> bool {
    let Some(curr) = current else {
        return initial.is_some();
    };
    if let Some(init) = initial {
        if curr.dev != init.dev {
            return true;
        }
        if curr.src.is_some() && init.src.is_some() && curr.src != init.src {
            return true;
        }
    }
    if let (Some(lip), Some(csrc)) = (session_local_ip, curr.src) {
        if csrc != lip {
            return true;
        }
    }
    false
}

async fn evaluate_route_and_env_change(
    mgr: &ServiceManager,
    gateway_is_udp: bool,
    gateway_ip: Option<IpAddr>,
    bypass: u32,
    initial_route: &Option<GatewayRouteInfo>,
    session_local_ip: Option<IpAddr>,
    net_guard: &mut Option<NetGuard>,
) -> Option<(String, bool)> {
    if !gateway_is_udp {
        if let Some(gw_ip) = gateway_ip {
            let new_route =
                tokio::task::spawn_blocking(move || probe_gateway_route(gw_ip, bypass))
                    .await
                    .ok()
                    .flatten();
            if route_diverged(initial_route, &new_route, session_local_ip) {
                let detail = match &new_route {
                    Some(r) => format!(
                        "Host route to VPN gateway changed (now dev={} src={:?}); reconnecting immediately...",
                        r.dev, r.src
                    ),
                    None => "Host route to VPN gateway vanished; reconnecting...".to_string(),
                };
                return Some((detail, new_route.is_some()));
            }
        }
    }
    if let Some(ref mut ng) = net_guard {
        match ng.refresh_host_env(gateway_is_udp).await {
            Ok(true) => {
                mgr.push_log(
                    "Host network changed; dynamically refreshed firewall/MTU.".to_string(),
                )
                .await;
            }
            Ok(false) => {}
            Err(e) => {
                warn!("Failed refreshing host environment after route change: {e:#}");
            }
        }
    }
    None
}

pub(crate) async fn run_managed_session(
    mgr: Arc<ServiceManager>,
    session_id: u64,
    mut cfg: ManagedSessionConfig,
) {
    let host_header = if cfg.port == 443 {
        cfg.host.clone()
    } else {
        format!("{}:{}", cfg.host, cfg.port)
    };
    let gateway_label = format!("{}:{}", cfg.host, cfg.port);
    let provider_label = cfg.profile.provider.short_name().to_string();

    let mut tun: Option<Arc<TunDevice>> = None;
    let mut net_guard: Option<NetGuard> = None;
    let mut last_resolved_addr: Option<SocketAddr> = None;
    let mut reconnect_state = ReconnectState::default();
    let mut has_connected_once = false;

    loop {
        if *cfg.disconnect_rx.borrow() {
            break;
        }

        if reconnect_state.attempt == 0 {
            mgr.set_phase_if_current(
                session_id,
                ConnectionPhase::Connecting {
                    profile_name: cfg.profile_name.clone(),
                    gateway: gateway_label.clone(),
                },
            )
            .await;
            mgr.push_log(format!(
                "Connecting profile '{}' ({provider_label}) to {gateway_label}...",
                cfg.profile_name
            ))
            .await;
        } else {
            mgr.push_log(format!(
                "Reconnect attempt #{} ({provider_label}) to {gateway_label}...",
                reconnect_state.attempt
            ))
            .await;
        }

        let cookie_for_attempt = cfg.secrets.last_cookie.clone();
        let initial_otp = cfg.initial_otp.take();
        let prefer_fallback = reconnect_state.attempt == 1 && last_resolved_addr.is_some();
        let mut session_res = try_connect_once(
            &mgr,
            session_id,
            &cfg,
            &host_header,
            cookie_for_attempt.clone(),
            initial_otp,
            last_resolved_addr,
            prefer_fallback,
        )
        .await;

        if let Err(ref err) = session_res {
            let err_msg = format!("{err:#}");
            if should_retry_without_cookie(
                cookie_for_attempt.is_some(),
                !cfg.secrets.password.expose_secret().is_empty(),
                *cfg.disconnect_rx.borrow(),
                &err_msg,
            ) {
                mgr.push_log("Cached session token expired; re-authenticating with credentials...")
                    .await;
                cfg.secrets.last_cookie = None;
                session_res = try_connect_once(
                    &mgr,
                    session_id,
                    &cfg,
                    &host_header,
                    None,
                    None,
                    last_resolved_addr,
                    last_resolved_addr.is_some(),
                )
                .await;
            }
        }
        drop(cookie_for_attempt);

        if *cfg.disconnect_rx.borrow() {
            if let Ok(sess) = session_res {
                sess.logout().await;
            }
            break;
        }

        let mut session = match session_res {
            Ok(s) => s,
            Err(err) => {
                let msg = format!("{err:#}");
                mgr.push_log(format!("Connection error: {msg}")).await;

                if let Some(fp) = extract_untrusted_cert_fingerprint(&msg) {
                    teardown_guard_preserving_procs(
                        &mgr,
                        session_id,
                        &cfg.profile.cgroup,
                        &mut net_guard,
                    )
                    .await;
                    mgr.set_phase_if_current(
                        session_id,
                        ConnectionPhase::CertUntrusted {
                            profile_name: cfg.profile_name.clone(),
                            fingerprint: fp,
                            message: msg,
                        },
                    )
                    .await;
                    return;
                }

                if !has_connected_once || !cfg.auto_reconnect || !is_retryable_connect_error(&msg) {
                    teardown_guard_preserving_procs(
                        &mgr,
                        session_id,
                        &cfg.profile.cgroup,
                        &mut net_guard,
                    )
                    .await;
                    mgr.set_phase_if_current(
                        session_id,
                        ConnectionPhase::Error {
                            profile_name: cfg.profile_name.clone(),
                            message: msg,
                        },
                    )
                    .await;
                    return;
                }

                let (attempt, wait_secs) = reconnect_state.next_delay_after_connect_error();
                mgr.set_phase_if_current(
                    session_id,
                    ConnectionPhase::Reconnecting {
                        profile_name: cfg.profile_name.clone(),
                        gateway: gateway_label.clone(),
                        attempt,
                        next_retry_secs: wait_secs,
                        last_error: msg,
                    },
                )
                .await;

                if wait_for_retry_or_cancel(wait_secs, &mut cfg.disconnect_rx, &cfg.reconnect_now)
                    .await
                {
                    break;
                }
                continue;
            }
        };

        cfg.secrets.last_cookie = session.session_cookie().map(SecretString::from);
        last_resolved_addr = Some(session.resolved_addr());
        let tunnel_cfg = session.tunnel_config().clone();
        let gateway_ip = Some(session.resolved_addr().ip());
        let gateway_is_udp = session.gateway_is_udp();
        let canonical_mapped = match canonicalize_mapped_cidrs(&cfg.profile.mapped_cidrs) {
            Ok(m) => m,
            Err(e) => {
                let msg = format!("Invalid mapped_cidrs configuration: {e:#}");
                mgr.push_log(msg.clone()).await;
                session.logout().await;
                teardown_guard_preserving_procs(
                    &mgr,
                    session_id,
                    &cfg.profile.cgroup,
                    &mut net_guard,
                )
                .await;
                mgr.set_phase_if_current(
                    session_id,
                    ConnectionPhase::Error {
                        profile_name: cfg.profile_name.clone(),
                        message: msg,
                    },
                )
                .await;
                return;
            }
        };

        let setup_res = if let (Some(ref t), Some(ref mut ng)) = (&tun, &mut net_guard) {
            ng.update_tunnel(t, &tunnel_cfg, gateway_ip)
                .await
                .map(|()| (ng.dns_port, ng.cgroup_ino, ng.effective_mtu()))
        } else {
            let iface_name = cfg.profile.iface.clone();
            let tun_open = tokio::task::spawn_blocking(move || TunDevice::open(&iface_name))
                .await
                .map_err(|e| anyhow::anyhow!("TUN open task panicked: {e}"))
                .and_then(|r| r);
            match tun_open {
                Ok(opened) => {
                    let t = Arc::new(opened);
                    if !mgr.is_session_current(session_id).await || *cfg.disconnect_rx.borrow() {
                        session.logout().await;
                        teardown_guard_preserving_procs(
                            &mgr,
                            session_id,
                            &cfg.profile.cgroup,
                            &mut net_guard,
                        )
                        .await;
                        return;
                    }
                    let net_params = NetSetupParams {
                        iface: t.name().to_string(),
                        cgroup: cfg.profile.cgroup.clone(),
                        table_id: cfg.profile.table,
                        fwmark: cfg.profile.fwmark,
                        rule_prio: cfg.profile.rule_prio,
                        dns_capture: cfg.profile.dns_capture,
                        dns_fallback_on_nxdomain: cfg.profile.dns_fallback_on_nxdomain,
                        bypass_tailscale: cfg.profile.bypass_tailscale,
                        route_all_host: cfg.profile.route_all_host,
                        split_tunnel: cfg.profile.split_tunnel,
                        extra_routes: cfg.profile.extra_routes.clone(),
                        mapped_cidrs: canonical_mapped.clone(),
                        gateway_ip,
                        gateway_port: cfg.port,
                        gateway_is_udp,
                        allow_ipv6: cfg.profile.allow_ipv6,
                        fallback_cgroup: mgr.fallback_cgroup.clone(),
                        fallback_uid: mgr.allowed_uid,
                    };
                    match NetGuard::setup(net_params, &t, &tunnel_cfg).await {
                        Ok(ng) => {
                            let port = ng.dns_port;
                            let ino = ng.cgroup_ino;
                            let eff_mtu = ng.effective_mtu();
                            tun = Some(t);
                            net_guard = Some(ng);
                            Ok((port, ino, eff_mtu))
                        }
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            }
        };

        let (dns_port, cgroup_ino, active_mtu) = match setup_res {
            Ok(vals) => vals,
            Err(e) => {
                let msg = format!("Network setup failed: {e:#}");
                mgr.push_log(msg.clone()).await;
                session.logout().await;
                teardown_guard_preserving_procs(
                    &mgr,
                    session_id,
                    &cfg.profile.cgroup,
                    &mut net_guard,
                )
                .await;
                mgr.set_phase_if_current(
                    session_id,
                    ConnectionPhase::Error {
                        profile_name: cfg.profile_name.clone(),
                        message: msg,
                    },
                )
                .await;
                return;
            }
        };

        let reattached = mgr.reattach_remembered_procs(&cfg.profile.cgroup).await;
        if reattached > 0 {
            mgr.push_log(format!(
                "Re-attached {reattached} previously isolated process(es) into /sys/fs/cgroup/{}",
                cfg.profile.cgroup
            ))
            .await;
        }

        has_connected_once = true;
        reconnect_state.mark_connected(Instant::now());
        {
            let mut guard = mgr.state.lock().await;
            let is_current = guard
                .active_session
                .as_ref()
                .is_some_and(|s| s.session_id == session_id);
            if !is_current || *cfg.disconnect_rx.borrow() {
                drop(guard);
                session.logout().await;
                teardown_guard_preserving_procs(
                    &mgr,
                    session_id,
                    &cfg.profile.cgroup,
                    &mut net_guard,
                )
                .await;
                return;
            }
            if let Some(ref tun_dev) = tun {
                // Register the exact session tuple only after NetGuard::setup succeeded.
                guard.managed_tuples.insert(ManagedTuple {
                    iface: tun_dev.name().to_string(),
                    cgroup: cfg.profile.cgroup.clone(),
                    table: cfg.profile.table,
                    fwmark: cfg.profile.fwmark,
                });
            }
            if let Some(ref mut active) = guard.active_session {
                active.cgroup_ino = Some(cgroup_ino);
            }
            if reconnect_state.attempt > 0 {
                guard.reconnect_count = guard.reconnect_count.saturating_add(1);
            }
        }

        let mode_label =
            format_mode_label(cfg.profile.route_all_host, cfg.profile.split_tunnel).to_string();
        let tun_ref = Arc::clone(tun.as_ref().unwrap());
        let cg_for_count = cfg.profile.cgroup.clone();
        let proc_count = tokio::task::spawn_blocking(move || {
            list_pids(&cg_for_count).map(|v| v.len()).unwrap_or(0)
        })
        .await
        .unwrap_or(0);

        mgr.set_phase_if_current(
            session_id,
            ConnectionPhase::Connected(StatusInfo {
                profile_name: cfg.profile_name.clone(),
                provider: provider_label.clone(),
                gateway: gateway_label.clone(),
                iface: tun_ref.name().to_string(),
                local_ip: tunnel_cfg.local_ip.to_string(),
                peer_ip: tunnel_cfg.peer_ip.to_string(),
                mtu: active_mtu,
                dns_servers: tunnel_cfg
                    .dns_servers
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                dns_port,
                cgroup: cfg.profile.cgroup.clone(),
                mode: mode_label.clone(),
                route_all_host: cfg.profile.route_all_host,
                mapped_cidrs: canonical_mapped.clone(),
                dns_capture: cfg.profile.dns_capture.to_string(),
                split_tunnel: cfg.profile.split_tunnel,
                allow_ipv6: cfg.profile.allow_ipv6,
                uptime_secs: cfg.metrics.started_at.elapsed().as_secs(),
                tx_bytes: cfg.metrics.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: cfg.metrics.rx_bytes.load(Ordering::Relaxed),
                tx_packets: cfg.metrics.tx_packets.load(Ordering::Relaxed),
                rx_packets: cfg.metrics.rx_packets.load(Ordering::Relaxed),
                proc_count,
            }),
        )
        .await;

        let mapped_suffix = if canonical_mapped.is_empty() {
            String::new()
        } else {
            format!(", mapped=[{}]", canonical_mapped.join(", "))
        };
        mgr.push_log(format!(
            "VPN active ({provider_label}): profile={}, iface={}, ip={} -> {}, mtu={}, mode=\"{}\", route_all_host={}, split_tunnel={}, dns_capture={}, dns_fallback={}, bypass_tailscale={}, cgroup={}, table={}, fwmark=0x{:x}, dns=[{}]{mapped_suffix}",
            cfg.profile_name,
            tun_ref.name(),
            tunnel_cfg.local_ip,
            tunnel_cfg.peer_ip,
            active_mtu,
            mode_label,
            cfg.profile.route_all_host,
            cfg.profile.split_tunnel,
            cfg.profile.dns_capture,
            cfg.profile.dns_fallback_on_nxdomain,
            cfg.profile.bypass_tailscale,
            cfg.profile.cgroup,
            cfg.profile.table,
            cfg.profile.fwmark,
            format_dns_list(&tunnel_cfg.dns_servers)
        ))
        .await;

        let session_local_ip = session.local_addr().map(|a| a.ip());
        let bypass = bypass_fwmark(cfg.profile.fwmark);
        let initial_route = if !gateway_is_udp {
            gateway_ip.and_then(|ip| probe_gateway_route(ip, bypass))
        } else {
            None
        };
        let mut nl_watcher = NetlinkRouteWatcher::open().ok().map(|mut w| {
            w.set_ignored_iface(Some(tun_ref.name()));
            w.set_ignored_table(Some(cfg.profile.table));
            w
        });
        let nl_grace_until = tokio::time::Instant::now() + Duration::from_millis(1500);
        let mut pending_nl_recheck = false;

        let (drop_reason, immediate_reconnect) = {
            let pump_fut =
                session.pump_session(tun_ref, Arc::clone(&cfg.metrics), &mut cfg.disconnect_rx);
            tokio::pin!(pump_fut);

            loop {
                tokio::select! {
                    reason = &mut pump_fut => {
                        break (reason, false);
                    }
                    _ = tokio::time::sleep_until(nl_grace_until), if pending_nl_recheck => {
                        pending_nl_recheck = false;
                        if let Some(divergence) = evaluate_route_and_env_change(
                            &mgr,
                            gateway_is_udp,
                            gateway_ip,
                            bypass,
                            &initial_route,
                            session_local_ip,
                            &mut net_guard,
                        ).await {
                            break divergence;
                        }
                    }
                    nl_res = async {
                        if let Some(ref mut w) = nl_watcher {
                            w.wait_change_event(Duration::from_millis(350)).await
                        } else {
                            std::future::pending().await
                        }
                    } => {
                        match nl_res {
                            Ok(_) => {
                                if tokio::time::Instant::now() < nl_grace_until {
                                    // Record that at least one event arrived during grace so we
                                    // perform a single re-check once grace expires.
                                    pending_nl_recheck = true;
                                    continue;
                                }
                                if let Some(divergence) = evaluate_route_and_env_change(
                                    &mgr,
                                    gateway_is_udp,
                                    gateway_ip,
                                    bypass,
                                    &initial_route,
                                    session_local_ip,
                                    &mut net_guard,
                                ).await {
                                    break divergence;
                                }
                            }
                            Err(e) => {
                                debug!("Netlink watcher ended ({e:#}); continuing without live route watch");
                                nl_watcher = None;
                            }
                        }
                    }
                }
            }
        };

        // All 4 TLS providers' pump_session already call logout() on "disconnected by user".
        if should_logout_after_pump(&drop_reason) {
            session.logout().await;
        }

        if let Some(ref ng) = net_guard {
            ng.set_tunnel_ready(false);
        }

        if *cfg.disconnect_rx.borrow() {
            break;
        }

        mgr.push_log(format!("Tunnel dropped: {drop_reason}")).await;

        if !cfg.auto_reconnect {
            teardown_guard_preserving_procs(
                &mgr,
                session_id,
                &cfg.profile.cgroup,
                &mut net_guard,
            )
            .await;
            mgr.set_phase_if_current(
                session_id,
                ConnectionPhase::Error {
                    profile_name: cfg.profile_name.clone(),
                    message: drop_reason,
                },
            )
            .await;
            return;
        }

        let (attempt, wait_secs) =
            reconnect_state.next_delay_after_drop(Instant::now(), immediate_reconnect);
        mgr.set_phase_if_current(
            session_id,
            ConnectionPhase::Reconnecting {
                profile_name: cfg.profile_name.clone(),
                gateway: gateway_label.clone(),
                attempt,
                next_retry_secs: wait_secs,
                last_error: drop_reason,
            },
        )
        .await;

        if wait_secs > 0
            && wait_for_retry_or_cancel(wait_secs, &mut cfg.disconnect_rx, &cfg.reconnect_now).await
        {
            break;
        }
    }

    teardown_guard_preserving_procs(&mgr, session_id, &cfg.profile.cgroup, &mut net_guard).await;
    {
        let mut guard = mgr.state.lock().await;
        if guard
            .active_session
            .as_ref()
            .is_some_and(|s| s.session_id == session_id)
        {
            if let Some(ref mut active) = guard.active_session {
                active.cgroup_ino = None;
                active.reconnect_at = None;
            }
            guard.phase = ConnectionPhase::Idle;
        }
    }
    drop(tun);
    if cfg.profile.route_all_host {
        mgr.push_log("VPN disconnected; full-PC routing and firewall rules torn down.")
            .await;
    } else {
        mgr.push_log("VPN disconnected cleanly; host network untouched.")
            .await;
    }
}

async fn wait_for_disconnect(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn wait_for_otp_with_timeout(
    mgr: &Arc<ServiceManager>,
    session_id: u64,
    profile_name: String,
    gateway: String,
    prompt: String,
    tokeninfo: String,
    disc: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> Result<SecretString> {
    let (tx, rx) = oneshot::channel();
    {
        let mut guard = mgr.state.lock().await;
        let Some(active) = guard
            .active_session
            .as_mut()
            .filter(|s| s.session_id == session_id)
        else {
            bail!("2FA cancelled by user");
        };
        active.pending_otp = Some(tx);
        active.reconnect_at = None;
        guard.phase = ConnectionPhase::OtpRequired {
            profile_name: profile_name.clone(),
            prompt,
            tokeninfo,
        };
    }

    tokio::select! {
        _ = wait_for_disconnect(disc) => {
            bail!("2FA cancelled by user");
        }
        _ = tokio::time::sleep(timeout) => {
            let mut guard = mgr.state.lock().await;
            if let Some(active) = guard
                .active_session
                .as_mut()
                .filter(|s| s.session_id == session_id)
            {
                active.pending_otp = None;
            }
            bail!("2FA prompt timed out after {}s", timeout.as_secs());
        }
        res = rx => {
            match res {
                Ok(Some(code)) => {
                    let mut guard = mgr.state.lock().await;
                    if guard
                        .active_session
                        .as_ref()
                        .is_some_and(|s| s.session_id == session_id)
                        && matches!(guard.phase, ConnectionPhase::OtpRequired { .. })
                    {
                        guard.phase = ConnectionPhase::Connecting {
                            profile_name,
                            gateway,
                        };
                    }
                    Ok(code)
                }
                _ => bail!("2FA cancelled by user"),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_connect_once(
    mgr: &Arc<ServiceManager>,
    session_id: u64,
    cfg: &ManagedSessionConfig,
    host_header: &str,
    pre_cookie: Option<SecretString>,
    initial_otp: Option<Zeroizing<String>>,
    fallback_addr: Option<SocketAddr>,
    prefer_fallback_addr: bool,
) -> Result<VpnSession> {
    let mut supplied_otp = initial_otp;
    let mgr_c = Arc::clone(mgr);
    let profile_name = cfg.profile_name.clone();
    let gateway_label = format!("{}:{}", cfg.host, cfg.port);
    let disc_rx = cfg.disconnect_rx.clone();
    let mut cancel_rx = cfg.disconnect_rx.clone();

    let connect_fut = VpnSession::connect(
        ConnectContext {
            profile: cfg.profile.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            host_header: host_header.to_string(),
            tls_mode: cfg.tls_mode.clone(),
            username: cfg.username.clone(),
            password: cfg.secrets.password.expose_secret().to_string(),
            pre_cookie: pre_cookie.as_ref().map(|c| c.expose_secret().to_string()),
            wg_private_key: cfg
                .secrets
                .wg_private_key
                .as_ref()
                .map(|k| k.expose_secret().to_string()),
            wg_preshared_key: cfg
                .secrets
                .wg_preshared_key
                .as_ref()
                .map(|k| k.expose_secret().to_string()),
            bypass_mark: Some(bypass_fwmark(cfg.profile.fwmark)),
            fallback_addr,
            prefer_fallback_addr,
        },
        move |chal: AuthChallenge| {
            let pre_otp = supplied_otp.take();
            let mgr_inner = Arc::clone(&mgr_c);
            let pname = profile_name.clone();
            let gw = gateway_label.clone();
            let mut disc = disc_rx.clone();
            async move {
                if *disc.borrow() {
                    bail!("2FA cancelled by user");
                }
                if let Some(code) = pre_otp {
                    return Ok(code.to_string());
                }

                let code = wait_for_otp_with_timeout(
                    &mgr_inner,
                    session_id,
                    pname,
                    gw,
                    chal.prompt,
                    chal.tokeninfo,
                    &mut disc,
                    Duration::from_secs(120),
                )
                .await?;
                Ok(code.expose_secret().to_string())
            }
        },
    );

    tokio::select! {
        _ = wait_for_disconnect(&mut cancel_rx) => {
            bail!("connection cancelled by user");
        }
        res = connect_fut => res,
    }
}

async fn wait_for_retry_or_cancel(
    secs: u64,
    disconnect_rx: &mut watch::Receiver<bool>,
    reconnect_now: &Notify,
) -> bool {
    tokio::select! {
        _ = wait_for_disconnect(disconnect_rx) => true,
        _ = reconnect_now.notified() => false,
        _ = tokio::time::sleep(Duration::from_secs(secs)) => false,
    }
}
