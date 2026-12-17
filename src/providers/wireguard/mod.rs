pub mod config_parser;

use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::config::{parse_ipv4_interface_addr, validate_base64_key32};
use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::tls::{self, set_socket_mark};
use crate::providers::{wait_disconnect, ConnectContext, SplitTunnelRoute, TunnelConfig};

const WG_BUF_SIZE: usize = 65536;

pub struct WireGuardSession {
    pub resolved_addr: SocketAddr,
    pub tunnel_config: TunnelConfig,
    pub udp: UdpSocket,
    pub tunn: Tunn,
    pub persistent_keepalive: u16,
}

impl WireGuardSession {
    pub async fn connect(ctx: &ConnectContext) -> Result<Self> {
        let priv_b64 = ctx
            .wg_private_key
            .as_deref()
            .or(ctx.profile.wireguard.private_key.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("WireGuard private key is required")?;
        let priv_bytes = validate_base64_key32(priv_b64, "WireGuard private key")?;

        let peer_pub_b64 = ctx
            .profile
            .wireguard
            .peer_public_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("WireGuard peer public key is required")?;
        let peer_pub_bytes = validate_base64_key32(peer_pub_b64, "WireGuard peer public key")?;

        let psk_opt = ctx
            .wg_preshared_key
            .as_deref()
            .or(ctx.profile.wireguard.preshared_key.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| validate_base64_key32(s, "WireGuard preshared key"))
            .transpose()?;

        let addr_str = ctx
            .profile
            .wireguard
            .address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("WireGuard interface IPv4 address is required (e.g. 10.66.0.2/32)")?;
        let (local_ip, _prefix) = parse_ipv4_interface_addr(addr_str)?;

        let mut dns_servers = Vec::new();
        for dns_s in &ctx.profile.wireguard.dns_servers {
            let ip: Ipv4Addr = dns_s
                .trim()
                .parse()
                .with_context(|| format!("invalid WireGuard DNS IP '{dns_s}'"))?;
            if !ip.is_unspecified() && !dns_servers.contains(&ip) {
                dns_servers.push(ip);
            }
        }

        let mut split_routes = Vec::new();
        for cidr in &ctx.profile.wireguard.allowed_ips {
            let route = SplitTunnelRoute::from_cidr_str(cidr)?;
            if route.prefix > 0 && !split_routes.contains(&route) {
                split_routes.push(route);
            }
        }

        let resolved_addr = tls::resolve_gateway_with_fallback(
            &ctx.host,
            ctx.port,
            ctx.bypass_mark,
            ctx.fallback_addr,
            ctx.prefer_fallback_addr,
        )
        .await?;
        info!(
            "Resolved WireGuard endpoint {}:{} -> {resolved_addr}",
            ctx.host, ctx.port
        );

        let bind_addr = if resolved_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr)
            .with_context(|| format!("failed binding WireGuard UDP socket on {bind_addr}"))?;
        if let Some(mark) = ctx.bypass_mark {
            set_socket_mark(std_sock.as_raw_fd(), mark)?;
        }
        std_sock
            .set_nonblocking(true)
            .context("failed setting WireGuard UDP socket non-blocking")?;
        let udp = UdpSocket::from_std(std_sock)
            .context("failed registering WireGuard UDP socket with tokio")?;

        let keepalive = ctx.profile.wireguard.persistent_keepalive.or(Some(25));
        let persistent_keepalive = keepalive.unwrap_or(0);
        let rand_idx: u32 = rand::random();
        let mut tunn = Tunn::new(
            StaticSecret::from(priv_bytes),
            PublicKey::from(peer_pub_bytes),
            psk_opt,
            keepalive,
            rand_idx,
            None,
        );

        // Perform Noise_IKpsk2 handshake over unconnected UDP (supports IP roaming cleanly)
        let mut rx_buf = vec![0u8; WG_BUF_SIZE];
        let mut out_buf = vec![0u8; WG_BUF_SIZE];
        match tunn.format_handshake_initiation(&mut out_buf, true) {
            TunnResult::WriteToNetwork(pkt) => {
                udp.send_to(pkt, resolved_addr)
                    .await
                    .context("failed sending initial WireGuard handshake")?;
            }
            TunnResult::Err(e) => {
                bail!("WireGuard handshake init error: {e:?}");
            }
            TunnResult::Done
            | TunnResult::WriteToTunnelV4(_, _)
            | TunnResult::WriteToTunnelV6(_, _) => {}
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut retry_tick = tokio::time::interval(Duration::from_secs(2));
        retry_tick.tick().await;

        loop {
            if tunn.time_since_last_handshake().is_some() {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    bail!("WireGuard handshake with {resolved_addr} timed out after 10s (check endpoint, keys, and firewall)");
                }
                _ = retry_tick.tick() => {
                    if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut out_buf, true) {
                        let _ = udp.send_to(pkt, resolved_addr).await;
                    }
                }
                recv_res = udp.recv_from(&mut rx_buf) => {
                    let (n, src) = recv_res.context("WireGuard UDP receive error during handshake")?;
                    if src.ip() != resolved_addr.ip() {
                        continue;
                    }
                    match tunn.decapsulate(None, &rx_buf[..n], &mut out_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            let _ = udp.send_to(pkt, resolved_addr).await;
                            // Drain any queued/follow-up packets
                            while let TunnResult::WriteToNetwork(q) = tunn.decapsulate(None, &[], &mut out_buf) {
                                let _ = udp.send_to(q, resolved_addr).await;
                            }
                        }
                        TunnResult::Err(e) => {
                            debug!("WireGuard handshake packet rejected: {e:?}");
                        }
                        _ => {}
                    }
                }
            }
        }

        let peer_ip = match resolved_addr.ip() {
            std::net::IpAddr::V4(ip) => ip,
            std::net::IpAddr::V6(_) => local_ip,
        };

        let tunnel_config = TunnelConfig {
            local_ip,
            peer_ip,
            mtu: ctx.profile.mtu,
            dns_servers,
            dns_suffix: None,
            dns_domains: Vec::new(),
            split_routes,
            session_timeout_secs: None,
        };

        Ok(Self {
            resolved_addr,
            tunnel_config,
            udp,
            tunn,
            persistent_keepalive,
        })
    }

    pub async fn pump(
        mut self,
        tun: Arc<TunDevice>,
        metrics: Arc<DaemonMetrics>,
        disconnect_rx: &mut watch::Receiver<bool>,
    ) -> String {
        let mut tun_buf = vec![0u8; WG_BUF_SIZE];
        let mut udp_buf = vec![0u8; WG_BUF_SIZE];
        let mut out_buf = vec![0u8; WG_BUF_SIZE];
        let mut current_mtu = self.tunnel_config.mtu;
        let mut last_rx = tokio::time::Instant::now();
        let mut timer_interval = tokio::time::interval(Duration::from_millis(250));
        timer_interval.tick().await;

        let reason = loop {
            tokio::select! {
                _ = wait_disconnect(disconnect_rx) => {
                    break "disconnected by user".to_string();
                }
                tun_res = tun.read_packet(&mut tun_buf) => {
                    match tun_res {
                        Ok(n) if n > 0 => {
                            if tun_buf[0] >> 4 != 4 {
                                continue;
                            }
                            metrics.tx_packets.fetch_add(1, Ordering::Relaxed);
                            metrics.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            match self.tunn.encapsulate(&tun_buf[..n], &mut out_buf) {
                                TunnResult::WriteToNetwork(pkt) => {
                                    if let Err(e) = self.udp.send_to(pkt, self.resolved_addr).await {
                                        if e.raw_os_error() == Some(libc::EMSGSIZE) {
                                            let next_mtu = if current_mtu > 1280 {
                                                current_mtu.saturating_sub(80).clamp(1200, current_mtu - 1)
                                            } else {
                                                current_mtu.saturating_sub(80).max(576)
                                            };
                                            if next_mtu < current_mtu {
                                                if let Err(mtu_err) = crate::net::routing::set_iface_mtu(tun.name(), next_mtu) {
                                                    warn!("Failed clamping {} MTU after EMSGSIZE: {mtu_err:#}", tun.name());
                                                } else {
                                                    warn!("WireGuard outer UDP EMSGSIZE; lowered {} MTU {current_mtu} -> {next_mtu}", tun.name());
                                                    current_mtu = next_mtu;
                                                }
                                            }
                                            continue;
                                        }
                                        break format!("WireGuard UDP send error: {e}");
                                    }
                                }
                                TunnResult::Err(e) => {
                                    warn!("WireGuard encapsulate error: {e:?}");
                                }
                                _ => {}
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            break format!("TUN read failed: {e}");
                        }
                    }
                }
                udp_res = self.udp.recv_from(&mut udp_buf) => {
                    match udp_res {
                        Ok((n, src)) if n > 0 => {
                            if src.ip() != self.resolved_addr.ip() {
                                continue;
                            }
                            match self.tunn.decapsulate(None, &udp_buf[..n], &mut out_buf) {
                                TunnResult::WriteToTunnelV4(pkt, _) => {
                                    last_rx = tokio::time::Instant::now();
                                    if let Err(e) = tun.write_packet(pkt).await {
                                        warn!("TUN write failed: {e}");
                                    } else {
                                        metrics.rx_packets.fetch_add(1, Ordering::Relaxed);
                                        metrics.rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                    }
                                }
                                TunnResult::WriteToNetwork(pkt) => {
                                    last_rx = tokio::time::Instant::now();
                                    if let Err(e) = self.udp.send_to(pkt, self.resolved_addr).await {
                                        if e.raw_os_error() != Some(libc::EMSGSIZE) {
                                            break format!("WireGuard UDP send error: {e}");
                                        }
                                    }
                                    while let TunnResult::WriteToNetwork(q) = self.tunn.decapsulate(None, &[], &mut out_buf) {
                                        if self.udp.send_to(q, self.resolved_addr).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                TunnResult::Done => {
                                    last_rx = tokio::time::Instant::now();
                                }
                                TunnResult::WriteToTunnelV6(_, _) => {
                                    last_rx = tokio::time::Instant::now();
                                }
                                TunnResult::Err(e) => {
                                    debug!("WireGuard decapsulate dropped packet: {e:?}");
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            break format!("WireGuard UDP receive error: {e}");
                        }
                    }
                }
                _ = timer_interval.tick() => {
                    if self.persistent_keepalive > 0 {
                        let max_idle = Duration::from_secs(
                            (u64::from(self.persistent_keepalive) * 2 + 15).max(65),
                        );
                        if last_rx.elapsed() >= max_idle {
                            break format!(
                                "WireGuard peer unresponsive (no authenticated packet for {}s)",
                                max_idle.as_secs()
                            );
                        }
                    }
                    match self.tunn.update_timers(&mut out_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            if let Err(e) = self.udp.send_to(pkt, self.resolved_addr).await {
                                if e.raw_os_error() != Some(libc::EMSGSIZE) {
                                    break format!("WireGuard keepalive UDP send error: {e}");
                                }
                            }
                        }
                        TunnResult::Err(WireGuardError::ConnectionExpired) => {
                            break "WireGuard session expired (peer unreachable)".to_string();
                        }
                        TunnResult::Err(e) => {
                            warn!("WireGuard timer error: {e:?}");
                        }
                        _ => {}
                    }
                }
            }
        };

        if reason != "disconnected by user" {
            warn!("WireGuard session interrupted: {reason}");
        }
        reason
    }
}
