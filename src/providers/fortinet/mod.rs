pub mod framing;
pub mod http;
pub mod xml;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Mutex};
use tokio_rustls::client::TlsStream;
use tracing::{debug, info, warn};

use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::fortinet::http::{Credentials, LoginOutcome, OtpChallenge};
use crate::providers::fortinet::xml::VpnXmlConfig;
use crate::providers::ppp::{PppConfig, PppEngine, PppOutcome};
use crate::providers::tls::{self, TlsVerifyMode};
use crate::providers::{wait_disconnect, AbortOnDrop, TunnelConfig};

#[derive(Debug, Clone)]
pub struct FortiConnectOptions {
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub tls_mode: TlsVerifyMode,
    pub username: String,
    pub password: String,
    pub realm: Option<String>,
    pub pre_cookie: Option<String>,
    pub requested_mtu: u16,
    pub bypass_mark: Option<u32>,
    pub fallback_addr: Option<SocketAddr>,
    pub prefer_fallback_addr: bool,
}

pub struct FortiSession {
    pub host: String,
    pub port: u16,
    pub resolved_addr: SocketAddr,
    pub host_header: String,
    pub tls_mode: TlsVerifyMode,
    pub bypass_mark: Option<u32>,
    pub cookie: String,
    pub xml: VpnXmlConfig,
    pub tunnel_config: TunnelConfig,
    pub stream: TlsStream<TcpStream>,
    pub ppp: PppEngine,
}

impl FortiSession {
    pub async fn connect<F, Fut>(opts: FortiConnectOptions, mut otp_provider: F) -> Result<Self>
    where
        F: FnMut(OtpChallenge) -> Fut,
        Fut: std::future::Future<Output = Result<String>>,
    {
        let resolved_addr = tls::resolve_gateway_with_fallback(
            &opts.host,
            opts.port,
            opts.bypass_mark,
            opts.fallback_addr,
            opts.prefer_fallback_addr,
        )
        .await?;
        info!(
            "Resolved FortiGate gateway {}:{} -> {resolved_addr}",
            opts.host, opts.port
        );

        let cookie = if let Some(c) = opts.pre_cookie.clone().filter(|s| !s.is_empty()) {
            c
        } else {
            let creds = Credentials {
                username: opts.username.clone(),
                password: opts.password.clone(),
                realm: opts.realm.clone(),
            };
            match http::login_step1(
                &opts.tls_mode,
                resolved_addr,
                &opts.host,
                &opts.host_header,
                &creds,
                opts.bypass_mark,
            )
            .await
            .context("FortiGate login step 1 failed")?
            {
                LoginOutcome::Authenticated(cookie) => cookie,
                LoginOutcome::Challenge(chal) => {
                    let code = otp_provider(chal.clone()).await?;
                    http::login_step2_otp(
                        &opts.tls_mode,
                        resolved_addr,
                        &opts.host,
                        &opts.host_header,
                        &creds,
                        &chal,
                        &code,
                        opts.bypass_mark,
                    )
                    .await
                    .context("FortiGate 2FA verification failed")?
                }
            }
        };

        let xml = http::fetch_vpn_xml(
            &opts.tls_mode,
            resolved_addr,
            &opts.host,
            &opts.host_header,
            &cookie,
            opts.bypass_mark,
        )
        .await
        .context("Failed to fetch /remote/fortisslvpn_xml")?;

        let mut stream = http::open_tunnel_stream(
            &opts.tls_mode,
            resolved_addr,
            &opts.host,
            &opts.host_header,
            &cookie,
            opts.bypass_mark,
        )
        .await
        .context("Failed to open /remote/sslvpn-tunnel stream")?;

        let ppp_cfg = PppConfig {
            mru: opts.requested_mtu,
            initial_ip: xml.assigned_ip,
            initial_dns1: xml.dns_servers.first().copied(),
            initial_dns2: xml.dns_servers.get(1).copied(),
        };
        let mut ppp = PppEngine::new(ppp_cfg);

        for frame in ppp.start() {
            framing::write_frame(&mut stream, &frame)
                .await
                .context("Failed to write initial LCP frame")?;
        }

        let handshake_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut retransmit_interval = tokio::time::interval(Duration::from_secs(3));
        retransmit_interval.tick().await;

        let mut read_buf = Vec::with_capacity(4096);
        let params = loop {
            tokio::select! {
                _ = tokio::time::sleep_until(handshake_deadline) => {
                    anyhow::bail!("PPP handshake timed out after 30s");
                }
                _ = retransmit_interval.tick() => {
                    let frames = ppp.next_retransmit_frames()?;
                    for frame in frames {
                        framing::write_frame(&mut stream, &frame).await?;
                    }
                }
                res = framing::read_frame(&mut stream, &mut read_buf) => {
                    res.context("Failed reading PPP frame during negotiation")?;
                    match ppp.handle_frame(&read_buf)? {
                        PppOutcome::Send(frames) => {
                            for frame in frames {
                                framing::write_frame(&mut stream, &frame).await?;
                            }
                            if let Some(params) = ppp.params().cloned() {
                                break params;
                            }
                        }
                        PppOutcome::Up { frames, params } => {
                            for frame in frames {
                                framing::write_frame(&mut stream, &frame).await?;
                            }
                            break params;
                        }
                        PppOutcome::Terminate { frames } => {
                            for frame in frames {
                                let _ = framing::write_frame(&mut stream, &frame).await;
                            }
                            anyhow::bail!("Gateway terminated PPP session during negotiation");
                        }
                        PppOutcome::IpPacket(_) | PppOutcome::None => {}
                    }
                }
            }
        };

        let (dns_servers, dns_suffix, dns_domains) =
            merge_fortinet_dns_and_domains(&params.dns_servers, &xml);

        let tunnel_config = TunnelConfig {
            local_ip: params.local_ip,
            peer_ip: params.peer_ip,
            mtu: params.mtu.min(opts.requested_mtu),
            dns_servers,
            dns_suffix,
            dns_domains,
            split_routes: xml.split_routes.clone(),
            session_timeout_secs: xml.session_timeout_secs,
        };

        Ok(Self {
            host: opts.host,
            port: opts.port,
            resolved_addr,
            host_header: opts.host_header,
            tls_mode: opts.tls_mode,
            bypass_mark: opts.bypass_mark,
            cookie,
            xml,
            tunnel_config,
            stream,
            ppp,
        })
    }

    pub async fn logout(&self) {
        let _ = http::logout(
            &self.tls_mode,
            self.resolved_addr,
            &self.host,
            &self.host_header,
            &self.cookie,
            self.bypass_mark,
        )
        .await;
    }

    pub async fn pump(
        self,
        tun: Arc<TunDevice>,
        metrics: Arc<DaemonMetrics>,
        disconnect_rx: &mut watch::Receiver<bool>,
    ) -> String {
        let tls_mode = self.tls_mode.clone();
        let host = self.host.clone();
        let resolved_addr = self.resolved_addr;
        let host_header = self.host_header.clone();
        let cookie = self.cookie.clone();
        let bypass_mark = self.bypass_mark;
        let tun_mtu = self.tunnel_config.mtu;

        let (mut tls_rx, mut tls_tx) = tokio::io::split(self.stream);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(64);
        let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(1024);
        let ppp = Arc::new(Mutex::new(self.ppp));
        let (drop_tx, mut drop_rx) = mpsc::unbounded_channel::<String>();

        let drop_w = drop_tx.clone();
        let _writer_task = AbortOnDrop(tokio::spawn(async move {
            let mut ctrl_closed = false;
            let mut data_closed = false;
            loop {
                let frame = tokio::select! {
                    biased;
                    c = ctrl_rx.recv(), if !ctrl_closed => match c {
                        Some(f) => f,
                        None => { ctrl_closed = true; continue; }
                    },
                    d = data_rx.recv(), if !data_closed => match d {
                        Some(f) => f,
                        None => { data_closed = true; continue; }
                    },
                    else => break,
                };
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    framing::write_frame(&mut tls_tx, &frame),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        let _ = drop_w.send(format!("TLS tunnel write error: {e}"));
                        break;
                    }
                    Err(_) => {
                        let _ = drop_w.send("TLS tunnel write timed out after 10s".to_string());
                        break;
                    }
                }
            }
        }));

        let tun_w = Arc::clone(&tun);
        let ppp_r = Arc::clone(&ppp);
        let ctrl_tx_r = ctrl_tx.clone();
        let metrics_r = Arc::clone(&metrics);
        let drop_r = drop_tx.clone();
        let _tls_reader_task = AbortOnDrop(tokio::spawn(async move {
            let mut buf = Vec::with_capacity(4096);
            loop {
                match framing::read_frame(&mut tls_rx, &mut buf).await {
                    Ok(()) => {
                        let outcome = {
                            let mut guard = ppp_r.lock().await;
                            guard.handle_frame(&buf)
                        };
                        match outcome {
                            Ok(PppOutcome::IpPacket(pkt)) => {
                                if pkt.first().map(|b| b >> 4) == Some(4) {
                                    if let Err(e) = tun_w.write_packet(&pkt).await {
                                        warn!("TUN write failed: {e}");
                                    } else {
                                        metrics_r.rx_packets.fetch_add(1, Ordering::Relaxed);
                                        metrics_r
                                            .rx_bytes
                                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                    }
                                }
                            }
                            Ok(PppOutcome::Send(frames)) | Ok(PppOutcome::Up { frames, .. }) => {
                                for f in frames {
                                    if ctrl_tx_r.send(f).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Ok(PppOutcome::Terminate { frames }) => {
                                for f in frames {
                                    let _ = ctrl_tx_r.send(f).await;
                                }
                                let _ =
                                    drop_r.send("Gateway sent PPP Terminate-Request".to_string());
                                break;
                            }
                            Ok(PppOutcome::None) => {}
                            Err(e) => {
                                warn!("PPP frame error: {e}");
                            }
                        }
                    }
                    Err(e) => {
                        let _ = drop_r.send(format!("TLS tunnel closed: {e}"));
                        break;
                    }
                }
            }
        }));

        let tun_r = Arc::clone(&tun);
        let data_tx_tun = data_tx.clone();
        let metrics_t = Arc::clone(&metrics);
        let drop_t = drop_tx.clone();
        let _tun_reader_task = AbortOnDrop(tokio::spawn(async move {
            let buf_len = usize::from(tun_mtu).saturating_add(128).max(4096);
            let mut buf = vec![0u8; buf_len];
            loop {
                match tun_r.read_packet(&mut buf).await {
                    Ok(n) if n > 0 => {
                        if buf[0] >> 4 != 4 {
                            continue;
                        }
                        let frame = PppEngine::encode_ip_packet(&buf[..n]);
                        metrics_t.tx_packets.fetch_add(1, Ordering::Relaxed);
                        metrics_t.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        match data_tx_tun.try_send(frame) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {}
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    Ok(_) => continue,
                    Err(e) => {
                        debug!("TUN read ended: {e}");
                        let _ = drop_t.send(format!("TUN read error: {e}"));
                        break;
                    }
                }
            }
        }));

        let ppp_k = Arc::clone(&ppp);
        let ctrl_tx_k = ctrl_tx.clone();
        let drop_k = drop_tx.clone();
        let _keepalive_task = AbortOnDrop(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            interval.tick().await;
            loop {
                interval.tick().await;
                let (missed, echo_frame) = {
                    let mut guard = ppp_k.lock().await;
                    let missed = guard.outstanding_echoes();
                    let frame = guard.build_echo_request();
                    (missed, frame)
                };
                if missed >= 3 {
                    let _ = drop_k.send("LCP keepalive timed out (3 missed replies)".to_string());
                    break;
                }
                match ctrl_tx_k.try_send(echo_frame) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        let _ =
                            drop_k.send("FortiGate keepalive control queue saturated".to_string());
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
        }));

        let reason = tokio::select! {
            _ = wait_disconnect(disconnect_rx) => {
                let term = ppp.lock().await.build_terminate_request();
                let _ = tokio::time::timeout(Duration::from_millis(300), ctrl_tx.send(term)).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = http::logout(
                    &tls_mode,
                    resolved_addr,
                    &host,
                    &host_header,
                    &cookie,
                    bypass_mark,
                )
                .await;
                "disconnected by user".to_string()
            }
            msg = drop_rx.recv() => {
                msg.unwrap_or_else(|| "tunnel stream ended".to_string())
            }
        };

        drop(ctrl_tx);
        drop(data_tx);
        if reason != "disconnected by user" {
            warn!("FortiGate VPN session interrupted: {reason}");
        }
        reason
    }
}

fn merge_fortinet_dns_and_domains(
    ppp_dns: &[std::net::Ipv4Addr],
    xml: &VpnXmlConfig,
) -> (Vec<std::net::Ipv4Addr>, Option<String>, Vec<String>) {
    let mut dns_servers = Vec::new();
    for ip in ppp_dns
        .iter()
        .copied()
        .chain(xml.dns_servers.iter().copied())
        .chain(xml.split_dns_servers.iter().copied())
    {
        if !ip.is_unspecified() && !ip.is_loopback() && !dns_servers.contains(&ip) {
            dns_servers.push(ip);
        }
    }

    let mut dns_domains = Vec::new();
    for d in xml.dns_domains.iter().chain(xml.split_dns_domains.iter()) {
        let trimmed = d.trim();
        if !trimmed.is_empty()
            && !dns_domains
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            dns_domains.push(trimmed.to_string());
        }
    }
    let dns_suffix = dns_domains.first().cloned();
    (dns_servers, dns_suffix, dns_domains)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_merge_fortinet_preserves_split_dns_servers_and_multi_domains() {
        let xml = VpnXmlConfig {
            dns_servers: vec![Ipv4Addr::new(10, 99, 0, 53)],
            split_dns_servers: vec![Ipv4Addr::new(10, 99, 0, 53), Ipv4Addr::new(10, 10, 2, 53)],
            dns_domains: vec!["corp.internal".into()],
            split_dns_domains: vec!["CORP.INTERNAL".into(), "eng.corp.internal".into()],
            ..Default::default()
        };
        let (servers, suffix, domains) =
            merge_fortinet_dns_and_domains(&[Ipv4Addr::LOCALHOST], &xml);
        assert_eq!(
            servers,
            vec![Ipv4Addr::new(10, 99, 0, 53), Ipv4Addr::new(10, 10, 2, 53)]
        );
        assert_eq!(suffix.as_deref(), Some("corp.internal"));
        assert_eq!(domains, vec!["corp.internal", "eng.corp.internal"]);
    }
}
