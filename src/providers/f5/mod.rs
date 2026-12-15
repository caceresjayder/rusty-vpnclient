pub mod framing;
pub mod xml;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Mutex};
use tokio_rustls::client::TlsStream;
use tracing::{debug, info, warn};

use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::f5::framing::F5FramingMode;
use crate::providers::http_util::{
    build_cookie_header, merge_cookies, percent_encode_form, read_http_upgrade_headers,
    send_http_request, HttpEndpoint,
};
use crate::providers::ppp::{PppConfig, PppEngine, PppOutcome};
use crate::providers::tls::{self, connect_tls_addr_marked, TlsVerifyMode};
use crate::providers::{AuthChallenge, ConnectContext, TunnelConfig};

const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) RustyVPNClient/1.0";

pub struct F5Session {
    pub host: String,
    pub host_header: String,
    pub resolved_addr: SocketAddr,
    pub tls_mode: TlsVerifyMode,
    pub bypass_mark: Option<u32>,
    pub mrh_session: String,
    pub framing_mode: F5FramingMode,
    pub tunnel_config: TunnelConfig,
    pub stream: TlsStream<TcpStream>,
    pub ppp: PppEngine,
}

fn extract_mrh_session(cookies: &[(String, String)]) -> Option<String> {
    cookies
        .iter()
        .rev()
        .find(|(k, v)| k == "MRHSession" && !v.is_empty() && v != "deleted")
        .map(|(_, v)| v.clone())
}

impl F5Session {
    pub async fn connect<F, Fut>(ctx: ConnectContext, mut otp_provider: F) -> Result<Self>
    where
        F: FnMut(AuthChallenge) -> Fut,
        Fut: std::future::Future<Output = Result<String>>,
    {
        let resolved_addr = match tls::resolve_gateway_addr(&ctx.host, ctx.port).await {
            Ok(addr) => addr,
            Err(dns_err) => {
                if let Some(fb) = ctx.fallback_addr {
                    warn!(
                        "DNS lookup for {}:{} failed ({dns_err:#}); reusing cached F5 BIG-IP IP {fb}",
                        ctx.host, ctx.port
                    );
                    fb
                } else {
                    return Err(dns_err);
                }
            }
        };
        info!(
            "Resolved F5 BIG-IP gateway {}:{} -> {resolved_addr}",
            ctx.host, ctx.port
        );

        let ep = HttpEndpoint {
            tls_mode: &ctx.tls_mode,
            resolved_addr,
            host: &ctx.host,
            host_header: &ctx.host_header,
            bypass_mark: ctx.bypass_mark,
            user_agent: USER_AGENT,
        };

        let mrh_session = if let Some(tok) = ctx.pre_cookie.clone().filter(|s| !s.is_empty()) {
            tok
        } else {
            let mut jar = Vec::new();
            if let Ok(pre) = send_http_request(
                &ep,
                "GET",
                "/my.policy",
                None,
                None,
                &[],
                None,
                Duration::from_secs(15),
            )
            .await
            {
                merge_cookies(&mut jar, pre.set_cookies());
            }

            let login_body = format!(
                "username={}&password={}",
                percent_encode_form(&ctx.username),
                percent_encode_form(&ctx.password),
            );
            let cookie_hdr = build_cookie_header(&jar);
            let resp = send_http_request(
                &ep,
                "POST",
                "/my.policy",
                Some(&cookie_hdr),
                Some("application/x-www-form-urlencoded"),
                &[],
                Some(&login_body),
                Duration::from_secs(20),
            )
            .await
            .context("F5 /my.policy authentication failed")?;

            if resp.status >= 400 {
                bail!("F5 /my.policy returned HTTP {}", resp.status);
            }
            merge_cookies(&mut jar, resp.set_cookies());

            let body_str = String::from_utf8_lossy(&resp.body);
            let mrh = if body_str.to_ascii_lowercase().contains("token")
                || body_str.to_ascii_lowercase().contains("otp")
                || body_str.to_ascii_lowercase().contains("challenge")
            {
                let code = otp_provider(AuthChallenge {
                    prompt: "Enter F5 BIG-IP 2FA / OTP code:".to_string(),
                    tokeninfo: String::new(),
                })
                .await?;
                let otp_body = format!("_F5_challenge={}", percent_encode_form(code.trim()));
                let c2 = build_cookie_header(&jar);
                let r2 = send_http_request(
                    &ep,
                    "POST",
                    "/my.policy",
                    Some(&c2),
                    Some("application/x-www-form-urlencoded"),
                    &[],
                    Some(&otp_body),
                    Duration::from_secs(90),
                )
                .await?;
                merge_cookies(&mut jar, r2.set_cookies());
                extract_mrh_session(&jar)
            } else {
                extract_mrh_session(&jar)
            };

            mrh.context("F5 login failed: server did not issue MRHSession cookie")?
        };

        let cookie_hdr = format!("MRHSession={mrh_session}");
        let cfg_resp = send_http_request(
            &ep,
            "GET",
            "/vdesk/vpn/index.php3?outform=xml&client_version=2.0",
            Some(&cookie_hdr),
            None,
            &[],
            None,
            Duration::from_secs(15),
        )
        .await
        .context("F5 failed fetching /vdesk/vpn/index.php3")?;

        if cfg_resp.status >= 400 {
            bail!(
                "F5 /vdesk/vpn/index.php3 returned HTTP {}",
                cfg_resp.status
            );
        }

        let f5_xml = xml::parse_f5_vpn_xml(&String::from_utf8_lossy(&cfg_resp.body))?;
        let framing_mode = if f5_xml.hdlc_framing {
            F5FramingMode::Hdlc
        } else {
            F5FramingMode::LengthPrefixed
        };
        let framing_param = if f5_xml.hdlc_framing { "yes" } else { "no" };

        let mut stream = connect_tls_addr_marked(
            resolved_addr,
            &ctx.host,
            &ctx.tls_mode,
            ctx.bypass_mark,
        )
        .await?;

        let myvpn_path = format!(
            "/myvpn?sess={}&hdlc_framing={framing_param}&ipv4=1&ipv6=0&Z=none&hostname=rusty-vpnclient",
            percent_encode_form(&mrh_session)
        );
        let req = format!(
            "GET {myvpn_path} HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: {USER_AGENT}\r\n\
             Cookie: MRHSession={mrh_session}\r\n\r\n",
            ctx.host_header
        );
        stream
            .write_all(req.as_bytes())
            .await
            .context("failed opening F5 /myvpn tunnel")?;
        stream.flush().await.ok();

        let (status, _hdrs, _) = tokio::time::timeout(
            Duration::from_secs(15),
            read_http_upgrade_headers(&mut stream),
        )
        .await
        .context("timed out waiting for F5 /myvpn HTTP response")??;

        if status != 200 && status != 101 {
            bail!("F5 /myvpn rejected tunnel with HTTP {status}");
        }

        let mut ppp = PppEngine::new(PppConfig {
            mru: ctx.profile.mtu,
            initial_ip: f5_xml.assigned_ip,
            initial_dns1: f5_xml.dns_servers.first().copied(),
            initial_dns2: f5_xml.dns_servers.get(1).copied(),
        });

        for frame in ppp.start() {
            framing::write_f5_frame(&mut stream, framing_mode, &frame)
                .await
                .context("Failed writing initial F5 PPP LCP frame")?;
        }

        let handshake_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut retransmit_interval = tokio::time::interval(Duration::from_secs(3));
        retransmit_interval.tick().await;

        let mut read_buf = Vec::with_capacity(4096);
        let params = loop {
            tokio::select! {
                _ = tokio::time::sleep_until(handshake_deadline) => {
                    bail!("F5 PPP handshake timed out after 30s");
                }
                _ = retransmit_interval.tick() => {
                    for frame in ppp.next_retransmit_frames()? {
                        framing::write_f5_frame(&mut stream, framing_mode, &frame).await?;
                    }
                }
                res = framing::read_f5_frame(&mut stream, framing_mode, &mut read_buf) => {
                    res.context("Failed reading F5 PPP frame during negotiation")?;
                    match ppp.handle_frame(&read_buf)? {
                        PppOutcome::Send(frames) => {
                            for frame in frames {
                                framing::write_f5_frame(&mut stream, framing_mode, &frame).await?;
                            }
                            if let Some(p) = ppp.params().cloned() {
                                break p;
                            }
                        }
                        PppOutcome::Up { frames, params } => {
                            for frame in frames {
                                framing::write_f5_frame(&mut stream, framing_mode, &frame).await?;
                            }
                            break params;
                        }
                        PppOutcome::Terminate { frames } => {
                            for frame in frames {
                                let _ = framing::write_f5_frame(&mut stream, framing_mode, &frame).await;
                            }
                            bail!("F5 gateway terminated PPP session during negotiation");
                        }
                        PppOutcome::IpPacket(_) | PppOutcome::None => {}
                    }
                }
            }
        };

        let mut dns_servers = Vec::new();
        for ip in params
            .dns_servers
            .into_iter()
            .chain(f5_xml.dns_servers.iter().copied())
        {
            if !ip.is_unspecified() && !dns_servers.contains(&ip) {
                dns_servers.push(ip);
            }
        }

        let tunnel_config = TunnelConfig {
            local_ip: params.local_ip,
            peer_ip: params.peer_ip,
            mtu: params.mtu.min(ctx.profile.mtu),
            dns_servers,
            dns_suffix: f5_xml.dns_suffix,
            split_routes: f5_xml.split_routes,
            session_timeout_secs: None,
        };

        Ok(Self {
            host: ctx.host,
            host_header: ctx.host_header,
            resolved_addr,
            tls_mode: ctx.tls_mode,
            bypass_mark: ctx.bypass_mark,
            mrh_session,
            framing_mode,
            tunnel_config,
            stream,
            ppp,
        })
    }

    pub async fn logout(&self) {
        let ep = HttpEndpoint {
            tls_mode: &self.tls_mode,
            resolved_addr: self.resolved_addr,
            host: &self.host,
            host_header: &self.host_header,
            bypass_mark: self.bypass_mark,
            user_agent: USER_AGENT,
        };
        let cookie_hdr = format!("MRHSession={}", self.mrh_session);
        let _ = send_http_request(
            &ep,
            "GET",
            "/vdesk/hangup.php3",
            Some(&cookie_hdr),
            None,
            &[],
            None,
            Duration::from_secs(5),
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
        let cookie = self.mrh_session.clone();
        let bypass_mark = self.bypass_mark;
        let framing_mode = self.framing_mode;

        let (mut tls_rx, mut tls_tx) = tokio::io::split(self.stream);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let ppp = Arc::new(Mutex::new(self.ppp));
        let (drop_tx, mut drop_rx) = mpsc::unbounded_channel::<String>();

        let drop_w = drop_tx.clone();
        let writer_task = tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if let Err(e) = framing::write_f5_frame(&mut tls_tx, framing_mode, &frame).await {
                    let _ = drop_w.send(format!("F5 tunnel write error: {e}"));
                    break;
                }
            }
        });

        let tun_w = Arc::clone(&tun);
        let ppp_r = Arc::clone(&ppp);
        let out_tx_r = out_tx.clone();
        let metrics_r = Arc::clone(&metrics);
        let drop_r = drop_tx.clone();
        let reader_task = tokio::spawn(async move {
            let mut buf = Vec::with_capacity(4096);
            loop {
                match framing::read_f5_frame(&mut tls_rx, framing_mode, &mut buf).await {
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
                                    if out_tx_r.send(f).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Ok(PppOutcome::Terminate { frames }) => {
                                for f in frames {
                                    let _ = out_tx_r.send(f).await;
                                }
                                let _ = drop_r.send("F5 gateway sent PPP Terminate-Request".to_string());
                                break;
                            }
                            Ok(PppOutcome::None) => {}
                            Err(e) => {
                                warn!("F5 PPP frame error: {e}");
                            }
                        }
                    }
                    Err(e) => {
                        let _ = drop_r.send(format!("F5 tunnel closed: {e}"));
                        break;
                    }
                }
            }
        });

        let tun_r = Arc::clone(&tun);
        let out_tx_tun = out_tx.clone();
        let metrics_t = Arc::clone(&metrics);
        let tun_reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match tun_r.read_packet(&mut buf).await {
                    Ok(n) if n > 0 => {
                        if buf[0] >> 4 != 4 {
                            continue;
                        }
                        let frame = PppEngine::encode_ip_packet(&buf[..n]);
                        metrics_t.tx_packets.fetch_add(1, Ordering::Relaxed);
                        metrics_t.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if out_tx_tun.send(frame).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        debug!("TUN read ended: {e}");
                        break;
                    }
                }
            }
        });

        let ppp_k = Arc::clone(&ppp);
        let out_tx_k = out_tx.clone();
        let drop_k = drop_tx.clone();
        let keepalive_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(20));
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
                    let _ = drop_k.send("F5 LCP keepalive timed out (3 missed replies)".to_string());
                    break;
                }
                if out_tx_k.send(echo_frame).await.is_err() {
                    break;
                }
            }
        });

        let reason = tokio::select! {
            _ = disconnect_rx.changed() => {
                let term = ppp.lock().await.build_terminate_request();
                let _ = tokio::time::timeout(Duration::from_millis(400), out_tx.send(term)).await;
                tokio::time::sleep(Duration::from_millis(120)).await;
                let ep = HttpEndpoint {
                    tls_mode: &tls_mode,
                    resolved_addr,
                    host: &host,
                    host_header: &host_header,
                    bypass_mark,
                    user_agent: USER_AGENT,
                };
                let cookie_hdr = format!("MRHSession={cookie}");
                let _ = send_http_request(
                    &ep,
                    "GET",
                    "/vdesk/hangup.php3",
                    Some(&cookie_hdr),
                    None,
                    &[],
                    None,
                    Duration::from_secs(5),
                )
                .await;
                "disconnected by user".to_string()
            }
            msg = drop_rx.recv() => {
                msg.unwrap_or_else(|| "tunnel stream ended".to_string())
            }
        };

        drop(out_tx);
        tun_reader_task.abort();
        reader_task.abort();
        keepalive_task.abort();
        writer_task.abort();
        if reason != "disconnected by user" {
            warn!("F5 BIG-IP VPN session interrupted: {reason}");
        }
        reason
    }
}
