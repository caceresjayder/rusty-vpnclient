pub mod cstp;
pub mod xml;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::client::TlsStream;
use tracing::{debug, info, warn};

use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::http_util::{read_http_upgrade_headers, send_http_request, HttpEndpoint};
use crate::providers::tls::{self, connect_tls_addr_marked, TlsVerifyMode};
use crate::providers::{AuthChallenge, ConnectContext, TunnelConfig};

const USER_AGENT: &str = "AnyConnect Linux_64 4.10.07061";

pub struct AnyConnectSession {
    pub host: String,
    pub host_header: String,
    pub resolved_addr: SocketAddr,
    pub tls_mode: TlsVerifyMode,
    pub bypass_mark: Option<u32>,
    pub session_token: String,
    pub dpd_interval_secs: u64,
    pub tunnel_config: TunnelConfig,
    pub stream: TlsStream<TcpStream>,
}

impl AnyConnectSession {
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
                        "DNS lookup for {}:{} failed ({dns_err:#}); reusing cached AnyConnect IP {fb}",
                        ctx.host, ctx.port
                    );
                    fb
                } else {
                    return Err(dns_err);
                }
            }
        };
        info!(
            "Resolved AnyConnect gateway {}:{} -> {resolved_addr}",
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

        let session_token = if let Some(tok) = ctx.pre_cookie.clone().filter(|s| !s.is_empty()) {
            tok
        } else {
            let group = ctx.profile.realm.as_deref();
            let init_xml = xml::build_init_xml(group);
            let mut resp = send_http_request(
                &ep,
                "POST",
                "/",
                None,
                Some("application/xml"),
                &[("X-Aggregate-Auth", "1"), ("X-Transcend-Version", "1")],
                Some(&init_xml),
                Duration::from_secs(20),
            )
            .await
            .context("AnyConnect init POST / failed")?;

            let mut steps = 0usize;
            let mut sent_password = false;
            loop {
                steps += 1;
                if steps > 6 {
                    bail!("AnyConnect authentication exceeded maximum challenge steps");
                }
                if resp.status >= 400 {
                    bail!("AnyConnect auth returned HTTP {}", resp.status);
                }

                let body_str = String::from_utf8_lossy(&resp.body);
                let parsed = xml::parse_config_auth(&body_str)?;
                if let Some(err) = parsed.error.as_deref().filter(|s| !s.is_empty()) {
                    bail!("AnyConnect authentication rejected: {err}");
                }
                if let Some(tok) = parsed.session_token.as_ref().filter(|s| !s.is_empty()) {
                    break tok.clone();
                }
                if parsed.auth_type == "complete" {
                    bail!("AnyConnect returned type=complete without session-token");
                }

                let opaque = parsed.opaque_inner.as_deref();
                let reply_xml = if !sent_password || parsed.has_username_and_password() {
                    sent_password = true;
                    xml::build_auth_reply_xml(
                        &[
                            ("username", ctx.username.as_str()),
                            ("password", ctx.password.as_str()),
                        ],
                        group,
                        opaque,
                    )
                } else {
                    let field_name = parsed.challenge_field_name().unwrap_or("answer");
                    let prompt = parsed
                        .message
                        .clone()
                        .unwrap_or_else(|| "Enter 2FA/OTP code for AnyConnect:".to_string());
                    let code = otp_provider(AuthChallenge {
                        prompt,
                        tokeninfo: String::new(),
                    })
                    .await?;
                    xml::build_auth_reply_xml(&[(field_name, code.trim())], group, opaque)
                };

                resp = send_http_request(
                    &ep,
                    "POST",
                    "/",
                    None,
                    Some("application/xml"),
                    &[("X-Aggregate-Auth", "1"), ("X-Transcend-Version", "1")],
                    Some(&reply_xml),
                    Duration::from_secs(90),
                )
                .await
                .context("AnyConnect auth-reply POST / failed")?;
            }
        };

        let mut stream =
            connect_tls_addr_marked(resolved_addr, &ctx.host, &ctx.tls_mode, ctx.bypass_mark)
                .await?;

        let connect_req = format!(
            "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: {USER_AGENT}\r\n\
             Cookie: webvpn={session_token}\r\n\
             X-CSTP-Version: 1\r\n\
             X-CSTP-Hostname: rusty-vpnclient\r\n\
             X-CSTP-MTU: {}\r\n\
             X-CSTP-Address-Type: IPV4\r\n\
             X-AnyConnect-Platform: linux-64\r\n\r\n",
            ctx.host_header, ctx.profile.mtu
        );
        stream
            .write_all(connect_req.as_bytes())
            .await
            .context("failed sending CONNECT /CSCOSSLC/tunnel")?;
        stream.flush().await.ok();

        let (status, headers, _) = tokio::time::timeout(
            Duration::from_secs(20),
            read_http_upgrade_headers(&mut stream),
        )
        .await
        .context("timed out waiting for CSTP CONNECT response")??;

        if status != 200 {
            bail!("AnyConnect /CSCOSSLC/tunnel rejected session with HTTP {status}");
        }

        let (tunnel_config, dpd_interval_secs) =
            cstp::parse_cstp_connect_headers(&headers, resolved_addr.ip(), ctx.profile.mtu)?;

        Ok(Self {
            host: ctx.host,
            host_header: ctx.host_header,
            resolved_addr,
            tls_mode: ctx.tls_mode,
            bypass_mark: ctx.bypass_mark,
            session_token,
            dpd_interval_secs,
            tunnel_config,
            stream,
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
        let cookie = format!("webvpn={}", self.session_token);
        let _ = send_http_request(
            &ep,
            "GET",
            "/+webvpn+/logout.html",
            Some(&cookie),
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
        let cookie = self.session_token.clone();
        let bypass_mark = self.bypass_mark;
        let dpd_secs = self.dpd_interval_secs;

        let (mut tls_rx, mut tls_tx) = tokio::io::split(self.stream);
        let (out_tx, mut out_rx) = mpsc::channel::<(u8, Vec<u8>)>(1024);
        let (drop_tx, mut drop_rx) = mpsc::unbounded_channel::<String>();
        let missed_dpd = Arc::new(AtomicU32::new(0));

        let drop_w = drop_tx.clone();
        let writer_task = tokio::spawn(async move {
            while let Some((pkt_type, payload)) = out_rx.recv().await {
                if let Err(e) = cstp::write_cstp_frame(&mut tls_tx, pkt_type, &payload).await {
                    let _ = drop_w.send(format!("CSTP tunnel write error: {e}"));
                    break;
                }
            }
        });

        let tun_w = Arc::clone(&tun);
        let out_tx_r = out_tx.clone();
        let metrics_r = Arc::clone(&metrics);
        let missed_r = Arc::clone(&missed_dpd);
        let drop_r = drop_tx.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                match cstp::read_cstp_frame(&mut tls_rx).await {
                    Ok(frame) => {
                        missed_r.store(0, Ordering::Relaxed);
                        match frame.pkt_type {
                            cstp::CSTP_DATA => {
                                if frame.payload.first().map(|b| b >> 4) == Some(4) {
                                    if let Err(e) = tun_w.write_packet(&frame.payload).await {
                                        warn!("TUN write failed: {e}");
                                    } else {
                                        metrics_r.rx_packets.fetch_add(1, Ordering::Relaxed);
                                        metrics_r.rx_bytes.fetch_add(
                                            frame.payload.len() as u64,
                                            Ordering::Relaxed,
                                        );
                                    }
                                }
                            }
                            cstp::CSTP_DPD_REQ => {
                                let _ = out_tx_r.send((cstp::CSTP_DPD_RESP, frame.payload)).await;
                            }
                            cstp::CSTP_DISCONN | cstp::CSTP_TERMINATE => {
                                let _ = drop_r.send("Gateway closed CSTP session".to_string());
                                break;
                            }
                            cstp::CSTP_DPD_RESP | cstp::CSTP_KEEPALIVE => {}
                            other => {
                                debug!("Ignoring unknown CSTP packet type 0x{other:02x}");
                            }
                        }
                    }
                    Err(e) => {
                        let _ = drop_r.send(format!("CSTP tunnel closed: {e}"));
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
                        metrics_t.tx_packets.fetch_add(1, Ordering::Relaxed);
                        metrics_t.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if out_tx_tun
                            .send((cstp::CSTP_DATA, buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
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

        let out_tx_k = out_tx.clone();
        let drop_k = drop_tx.clone();
        let missed_k = Arc::clone(&missed_dpd);
        let keepalive_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(dpd_secs));
            interval.tick().await;
            loop {
                interval.tick().await;
                let prev = missed_k.fetch_add(1, Ordering::Relaxed);
                if prev >= 3 {
                    let _ = drop_k.send("AnyConnect DPD timed out (3 missed replies)".to_string());
                    break;
                }
                if out_tx_k
                    .send((cstp::CSTP_DPD_REQ, Vec::new()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let reason = tokio::select! {
            _ = disconnect_rx.changed() => {
                let _ = tokio::time::timeout(
                    Duration::from_millis(300),
                    out_tx.send((cstp::CSTP_DISCONN, Vec::new())),
                )
                .await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                let ep = HttpEndpoint {
                    tls_mode: &tls_mode,
                    resolved_addr,
                    host: &host,
                    host_header: &host_header,
                    bypass_mark,
                    user_agent: USER_AGENT,
                };
                let cookie_hdr = format!("webvpn={cookie}");
                let _ = send_http_request(
                    &ep,
                    "GET",
                    "/+webvpn+/logout.html",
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
            warn!("AnyConnect VPN session interrupted: {reason}");
        }
        reason
    }
}
