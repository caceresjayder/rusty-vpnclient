pub mod cstp;
pub mod xml;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;
use tracing::{debug, info};
use zeroize::{Zeroize, Zeroizing};

use crate::config::validate_http_header_value;
use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::http_util::{
    read_http_upgrade_headers, send_http_logout_request, send_http_request,
    send_http_upgrade_request, HttpEndpoint,
};
use crate::providers::stream_tunnel::{
    run_stream_tunnel, FrameAction, PacketIo, RxBuffer, StreamTunnelHandler,
};
use crate::providers::tls::{self, TlsVerifyMode};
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
    pub initial_rx: Vec<u8>,
}

impl Zeroize for AnyConnectSession {
    fn zeroize(&mut self) {
        self.session_token.zeroize();
        self.initial_rx.zeroize();
    }
}

impl Drop for AnyConnectSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct CstpHandler {
    missed_dpd: u32,
}

impl StreamTunnelHandler for CstpHandler {
    fn label(&self) -> &'static str {
        "CSTP"
    }

    fn encode_tx_ip(&mut self, ip_pkt: &[u8], out: &mut Vec<u8>) -> Result<bool> {
        cstp::encode_cstp_frame_into(cstp::CSTP_DATA, ip_pkt, out)?;
        Ok(true)
    }

    fn try_decode_rx(
        &mut self,
        rx_buf: &mut RxBuffer,
        rx_pkt: &mut Vec<u8>,
        ctrl_out: &mut Vec<u8>,
    ) -> Result<Option<FrameAction>> {
        let Some((consumed, pkt_type)) = cstp::try_decode_cstp_frame(rx_buf.unread(), rx_pkt)?
        else {
            return Ok(None);
        };
        rx_buf.consume(consumed);
        self.missed_dpd = 0;

        match pkt_type {
            cstp::CSTP_DATA => Ok(Some(FrameAction::IpPacket)),
            cstp::CSTP_DPD_REQ => {
                cstp::encode_cstp_frame_into(cstp::CSTP_DPD_RESP, rx_pkt, ctrl_out)?;
                Ok(Some(FrameAction::Control))
            }
            cstp::CSTP_DISCONN | cstp::CSTP_TERMINATE => Ok(Some(FrameAction::Terminate(
                "Gateway closed CSTP session".to_string(),
            ))),
            cstp::CSTP_DPD_RESP | cstp::CSTP_KEEPALIVE => Ok(Some(FrameAction::Control)),
            other => {
                debug!("Ignoring unknown CSTP packet type 0x{other:02x}");
                Ok(Some(FrameAction::Control))
            }
        }
    }

    fn on_keepalive_tick(&mut self, ctrl_out: &mut Vec<u8>) -> Result<()> {
        if self.missed_dpd >= 3 {
            bail!("AnyConnect DPD timed out (3 missed replies)");
        }
        self.missed_dpd = self.missed_dpd.saturating_add(1);
        cstp::encode_cstp_frame_into(cstp::CSTP_DPD_REQ, &[], ctrl_out)?;
        Ok(())
    }

    fn encode_disconnect(&mut self, ctrl_out: &mut Vec<u8>) {
        let _ = cstp::encode_cstp_frame_into(cstp::CSTP_DISCONN, &[], ctrl_out);
    }
}

impl AnyConnectSession {
    pub async fn connect<F, Fut>(mut ctx: ConnectContext, mut otp_provider: F) -> Result<Self>
    where
        F: FnMut(AuthChallenge) -> Fut,
        Fut: std::future::Future<Output = Result<String>>,
    {
        let host = std::mem::take(&mut ctx.host);
        let host_header = std::mem::take(&mut ctx.host_header);
        let username = std::mem::take(&mut ctx.username);
        let password = Zeroizing::new(std::mem::take(&mut ctx.password));
        let pre_cookie = ctx.pre_cookie.take().map(Zeroizing::new);
        let group = ctx.profile.realm.take();
        let port = ctx.port;
        let mtu = ctx.profile.mtu;
        let tls_mode = ctx.tls_mode.clone();
        let bypass_mark = ctx.bypass_mark;
        let fallback_addr = ctx.fallback_addr;
        let prefer_fallback_addr = ctx.prefer_fallback_addr;

        let resolved_addr = tls::resolve_gateway_with_fallback(
            &host,
            port,
            bypass_mark,
            fallback_addr,
            prefer_fallback_addr,
        )
        .await?;
        info!("Resolved AnyConnect gateway {host}:{port} -> {resolved_addr}");

        let ep = HttpEndpoint {
            tls_mode: &tls_mode,
            resolved_addr,
            host: &host,
            host_header: &host_header,
            bypass_mark,
            user_agent: USER_AGENT,
        };

        let session_token: Zeroizing<String> =
            if let Some(tok) = pre_cookie.filter(|s| !s.is_empty()) {
                validate_http_header_value(&tok, "AnyConnect session-token")?;
                tok
            } else {
                let init_xml = xml::build_init_xml(group.as_deref());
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
                        validate_http_header_value(tok, "AnyConnect session-token")?;
                        break Zeroizing::new(tok.clone());
                    }
                    if parsed.auth_type == "complete" {
                        bail!("AnyConnect returned type=complete without session-token");
                    }

                    let opaque = parsed.opaque_inner.as_deref();
                    let reply_xml = if parsed.has_username_and_password() {
                        if sent_password {
                            let detail = parsed
                                .message
                                .as_deref()
                                .unwrap_or("credentials rejected by server");
                            bail!("AnyConnect authentication rejected: {detail}");
                        }
                        sent_password = true;
                        Zeroizing::new(xml::build_auth_reply_xml(
                            &[("username", username.as_str()), ("password", &*password)],
                            group.as_deref(),
                            opaque,
                        )?)
                    } else if !sent_password && parsed.fields.is_empty() {
                        sent_password = true;
                        Zeroizing::new(xml::build_auth_reply_xml(
                            &[("username", username.as_str()), ("password", &*password)],
                            group.as_deref(),
                            opaque,
                        )?)
                    } else {
                        let field_name = parsed.challenge_field_name().unwrap_or("answer");
                        let prompt = parsed
                            .message
                            .clone()
                            .unwrap_or_else(|| "Enter 2FA/OTP code for AnyConnect:".to_string());
                        let code = Zeroizing::new(
                            otp_provider(AuthChallenge {
                                prompt,
                                tokeninfo: String::new(),
                            })
                            .await?,
                        );
                        Zeroizing::new(xml::build_auth_reply_xml(
                            &[(field_name, code.trim())],
                            group.as_deref(),
                            opaque,
                        )?)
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

        let cookie_hdr = Zeroizing::new(format!("webvpn={}", *session_token));
        let mtu_str = mtu.to_string();
        let mut stream = send_http_upgrade_request(
            &ep,
            "CONNECT",
            "/CSCOSSLC/tunnel",
            Some(&cookie_hdr),
            &[
                ("X-CSTP-Version", "1"),
                ("X-CSTP-Hostname", "rusty-vpnclient"),
                ("X-CSTP-MTU", &mtu_str),
                ("X-CSTP-Address-Type", "IPV4"),
                ("X-AnyConnect-Platform", "linux-64"),
            ],
        )
        .await
        .context("failed sending CONNECT /CSCOSSLC/tunnel")?;

        let (status, headers, initial_rx) = tokio::time::timeout(
            Duration::from_secs(20),
            read_http_upgrade_headers(&mut stream),
        )
        .await
        .context("timed out waiting for CSTP CONNECT response")??;

        if status != 200 {
            bail!("AnyConnect /CSCOSSLC/tunnel rejected session with HTTP {status}");
        }

        let (tunnel_config, dpd_interval_secs) =
            cstp::parse_cstp_connect_headers(&headers, resolved_addr.ip(), mtu)?;

        Ok(Self {
            host,
            host_header,
            resolved_addr,
            tls_mode,
            bypass_mark,
            session_token: session_token.to_string(),
            dpd_interval_secs,
            tunnel_config,
            stream,
            initial_rx,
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
        let cookie = Zeroizing::new(format!("webvpn={}", self.session_token));
        let _ = send_http_logout_request(
            &ep,
            "GET",
            "/+webvpn+/logout.html",
            Some(&cookie),
            None,
            &[],
            None,
        )
        .await;
    }

    pub async fn pump_io<S, T>(
        stream: &mut S,
        dpd_interval_secs: u64,
        tun_mtu: u16,
        initial_rx: Vec<u8>,
        tun: Arc<T>,
        metrics: Arc<DaemonMetrics>,
        disconnect_rx: &mut watch::Receiver<bool>,
    ) -> String
    where
        S: AsyncRead + AsyncWrite + Unpin,
        T: PacketIo,
    {
        let mut handler = CstpHandler { missed_dpd: 0 };
        let dpd_secs = dpd_interval_secs.clamp(5, 30);
        run_stream_tunnel(
            stream,
            tun,
            metrics,
            disconnect_rx,
            tun_mtu,
            initial_rx,
            Duration::from_secs(dpd_secs),
            &mut handler,
        )
        .await
    }

    pub async fn pump_session(
        &mut self,
        tun: Arc<TunDevice>,
        metrics: Arc<DaemonMetrics>,
        disconnect_rx: &mut watch::Receiver<bool>,
    ) -> String {
        let initial_rx = std::mem::take(&mut self.initial_rx);
        let reason = Self::pump_io(
            &mut self.stream,
            self.dpd_interval_secs,
            self.tunnel_config.mtu,
            initial_rx,
            tun,
            metrics,
            disconnect_rx,
        )
        .await;
        if reason == "disconnected by user" {
            self.logout().await;
        }
        reason
    }

    pub async fn pump(
        mut self,
        tun: Arc<TunDevice>,
        metrics: Arc<DaemonMetrics>,
        disconnect_rx: &mut watch::Receiver<bool>,
    ) -> String {
        self.pump_session(tun, metrics, disconnect_rx).await
    }
}
