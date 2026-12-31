pub mod framing;
pub mod http;
pub mod xml;

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;
use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::config::validate_http_header_value;
use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::fortinet::framing::FortiBufferedReader;
use crate::providers::fortinet::http::{Credentials, LoginOutcome, OtpChallenge, USER_AGENT};
use crate::providers::fortinet::xml::VpnXmlConfig;
use crate::providers::http_util::HttpEndpoint;
use crate::providers::ppp::{negotiate_ppp, PppConfig, PppEngine, PppFrameIo, PppOutcome};
use crate::providers::stream_tunnel::{
    run_stream_tunnel, FrameAction, PacketIo, RxBuffer, StreamTunnelHandler,
};
use crate::providers::tls::{self, TlsVerifyMode};
use crate::providers::TunnelConfig;

#[derive(Clone)]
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

impl fmt::Debug for FortiConnectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FortiConnectOptions")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("host_header", &self.host_header)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("realm", &self.realm)
            .field(
                "pre_cookie",
                &self.pre_cookie.as_ref().map(|_| "[REDACTED]"),
            )
            .field("requested_mtu", &self.requested_mtu)
            .field("bypass_mark", &self.bypass_mark)
            .field("fallback_addr", &self.fallback_addr)
            .field("prefer_fallback_addr", &self.prefer_fallback_addr)
            .finish()
    }
}

impl Zeroize for FortiConnectOptions {
    fn zeroize(&mut self) {
        self.password.zeroize();
        if let Some(ref mut c) = self.pre_cookie {
            c.zeroize();
        }
    }
}

impl Drop for FortiConnectOptions {
    fn drop(&mut self) {
        self.zeroize();
    }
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
    pub initial_rx: Vec<u8>,
}

impl Zeroize for FortiSession {
    fn zeroize(&mut self) {
        self.cookie.zeroize();
        self.initial_rx.zeroize();
    }
}

impl Drop for FortiSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct FortiPppTransport<R, W> {
    reader: FortiBufferedReader<R>,
    writer: W,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> PppFrameIo for FortiPppTransport<R, W> {
    async fn read_frame<'a>(&'a mut self, buf: &'a mut Vec<u8>) -> Result<()> {
        self.reader.read_frame(buf).await?;
        Ok(())
    }

    async fn write_frame<'a>(&'a mut self, frame: &'a [u8]) -> Result<()> {
        framing::write_frame(&mut self.writer, frame).await?;
        Ok(())
    }
}

struct FortiStreamHandler<'a> {
    ppp: &'a mut PppEngine,
    scratch: Vec<u8>,
    frame_buf: Vec<u8>,
}

impl StreamTunnelHandler for FortiStreamHandler<'_> {
    fn label(&self) -> &'static str {
        "FortiGate"
    }

    fn encode_tx_ip(&mut self, ip_pkt: &[u8], out: &mut Vec<u8>) -> Result<bool> {
        PppEngine::encode_ip_packet_into(ip_pkt, &mut self.scratch);
        framing::encode_frame_into(&self.scratch, out)?;
        Ok(true)
    }

    fn try_decode_rx(
        &mut self,
        rx_buf: &mut RxBuffer,
        rx_pkt: &mut Vec<u8>,
        ctrl_out: &mut Vec<u8>,
    ) -> Result<Option<FrameAction>> {
        let Some(consumed) = framing::try_decode_frame(rx_buf.unread(), &mut self.frame_buf)?
        else {
            return Ok(None);
        };
        rx_buf.consume(consumed);

        // Fast path for IPv4 packets once PPP is Up (no PPP state mutation or Vec alloc).
        if self.ppp.try_copy_ip_fast(&self.frame_buf, rx_pkt) {
            return Ok(Some(FrameAction::IpPacket));
        }

        match self.ppp.handle_frame(&self.frame_buf) {
            Ok(PppOutcome::IpPacket(pkt)) => {
                rx_pkt.clear();
                rx_pkt.extend_from_slice(&pkt);
                Ok(Some(FrameAction::IpPacket))
            }
            Ok(PppOutcome::Send(frames)) | Ok(PppOutcome::Up { frames, .. }) => {
                for f in frames {
                    framing::encode_frame_into(&f, ctrl_out)?;
                }
                Ok(Some(FrameAction::Control))
            }
            Ok(PppOutcome::Terminate { frames }) => {
                for f in frames {
                    let _ = framing::encode_frame_into(&f, ctrl_out);
                }
                Ok(Some(FrameAction::Terminate(
                    "Gateway sent PPP Terminate-Request".to_string(),
                )))
            }
            Ok(PppOutcome::None) => Ok(Some(FrameAction::Control)),
            Err(e) => {
                warn!("PPP frame error: {e}");
                Ok(Some(FrameAction::Control))
            }
        }
    }

    fn on_keepalive_tick(&mut self, ctrl_out: &mut Vec<u8>) -> Result<()> {
        if self.ppp.outstanding_echoes() >= 3 {
            bail!("LCP keepalive timed out (3 missed replies)");
        }
        let echo_frame = self.ppp.build_echo_request();
        framing::encode_frame_into(&echo_frame, ctrl_out)?;
        Ok(())
    }

    fn encode_disconnect(&mut self, ctrl_out: &mut Vec<u8>) {
        let term = self.ppp.build_terminate_request();
        let _ = framing::encode_frame_into(&term, ctrl_out);
    }
}

impl FortiSession {
    pub async fn connect<F, Fut>(mut opts: FortiConnectOptions, mut otp_provider: F) -> Result<Self>
    where
        F: FnMut(OtpChallenge) -> Fut,
        Fut: std::future::Future<Output = Result<String>>,
    {
        let host = std::mem::take(&mut opts.host);
        let host_header = std::mem::take(&mut opts.host_header);
        let username = std::mem::take(&mut opts.username);
        let password = Zeroizing::new(std::mem::take(&mut opts.password));
        let realm = opts.realm.take();
        let pre_cookie = opts.pre_cookie.take().map(Zeroizing::new);
        let port = opts.port;
        let requested_mtu = opts.requested_mtu;
        let tls_mode = opts.tls_mode.clone();
        let bypass_mark = opts.bypass_mark;
        let fallback_addr = opts.fallback_addr;
        let prefer_fallback_addr = opts.prefer_fallback_addr;

        let resolved_addr = tls::resolve_gateway_with_fallback(
            &host,
            port,
            bypass_mark,
            fallback_addr,
            prefer_fallback_addr,
        )
        .await?;
        info!("Resolved FortiGate gateway {host}:{port} -> {resolved_addr}");

        let ep = HttpEndpoint {
            tls_mode: &tls_mode,
            resolved_addr,
            host: &host,
            host_header: &host_header,
            bypass_mark,
            user_agent: USER_AGENT,
        };

        let cookie: Zeroizing<String> = if let Some(c) = pre_cookie.filter(|s| !s.is_empty()) {
            validate_http_header_value(&c, "FortiGate SVPNCOOKIE")?;
            c
        } else {
            let creds = Credentials {
                username,
                password: password.to_string(),
                realm,
            };
            match http::login_step1(&ep, &creds)
                .await
                .context("FortiGate login step 1 failed")?
            {
                LoginOutcome::Authenticated(cookie) => Zeroizing::new(cookie),
                LoginOutcome::Challenge(chal) => {
                    let code = Zeroizing::new(otp_provider(chal.clone()).await?);
                    let tok = http::login_step2_otp(&ep, &creds, &chal, &code)
                        .await
                        .context("FortiGate 2FA verification failed")?;
                    Zeroizing::new(tok)
                }
            }
        };

        let xml = http::fetch_vpn_xml(&ep, &cookie)
            .await
            .context("Failed to fetch /remote/fortisslvpn_xml")?;

        let mut stream = http::open_tunnel_stream(&ep, &cookie)
            .await
            .context("Failed to open /remote/sslvpn-tunnel stream")?;

        let ppp_cfg = PppConfig {
            mru: requested_mtu,
            initial_ip: xml.assigned_ip,
            initial_dns1: xml.dns_servers.first().copied(),
            initial_dns2: xml.dns_servers.get(1).copied(),
        };
        let mut ppp = PppEngine::new(ppp_cfg);

        let (params, initial_rx) = {
            let (rx, tx) = tokio::io::split(&mut stream);
            let mut transport = FortiPppTransport {
                reader: FortiBufferedReader::with_initial(rx, Vec::new()),
                writer: tx,
            };
            let params = negotiate_ppp(
                &mut transport,
                &mut ppp,
                "FortiGate",
                Duration::from_secs(30),
            )
            .await?;
            let (_, rem) = transport.reader.into_parts();
            (params, rem)
        };

        let (dns_servers, dns_suffix, dns_domains) =
            merge_fortinet_dns_and_domains(&params.dns_servers, &xml);

        let tunnel_config = TunnelConfig {
            local_ip: params.local_ip,
            peer_ip: params.peer_ip,
            mtu: params.mtu.min(requested_mtu),
            dns_servers,
            dns_suffix,
            dns_domains,
            split_routes: xml.split_routes.clone(),
            session_timeout_secs: xml.session_timeout_secs,
        };

        Ok(Self {
            host,
            port,
            resolved_addr,
            host_header,
            tls_mode,
            bypass_mark,
            cookie: cookie.to_string(),
            xml,
            tunnel_config,
            stream,
            ppp,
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
        let _ = http::logout(&ep, &self.cookie).await;
    }

    pub async fn pump_io<S, T>(
        stream: &mut S,
        ppp: &mut PppEngine,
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
        let mut handler = FortiStreamHandler {
            ppp,
            scratch: Vec::with_capacity(usize::from(tun_mtu) + 16),
            frame_buf: Vec::with_capacity(usize::from(tun_mtu) + 32),
        };
        run_stream_tunnel(
            stream,
            tun,
            metrics,
            disconnect_rx,
            tun_mtu,
            initial_rx,
            Duration::from_secs(10),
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
            &mut self.ppp,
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
