pub mod framing;
pub mod xml;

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
use crate::providers::f5::framing::{F5BufferedReader, F5FramingMode};
use crate::providers::http_util::{
    build_cookie_header, merge_cookies, percent_encode_form, read_http_upgrade_headers,
    send_http_logout_request, send_http_request, send_http_upgrade_request, HttpEndpoint,
};
use crate::providers::ppp::{negotiate_ppp, PppConfig, PppEngine, PppFrameIo, PppOutcome};
use crate::providers::stream_tunnel::{
    run_stream_tunnel, FrameAction, PacketIo, RxBuffer, StreamTunnelHandler,
};
use crate::providers::tls::{self, TlsVerifyMode};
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
    pub initial_rx: Vec<u8>,
}

impl Zeroize for F5Session {
    fn zeroize(&mut self) {
        self.mrh_session.zeroize();
        self.initial_rx.zeroize();
    }
}

impl Drop for F5Session {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct F5PppTransport<R, W> {
    reader: F5BufferedReader<R>,
    writer: W,
    mode: F5FramingMode,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> PppFrameIo for F5PppTransport<R, W> {
    async fn read_frame<'a>(&'a mut self, buf: &'a mut Vec<u8>) -> Result<()> {
        self.reader.read_frame(self.mode, buf).await
    }

    async fn write_frame<'a>(&'a mut self, frame: &'a [u8]) -> Result<()> {
        framing::write_f5_frame(&mut self.writer, self.mode, frame).await
    }
}

struct F5StreamHandler<'a> {
    ppp: &'a mut PppEngine,
    framing_mode: F5FramingMode,
    scratch: Vec<u8>,
    frame_buf: Vec<u8>,
}

impl StreamTunnelHandler for F5StreamHandler<'_> {
    fn label(&self) -> &'static str {
        "F5"
    }

    fn encode_tx_ip(&mut self, ip_pkt: &[u8], out: &mut Vec<u8>) -> Result<bool> {
        PppEngine::encode_ip_packet_into(ip_pkt, &mut self.scratch);
        framing::encode_f5_frame_into(self.framing_mode, &self.scratch, out)?;
        Ok(true)
    }

    fn try_decode_rx(
        &mut self,
        rx_buf: &mut RxBuffer,
        rx_pkt: &mut Vec<u8>,
        ctrl_out: &mut Vec<u8>,
    ) -> Result<Option<FrameAction>> {
        let Some(consumed) =
            framing::try_decode_f5_frame(self.framing_mode, rx_buf.unread(), &mut self.frame_buf)?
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
                    framing::encode_f5_frame_into(self.framing_mode, &f, ctrl_out)?;
                }
                Ok(Some(FrameAction::Control))
            }
            Ok(PppOutcome::Terminate { frames }) => {
                for f in frames {
                    let _ = framing::encode_f5_frame_into(self.framing_mode, &f, ctrl_out);
                }
                Ok(Some(FrameAction::Terminate(
                    "F5 gateway sent PPP Terminate-Request".to_string(),
                )))
            }
            Ok(PppOutcome::None) => Ok(Some(FrameAction::Control)),
            Err(e) => {
                warn!("F5 PPP frame error: {e}");
                Ok(Some(FrameAction::Control))
            }
        }
    }

    fn on_keepalive_tick(&mut self, ctrl_out: &mut Vec<u8>) -> Result<()> {
        if self.ppp.outstanding_echoes() >= 3 {
            bail!("F5 LCP keepalive timed out (3 missed replies)");
        }
        let echo_frame = self.ppp.build_echo_request();
        framing::encode_f5_frame_into(self.framing_mode, &echo_frame, ctrl_out)?;
        Ok(())
    }

    fn encode_disconnect(&mut self, ctrl_out: &mut Vec<u8>) {
        let term = self.ppp.build_terminate_request();
        let _ = framing::encode_f5_frame_into(self.framing_mode, &term, ctrl_out);
    }
}

fn extract_mrh_session(cookies: &[(String, String)]) -> Option<String> {
    let (_, val) = cookies.iter().rev().find(|(k, _)| k == "MRHSession")?;
    let trimmed = val.trim();
    (!trimmed.is_empty()
        && trimmed != "\"\""
        && !trimmed.eq_ignore_ascii_case("null")
        && !trimmed.eq_ignore_ascii_case("deleted"))
    .then(|| val.clone())
}

/// Detects an actual F5 2FA/OTP HTML form input instead of matching arbitrary words like "token"
/// in page scripts, CSRF hidden fields, or error messages.
pub fn has_f5_2fa_form(body_lower: &str) -> bool {
    let mut rest = body_lower;
    while let Some(idx) = rest.find("<input") {
        let after = &rest[idx + 6..];
        let Some(end) = after.find('>') else {
            break;
        };
        let tag = &after[..end];
        let is_hidden = tag.contains("type=\"hidden\"")
            || tag.contains("type='hidden'")
            || tag.contains("type=hidden");
        if !is_hidden
            && [
                "name=\"_f5_challenge\"",
                "name='_f5_challenge'",
                "name=_f5_challenge",
                "name=\"token\"",
                "name='token'",
                "name=\"otp\"",
                "name='otp'",
                "name=\"passcode\"",
                "name='passcode'",
            ]
            .iter()
            .any(|needle| tag.contains(needle))
        {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

impl F5Session {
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
        info!("Resolved F5 BIG-IP gateway {host}:{port} -> {resolved_addr}");

        let ep = HttpEndpoint {
            tls_mode: &tls_mode,
            resolved_addr,
            host: &host,
            host_header: &host_header,
            bypass_mark,
            user_agent: USER_AGENT,
        };

        let mrh_session: Zeroizing<String> = if let Some(tok) = pre_cookie.filter(|s| !s.is_empty())
        {
            validate_http_header_value(&tok, "F5 MRHSession")?;
            tok
        } else {
            let mut jar = Vec::new();
            let mut pre_auth_mrh: Vec<Zeroizing<String>> = Vec::new();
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
                let pre_cookies = pre.set_cookies();
                if let Some(m) = extract_mrh_session(&pre_cookies) {
                    pre_auth_mrh.push(Zeroizing::new(m));
                }
                merge_cookies(&mut jar, pre_cookies);
            }

            let login_body = Zeroizing::new(format!(
                "username={}&password={}",
                percent_encode_form(&username),
                percent_encode_form(&password),
            ));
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
            let step1_cookies = resp.set_cookies();
            let step1_mrh = extract_mrh_session(&step1_cookies);
            if let Some(ref m) = step1_mrh {
                pre_auth_mrh.push(Zeroizing::new(m.clone()));
            }
            merge_cookies(&mut jar, step1_cookies);

            let body_lower = String::from_utf8_lossy(&resp.body).to_ascii_lowercase();
            let mrh = if has_f5_2fa_form(&body_lower) {
                let code = Zeroizing::new(
                    otp_provider(AuthChallenge {
                        prompt: "Enter F5 BIG-IP 2FA / OTP code:".to_string(),
                        tokeninfo: String::new(),
                    })
                    .await?,
                );
                let otp_body = Zeroizing::new(format!(
                    "_F5_challenge={}",
                    percent_encode_form(code.trim())
                ));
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
                if r2.status >= 400 {
                    bail!("F5 2FA /my.policy returned HTTP {}", r2.status);
                }
                if r2.status == 200 {
                    let r2_body_lower = String::from_utf8_lossy(&r2.body).to_ascii_lowercase();
                    if has_f5_2fa_form(&r2_body_lower) {
                        bail!("F5 2FA failed: gateway re-presented the 2FA challenge");
                    }
                }
                // Only accept a fresh MRHSession issued by step 2 (reject stale/re-echoed pre-auth cookies).
                let fresh = extract_mrh_session(&r2.set_cookies());
                if let Some(ref tok) = fresh {
                    if pre_auth_mrh.iter().any(|old| old.as_str() == tok.as_str()) {
                        bail!("F5 2FA failed: gateway re-echoed pre-auth MRHSession cookie");
                    }
                }
                fresh
            } else {
                step1_mrh
            };

            let tok =
                mrh.context("F5 login failed: server did not issue MRHSession cookie")?;
            validate_http_header_value(&tok, "F5 MRHSession")?;
            Zeroizing::new(tok)
        };

        let cookie_hdr = Zeroizing::new(format!("MRHSession={}", *mrh_session));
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
            bail!("F5 /vdesk/vpn/index.php3 returned HTTP {}", cfg_resp.status);
        }

        let f5_xml = xml::parse_f5_vpn_xml(&String::from_utf8_lossy(&cfg_resp.body))?;
        let framing_mode = if f5_xml.hdlc_framing {
            F5FramingMode::Hdlc
        } else {
            F5FramingMode::LengthPrefixed
        };
        let framing_param = if f5_xml.hdlc_framing { "yes" } else { "no" };

        let myvpn_path = format!(
            "/myvpn?sess={}&hdlc_framing={framing_param}&ipv4=1&ipv6=0&Z=none&hostname=rusty-vpnclient",
            percent_encode_form(&mrh_session)
        );
        let mut stream =
            send_http_upgrade_request(&ep, "GET", &myvpn_path, Some(&cookie_hdr), &[])
                .await
                .context("failed opening F5 /myvpn tunnel")?;

        let (status, _hdrs, leftover) = tokio::time::timeout(
            Duration::from_secs(15),
            read_http_upgrade_headers(&mut stream),
        )
        .await
        .context("timed out waiting for F5 /myvpn HTTP response")??;

        if status != 200 && status != 101 {
            bail!("F5 /myvpn rejected tunnel with HTTP {status}");
        }

        let mut ppp = PppEngine::new(PppConfig {
            mru: mtu,
            initial_ip: f5_xml.assigned_ip,
            initial_dns1: f5_xml.dns_servers.first().copied(),
            initial_dns2: f5_xml.dns_servers.get(1).copied(),
        });

        let (params, initial_rx) = {
            let (rx, tx) = tokio::io::split(&mut stream);
            let mut transport = F5PppTransport {
                reader: F5BufferedReader::with_initial(rx, leftover),
                writer: tx,
                mode: framing_mode,
            };
            let params = negotiate_ppp(&mut transport, &mut ppp, "F5", Duration::from_secs(30))
                .await?;
            let (_, rem) = transport.reader.into_parts();
            (params, rem)
        };

        let mut dns_servers = Vec::new();
        for ip in params
            .dns_servers
            .into_iter()
            .chain(f5_xml.dns_servers.iter().copied())
        {
            if !ip.is_unspecified() && !ip.is_loopback() && !dns_servers.contains(&ip) {
                dns_servers.push(ip);
            }
        }

        let tunnel_config = TunnelConfig {
            local_ip: params.local_ip,
            peer_ip: params.peer_ip,
            mtu: params.mtu.min(mtu),
            dns_servers,
            dns_domains: f5_xml.dns_suffix.iter().cloned().collect(),
            dns_suffix: f5_xml.dns_suffix,
            split_routes: f5_xml.split_routes,
            session_timeout_secs: None,
        };

        Ok(Self {
            host,
            host_header,
            resolved_addr,
            tls_mode,
            bypass_mark,
            mrh_session: mrh_session.to_string(),
            framing_mode,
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
        let cookie_hdr = Zeroizing::new(format!("MRHSession={}", self.mrh_session));
        let _ = send_http_logout_request(
            &ep,
            "GET",
            "/vdesk/hangup.php3",
            Some(&cookie_hdr),
            None,
            &[],
            None,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn pump_io<S, T>(
        stream: &mut S,
        ppp: &mut PppEngine,
        framing_mode: F5FramingMode,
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
        let mut handler = F5StreamHandler {
            ppp,
            framing_mode,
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
            self.framing_mode,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_has_f5_2fa_form_avoids_false_positives() {
        assert!(!has_f5_2fa_form(
            "<p>invalid csrf token</p><input type=\"hidden\" name=\"token\" value=\"abc\">"
        ));
        assert!(!has_f5_2fa_form("<div>otp challenge help page</div>"));
        assert!(has_f5_2fa_form(
            "<form><input type=\"text\" name=\"_f5_challenge\"></form>"
        ));
        assert!(has_f5_2fa_form(
            "<form><input type=\"password\" name='otp'></form>"
        ));
    }

    #[test]
    fn test_extract_mrh_session_rejects_deleted_null_empty_after_valid() {
        let cookies = vec![
            ("MRHSession".into(), "deleted".into()),
            ("OTHER".into(), "x".into()),
            ("MRHSession".into(), "fresh-tok".into()),
        ];
        assert_eq!(extract_mrh_session(&cookies).as_deref(), Some("fresh-tok"));

        for clearing in ["", "\"\"", "null", "NULL", "deleted", "DELETED"] {
            let valid_then_cleared = vec![
                ("MRHSession".into(), "fresh-tok".into()),
                ("MRHSession".into(), clearing.into()),
            ];
            assert_eq!(
                extract_mrh_session(&valid_then_cleared),
                None,
                "expected MRHSession cleared by {clearing:?} to be rejected"
            );
        }
    }
}
