pub mod framing;
pub mod xml;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;
use tracing::info;
use zeroize::{Zeroize, Zeroizing};

use crate::config::parse_host_port;
use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::http_util::{
    percent_encode_form, send_http_logout_request, send_http_request, send_http_upgrade_request,
    HttpEndpoint,
};
use crate::providers::stream_tunnel::{
    run_stream_tunnel, FrameAction, PacketIo, RxBuffer, StreamTunnelHandler,
};
use crate::providers::tls::{self, TlsVerifyMode};
use crate::providers::{
    clamp_mtu_safe, format_host_header, AuthChallenge, ConnectContext, TunnelConfig,
};

const USER_AGENT: &str = "PAN GlobalProtect";

pub struct GlobalProtectSession {
    pub host: String,
    pub host_header: String,
    pub resolved_addr: SocketAddr,
    pub tls_mode: TlsVerifyMode,
    pub bypass_mark: Option<u32>,
    pub authcookie: String,
    pub user: String,
    pub portal: String,
    pub domain: String,
    pub tunnel_config: TunnelConfig,
    pub stream: TlsStream<TcpStream>,
    pub initial_rx: Vec<u8>,
}

impl Zeroize for GlobalProtectSession {
    fn zeroize(&mut self) {
        self.authcookie.zeroize();
        self.initial_rx.zeroize();
    }
}

impl Drop for GlobalProtectSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct GpHandler {
    started_at: Instant,
    last_rx_secs: u64,
}

impl StreamTunnelHandler for GpHandler {
    fn label(&self) -> &'static str {
        "GlobalProtect"
    }

    fn encode_tx_ip(&mut self, ip_pkt: &[u8], out: &mut Vec<u8>) -> Result<bool> {
        framing::encode_gp_frame_into(framing::GP_ETHERTYPE_IPV4, ip_pkt, out)?;
        Ok(true)
    }

    fn try_decode_rx(
        &mut self,
        rx_buf: &mut RxBuffer,
        rx_pkt: &mut Vec<u8>,
        _ctrl_out: &mut Vec<u8>,
    ) -> Result<Option<FrameAction>> {
        let Some((consumed, ethertype)) =
            framing::try_decode_gp_frame(rx_buf.unread(), rx_pkt)?
        else {
            return Ok(None);
        };
        rx_buf.consume(consumed);
        self.last_rx_secs = self.started_at.elapsed().as_secs();

        if ethertype == framing::GP_ETHERTYPE_IPV4 {
            Ok(Some(FrameAction::IpPacket))
        } else {
            Ok(Some(FrameAction::Control))
        }
    }

    fn on_keepalive_tick(&mut self, ctrl_out: &mut Vec<u8>) -> Result<()> {
        let idle_secs = self
            .started_at
            .elapsed()
            .as_secs()
            .saturating_sub(self.last_rx_secs);
        if idle_secs >= 35 {
            bail!("GlobalProtect keepalive timed out (no gateway traffic for {idle_secs}s)");
        }
        framing::encode_gp_frame_into(framing::GP_ETHERTYPE_KEEPALIVE, &[], ctrl_out)?;
        Ok(())
    }

    fn encode_disconnect(&mut self, _ctrl_out: &mut Vec<u8>) {}
}

fn is_allowed_gp_redirect_host(portal_host: &str, gw_host: &str, tls_mode: &TlsVerifyMode) -> bool {
    let p = portal_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let g = gw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if p == g {
        return true;
    }
    // Never forward plaintext credentials to a different host when TLS verification is disabled.
    if matches!(tls_mode, TlsVerifyMode::Insecure) {
        return false;
    }
    // IP literals must match exactly (do not allow redirecting 127.0.0.1 -> 10.0.0.1).
    if p.parse::<IpAddr>().is_ok() || g.parse::<IpAddr>().is_ok() {
        return false;
    }
    let p_labels: Vec<&str> = p.split('.').collect();
    let g_labels: Vec<&str> = g.split('.').collect();
    let mut shared = 0usize;
    for (pl, gl) in p_labels.iter().rev().zip(g_labels.iter().rev()) {
        if pl == gl {
            shared += 1;
        } else {
            break;
        }
    }
    const MULTI_PART_PUBLIC_SUFFIXES: &[(&str, &str)] = &[
        // Common country-code second-level domains (ccSLDs)
        ("co", "uk"),
        ("org", "uk"),
        ("gov", "uk"),
        ("ac", "uk"),
        ("net", "uk"),
        ("me", "uk"),
        ("com", "au"),
        ("net", "au"),
        ("org", "au"),
        ("edu", "au"),
        ("gov", "au"),
        ("co", "jp"),
        ("ne", "jp"),
        ("or", "jp"),
        ("go", "jp"),
        ("ac", "jp"),
        ("com", "br"),
        ("net", "br"),
        ("org", "br"),
        ("gov", "br"),
        ("co", "nz"),
        ("net", "nz"),
        ("org", "nz"),
        ("govt", "nz"),
        ("co", "za"),
        ("org", "za"),
        ("gov", "za"),
        ("co", "in"),
        ("net", "in"),
        ("org", "in"),
        ("gov", "in"),
        ("ac", "in"),
        ("com", "cn"),
        ("net", "cn"),
        ("org", "cn"),
        ("gov", "cn"),
        ("edu", "cn"),
        ("com", "mx"),
        ("net", "mx"),
        ("org", "mx"),
        ("gob", "mx"),
        ("co", "kr"),
        ("or", "kr"),
        ("go", "kr"),
        ("ac", "kr"),
        ("ne", "kr"),
        ("com", "sg"),
        ("net", "sg"),
        ("org", "sg"),
        ("gov", "sg"),
        ("com", "tr"),
        ("net", "tr"),
        ("org", "tr"),
        ("gov", "tr"),
        ("com", "ar"),
        ("net", "ar"),
        ("org", "ar"),
        ("gob", "ar"),
        ("com", "tw"),
        ("net", "tw"),
        ("org", "tw"),
        ("gov", "tw"),
        ("co", "il"),
        ("org", "il"),
        ("gov", "il"),
        ("ac", "il"),
        ("co", "id"),
        ("or", "id"),
        ("go", "id"),
        ("ac", "id"),
        ("web", "id"),
        ("com", "hk"),
        ("co", "th"),
        ("com", "my"),
        ("com", "ph"),
        ("com", "vn"),
        ("com", "eg"),
        ("com", "sa"),
        ("com", "co"),
        ("com", "pe"),
        ("com", "ua"),
        ("com", "pl"),
        ("com", "ru"),
        ("co", "ke"),
        ("com", "ng"),
        ("com", "pk"),
        ("com", "bd"),
        // Cloud / VPN shared hosting suffixes
        ("gpcloudservice", "com"),
        ("amazonaws", "com"),
        ("azurewebsites", "net"),
        ("azurecontainer", "io"),
        ("cloudapp", "net"),
        ("cloudfront", "net"),
        ("googleusercontent", "com"),
        ("appspot", "com"),
        ("run", "app"),
        ("web", "app"),
        ("firebaseapp", "com"),
        ("herokuapp", "com"),
        ("netlify", "app"),
        ("vercel", "app"),
        ("pages", "dev"),
        ("workers", "dev"),
        ("github", "io"),
        ("gitlab", "io"),
        ("ondigitalocean", "app"),
        ("fly", "dev"),
        ("duckdns", "org"),
        ("ddns", "net"),
        ("no-ip", "org"),
        ("no-ip", "com"),
        ("no-ip", "biz"),
        ("dyndns", "org"),
        ("synology", "me"),
        ("fortiddns", "com"),
    ];
    let min_shared = if p_labels.len() >= 2
        && MULTI_PART_PUBLIC_SUFFIXES
            .iter()
            .any(|&(a, b)| p_labels[p_labels.len() - 2] == a && p_labels[p_labels.len() - 1] == b)
    {
        3
    } else {
        2
    };
    shared >= min_shared
}

impl GlobalProtectSession {
    pub async fn connect<F, Fut>(mut ctx: ConnectContext, mut otp_provider: F) -> Result<Self>
    where
        F: FnMut(AuthChallenge) -> Fut,
        Fut: std::future::Future<Output = Result<String>>,
    {
        let portal_host = std::mem::take(&mut ctx.host);
        let portal_host_header = std::mem::take(&mut ctx.host_header);
        let username = std::mem::take(&mut ctx.username);
        let password = Zeroizing::new(std::mem::take(&mut ctx.password));
        let pre_cookie = ctx.pre_cookie.take().map(Zeroizing::new);
        let domain = ctx.profile.realm.take().unwrap_or_default();
        let default_port = ctx.port;
        let mtu = ctx.profile.mtu;
        let tls_mode = ctx.tls_mode.clone();
        let bypass_mark = ctx.bypass_mark;
        let fallback_addr = ctx.fallback_addr;
        let prefer_fallback_addr = ctx.prefer_fallback_addr;

        let mut active_host = portal_host.clone();
        let mut active_host_header = portal_host_header.clone();
        let mut active_port = default_port;
        let mut resolved_addr = tls::resolve_gateway_with_fallback(
            &active_host,
            active_port,
            bypass_mark,
            fallback_addr,
            prefer_fallback_addr,
        )
        .await?;
        info!("Resolved GlobalProtect {active_host}:{active_port} -> {resolved_addr}");

        let tokens = if let Some(cookie) = pre_cookie.filter(|s| !s.is_empty()) {
            xml::GpLoginTokens {
                authcookie: cookie.to_string(),
                portal: active_host.clone(),
                user: username,
                domain,
            }
        } else {
            let ep = HttpEndpoint {
                tls_mode: &tls_mode,
                resolved_addr,
                host: &active_host,
                host_header: &active_host_header,
                bypass_mark,
                user_agent: USER_AGENT,
            };

            // Best-effort prelogin probe
            let _ = send_http_request(
                &ep,
                "POST",
                "/ssl-vpn/prelogin.esp",
                None,
                Some("application/x-www-form-urlencoded"),
                &[],
                Some("tmp=tmp&clientVer=4100"),
                Duration::from_secs(10),
            )
            .await;

            let build_login_body = |server_host: &str| {
                Zeroizing::new(format!(
                    "prot=https%3A&server={}&inputStr=&action=getconfig&user={}&passwd={}&ok=Login&direct=yes&clientVer=4100&os-version=linux-64&computer=rusty-vpnclient&domain={}",
                    percent_encode_form(server_host),
                    percent_encode_form(&username),
                    percent_encode_form(&password),
                    percent_encode_form(&domain),
                ))
            };

            let login_body = build_login_body(&active_host);
            let resp = send_http_request(
                &ep,
                "POST",
                "/ssl-vpn/login.esp",
                None,
                Some("application/x-www-form-urlencoded"),
                &[],
                Some(&login_body),
                Duration::from_secs(20),
            )
            .await
            .context("GlobalProtect /ssl-vpn/login.esp failed")?;

            // If user entered a Portal URL rather than Gateway, discover external gateway once.
            let login_resp = if resp.status == 404 {
                let portal_body = Zeroizing::new(format!(
                    "user={}&passwd={}&server={}&inputStr=&clientVer=4100&os-version=linux-64&computer=rusty-vpnclient",
                    percent_encode_form(&username),
                    percent_encode_form(&password),
                    percent_encode_form(&active_host),
                ));
                let p_resp = send_http_request(
                    &ep,
                    "POST",
                    "/global-protect/getconfig.esp",
                    None,
                    Some("application/x-www-form-urlencoded"),
                    &[],
                    Some(&portal_body),
                    Duration::from_secs(20),
                )
                .await?;
                if p_resp.status >= 400 {
                    bail!(
                        "GlobalProtect portal /global-protect/getconfig.esp returned HTTP {}",
                        p_resp.status
                    );
                }
                let gateways =
                    xml::parse_gp_portal_gateways(&String::from_utf8_lossy(&p_resp.body))?;
                let gw_raw = gateways
                    .into_iter()
                    .next()
                    .context("GlobalProtect portal returned no external gateways")?;
                let (gw_host, gw_port) = parse_host_port(&gw_raw, default_port)
                    .with_context(|| format!("invalid GlobalProtect gateway entry '{gw_raw}'"))?;
                if !is_allowed_gp_redirect_host(&portal_host, &gw_host, &tls_mode) {
                    bail!(
                        "Refusing GlobalProtect portal redirect from '{portal_host}' to untrusted gateway '{gw_host}'"
                    );
                }
                active_host = gw_host;
                active_port = gw_port;
                active_host_header = format_host_header(&active_host, active_port);
                resolved_addr =
                    tls::resolve_gateway_addr_marked(&active_host, active_port, bypass_mark)
                        .await?;
                let gw_ep = HttpEndpoint {
                    tls_mode: &tls_mode,
                    resolved_addr,
                    host: &active_host,
                    host_header: &active_host_header,
                    bypass_mark,
                    user_agent: USER_AGENT,
                };
                let gw_login_body = build_login_body(&active_host);
                send_http_request(
                    &gw_ep,
                    "POST",
                    "/ssl-vpn/login.esp",
                    None,
                    Some("application/x-www-form-urlencoded"),
                    &[],
                    Some(&gw_login_body),
                    Duration::from_secs(20),
                )
                .await?
            } else {
                resp
            };

            if login_resp.status >= 400 {
                bail!(
                    "GlobalProtect /ssl-vpn/login.esp returned HTTP {}",
                    login_resp.status
                );
            }

            let text = String::from_utf8_lossy(&login_resp.body);
            match xml::parse_gp_login_response(&text)? {
                xml::GpLoginOutcome::Authenticated(t) => t,
                xml::GpLoginOutcome::Challenge {
                    prompt,
                    input_field,
                } => {
                    let code = Zeroizing::new(
                        otp_provider(AuthChallenge {
                            prompt,
                            tokeninfo: String::new(),
                        })
                        .await?,
                    );
                    let step2_body = Zeroizing::new(format!(
                        "prot=https%3A&server={}&{}={}&user={}&passwd={}&ok=Login&direct=yes&clientVer=4100&os-version=linux-64&computer=rusty-vpnclient&domain={}",
                        percent_encode_form(&active_host),
                        percent_encode_form(&input_field),
                        percent_encode_form(code.trim()),
                        percent_encode_form(&username),
                        percent_encode_form(&password),
                        percent_encode_form(&domain),
                    ));
                    let gw_ep = HttpEndpoint {
                        tls_mode: &tls_mode,
                        resolved_addr,
                        host: &active_host,
                        host_header: &active_host_header,
                        bypass_mark,
                        user_agent: USER_AGENT,
                    };
                    let step2_resp = send_http_request(
                        &gw_ep,
                        "POST",
                        "/ssl-vpn/login.esp",
                        None,
                        Some("application/x-www-form-urlencoded"),
                        &[],
                        Some(&step2_body),
                        Duration::from_secs(90),
                    )
                    .await?;
                    if step2_resp.status >= 400 {
                        bail!(
                            "GlobalProtect 2FA /ssl-vpn/login.esp returned HTTP {}",
                            step2_resp.status
                        );
                    }
                    match xml::parse_gp_login_response(&String::from_utf8_lossy(&step2_resp.body))?
                    {
                        xml::GpLoginOutcome::Authenticated(t) => t,
                        xml::GpLoginOutcome::Challenge { prompt, .. } => {
                            bail!("GlobalProtect 2FA failed: {prompt}");
                        }
                    }
                }
            }
        };

        let ep = HttpEndpoint {
            tls_mode: &tls_mode,
            resolved_addr,
            host: &active_host,
            host_header: &active_host_header,
            bypass_mark,
            user_agent: USER_AGENT,
        };

        let getcfg_body = Zeroizing::new(format!(
            "authcookie={}&portal={}&user={}&domain={}&client-ip=127.0.0.1&os-version=linux-64&computer=rusty-vpnclient",
            percent_encode_form(&tokens.authcookie),
            percent_encode_form(&tokens.portal),
            percent_encode_form(&tokens.user),
            percent_encode_form(&tokens.domain),
        ));
        let cfg_resp = send_http_request(
            &ep,
            "POST",
            "/ssl-vpn/getconfig.esp",
            None,
            Some("application/x-www-form-urlencoded"),
            &[],
            Some(&getcfg_body),
            Duration::from_secs(15),
        )
        .await
        .context("GlobalProtect /ssl-vpn/getconfig.esp failed")?;

        if cfg_resp.status >= 400 {
            bail!(
                "GlobalProtect /ssl-vpn/getconfig.esp returned HTTP {}",
                cfg_resp.status
            );
        }

        let gp_cfg = xml::parse_gp_getconfig_xml(&String::from_utf8_lossy(&cfg_resp.body))?;
        let local_ip = gp_cfg
            .assigned_ip
            .context("GlobalProtect getconfig.esp response missing <ip-address>")?;
        let peer_ip = gp_cfg
            .gw_address
            .unwrap_or_else(|| match resolved_addr.ip() {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => local_ip,
            });

        let tunnel_path = format!(
            "/ssl-tunnel-connect.sslvpn?user={}&authcookie={}",
            percent_encode_form(&tokens.user),
            percent_encode_form(&tokens.authcookie)
        );
        let mut stream = send_http_upgrade_request(&ep, "GET", &tunnel_path, None, &[])
            .await
            .context("failed opening /ssl-tunnel-connect.sslvpn stream")?;

        let initial_rx = tokio::time::timeout(
            Duration::from_secs(15),
            framing::consume_start_tunnel_preamble(&mut stream),
        )
        .await
        .context("timed out waiting for GlobalProtect START_TUNNEL")??;

        let tunnel_config = TunnelConfig {
            local_ip,
            peer_ip,
            mtu: gp_cfg
                .mtu
                .map(|m| clamp_mtu_safe(m, mtu))
                .unwrap_or(mtu),
            dns_servers: gp_cfg.dns_servers,
            dns_domains: gp_cfg.dns_suffix.iter().cloned().collect(),
            dns_suffix: gp_cfg.dns_suffix,
            split_routes: gp_cfg.split_routes,
            session_timeout_secs: None,
        };

        Ok(Self {
            host: active_host,
            host_header: active_host_header,
            resolved_addr,
            tls_mode,
            bypass_mark,
            authcookie: tokens.authcookie,
            user: tokens.user,
            portal: tokens.portal,
            domain: tokens.domain,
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
        let body = Zeroizing::new(format!(
            "authcookie={}&portal={}&user={}&domain={}&computer=rusty-vpnclient",
            percent_encode_form(&self.authcookie),
            percent_encode_form(&self.portal),
            percent_encode_form(&self.user),
            percent_encode_form(&self.domain),
        ));
        let _ = send_http_logout_request(
            &ep,
            "POST",
            "/ssl-vpn/logout.esp",
            None,
            Some("application/x-www-form-urlencoded"),
            &[],
            Some(&body),
        )
        .await;
    }

    pub async fn pump_io<S, T>(
        stream: &mut S,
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
        let mut handler = GpHandler {
            started_at: Instant::now(),
            last_rx_secs: 0,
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
    fn test_is_allowed_gp_redirect_host() {
        assert!(is_allowed_gp_redirect_host(
            "portal.corp.example.com",
            "gw-us.corp.example.com",
            &TlsVerifyMode::SystemRoots
        ));
        assert!(is_allowed_gp_redirect_host(
            "portal.example.com",
            "gw.example.com",
            &TlsVerifyMode::SystemRoots
        ));
        assert!(!is_allowed_gp_redirect_host(
            "portal.example.com",
            "evil.attacker.net",
            &TlsVerifyMode::SystemRoots
        ));
        assert!(!is_allowed_gp_redirect_host(
            "a.co.uk",
            "b.co.uk",
            &TlsVerifyMode::SystemRoots
        ));
        assert!(is_allowed_gp_redirect_host(
            "portal.corp.co.uk",
            "gw.corp.co.uk",
            &TlsVerifyMode::SystemRoots
        ));
        // Under Insecure mode, cross-host redirects are blocked
        assert!(!is_allowed_gp_redirect_host(
            "portal.corp.example.com",
            "gw.corp.example.com",
            &TlsVerifyMode::Insecure
        ));
        assert!(is_allowed_gp_redirect_host(
            "127.0.0.1",
            "127.0.0.1",
            &TlsVerifyMode::Insecure
        ));
        assert!(!is_allowed_gp_redirect_host(
            "127.0.0.1",
            "10.0.0.1",
            &TlsVerifyMode::SystemRoots
        ));
        for suffix in [
            "co.in",
            "com.cn",
            "com.mx",
            "co.kr",
            "net.au",
            "org.au",
            "com.sg",
            "com.tr",
            "com.ar",
            "com.tw",
            "co.il",
            "co.id",
            "gpcloudservice.com",
            "amazonaws.com",
            "azurewebsites.net",
            "fortiddns.com",
        ] {
            let tenant_a = format!("tenant-a.{suffix}");
            let tenant_b = format!("tenant-b.{suffix}");
            assert!(
                !is_allowed_gp_redirect_host(&tenant_a, &tenant_b, &TlsVerifyMode::SystemRoots),
                "expected cross-tenant redirect blocked for {suffix}"
            );
            let portal = format!("portal.corp.{suffix}");
            let gw = format!("gw.corp.{suffix}");
            assert!(
                is_allowed_gp_redirect_host(&portal, &gw, &TlsVerifyMode::SystemRoots),
                "expected same-tenant redirect allowed for {suffix}"
            );
        }
    }
}
