pub mod framing;
pub mod xml;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::client::TlsStream;
use tracing::{debug, info, warn};

use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::http_util::{
    percent_encode_form, send_http_logout_request, send_http_request, HttpEndpoint,
};
use crate::providers::tls::{self, connect_tunnel_tls_addr_marked, TlsVerifyMode};
use crate::providers::{wait_disconnect, AbortOnDrop, AuthChallenge, ConnectContext, TunnelConfig};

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
}

impl GlobalProtectSession {
    pub async fn connect<F, Fut>(ctx: ConnectContext, mut otp_provider: F) -> Result<Self>
    where
        F: FnMut(AuthChallenge) -> Fut,
        Fut: std::future::Future<Output = Result<String>>,
    {
        let mut active_host = ctx.host.clone();
        let mut resolved_addr = tls::resolve_gateway_with_fallback(
            &active_host,
            ctx.port,
            ctx.bypass_mark,
            ctx.fallback_addr,
            ctx.prefer_fallback_addr,
        )
        .await?;
        info!(
            "Resolved GlobalProtect {}:{} -> {resolved_addr}",
            active_host, ctx.port
        );

        let domain = ctx.profile.realm.clone().unwrap_or_default();
        let tokens = if let Some(cookie) = ctx.pre_cookie.clone().filter(|s| !s.is_empty()) {
            xml::GpLoginTokens {
                authcookie: cookie,
                portal: active_host.clone(),
                user: ctx.username.clone(),
                domain,
            }
        } else {
            let ep = HttpEndpoint {
                tls_mode: &ctx.tls_mode,
                resolved_addr,
                host: &active_host,
                host_header: &ctx.host_header,
                bypass_mark: ctx.bypass_mark,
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

            let login_body = format!(
                "prot=https%3A&server={}&inputStr=&action=getconfig&user={}&passwd={}&ok=Login&direct=yes&clientVer=4100&os-version=linux-64&computer=rusty-vpnclient&domain={}",
                percent_encode_form(&active_host),
                percent_encode_form(&ctx.username),
                percent_encode_form(&ctx.password),
                percent_encode_form(&domain),
            );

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

            // If user entered a Portal URL rather than Gateway, discover external gateway once
            let login_resp = if resp.status == 404 {
                let portal_body = format!(
                    "user={}&passwd={}&server={}&inputStr=&clientVer=4100&os-version=linux-64&computer=rusty-vpnclient",
                    percent_encode_form(&ctx.username),
                    percent_encode_form(&ctx.password),
                    percent_encode_form(&active_host),
                );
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
                let gateways =
                    xml::parse_gp_portal_gateways(&String::from_utf8_lossy(&p_resp.body));
                let gw = gateways
                    .into_iter()
                    .next()
                    .context("GlobalProtect portal returned no external gateways")?;
                active_host = gw;
                resolved_addr =
                    tls::resolve_gateway_addr_marked(&active_host, ctx.port, ctx.bypass_mark)
                        .await?;
                let gw_ep = HttpEndpoint {
                    tls_mode: &ctx.tls_mode,
                    resolved_addr,
                    host: &active_host,
                    host_header: &active_host,
                    bypass_mark: ctx.bypass_mark,
                    user_agent: USER_AGENT,
                };
                send_http_request(
                    &gw_ep,
                    "POST",
                    "/ssl-vpn/login.esp",
                    None,
                    Some("application/x-www-form-urlencoded"),
                    &[],
                    Some(&login_body),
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
                    let code = otp_provider(AuthChallenge {
                        prompt,
                        tokeninfo: String::new(),
                    })
                    .await?;
                    let step2_body = format!(
                        "prot=https%3A&server={}&{input_field}={}&user={}&passwd={}&ok=Login&direct=yes&clientVer=4100&os-version=linux-64&computer=rusty-vpnclient&domain={}",
                        percent_encode_form(&active_host),
                        percent_encode_form(code.trim()),
                        percent_encode_form(&ctx.username),
                        percent_encode_form(&ctx.password),
                        percent_encode_form(&domain),
                    );
                    let gw_ep = HttpEndpoint {
                        tls_mode: &ctx.tls_mode,
                        resolved_addr,
                        host: &active_host,
                        host_header: &ctx.host_header,
                        bypass_mark: ctx.bypass_mark,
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

        let host_hdr = if active_host == ctx.host {
            ctx.host_header.clone()
        } else {
            active_host.clone()
        };
        let ep = HttpEndpoint {
            tls_mode: &ctx.tls_mode,
            resolved_addr,
            host: &active_host,
            host_header: &host_hdr,
            bypass_mark: ctx.bypass_mark,
            user_agent: USER_AGENT,
        };

        let getcfg_body = format!(
            "authcookie={}&portal={}&user={}&domain={}&client-ip=127.0.0.1&os-version=linux-64&computer=rusty-vpnclient",
            percent_encode_form(&tokens.authcookie),
            percent_encode_form(&tokens.portal),
            percent_encode_form(&tokens.user),
            percent_encode_form(&tokens.domain),
        );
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

        let mut stream = connect_tunnel_tls_addr_marked(
            resolved_addr,
            &active_host,
            &ctx.tls_mode,
            ctx.bypass_mark,
        )
        .await?;

        let tunnel_path = format!(
            "/ssl-tunnel-connect.sslvpn?user={}&authcookie={}",
            percent_encode_form(&tokens.user),
            percent_encode_form(&tokens.authcookie)
        );
        let req = format!(
            "GET {tunnel_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {USER_AGENT}\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .context("failed opening /ssl-tunnel-connect.sslvpn stream")?;
        stream.flush().await.ok();

        tokio::time::timeout(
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
                .map(|m| m.clamp(576, ctx.profile.mtu))
                .unwrap_or(ctx.profile.mtu),
            dns_servers: gp_cfg.dns_servers,
            dns_domains: gp_cfg.dns_suffix.iter().cloned().collect(),
            dns_suffix: gp_cfg.dns_suffix,
            split_routes: gp_cfg.split_routes,
            session_timeout_secs: None,
        };

        Ok(Self {
            host: active_host,
            host_header: host_hdr,
            resolved_addr,
            tls_mode: ctx.tls_mode,
            bypass_mark: ctx.bypass_mark,
            authcookie: tokens.authcookie,
            user: tokens.user,
            portal: tokens.portal,
            domain: tokens.domain,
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
        let body = format!(
            "authcookie={}&portal={}&user={}&domain={}&computer=rusty-vpnclient",
            percent_encode_form(&self.authcookie),
            percent_encode_form(&self.portal),
            percent_encode_form(&self.user),
            percent_encode_form(&self.domain),
        );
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
        let bypass_mark = self.bypass_mark;
        let authcookie = self.authcookie.clone();
        let portal = self.portal.clone();
        let user = self.user.clone();
        let domain = self.domain.clone();
        let tun_mtu = self.tunnel_config.mtu;

        let (mut tls_rx, mut tls_tx) = tokio::io::split(self.stream);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<(u16, Vec<u8>)>(64);
        let (data_tx, mut data_rx) = mpsc::channel::<(u16, Vec<u8>)>(1024);
        let (drop_tx, mut drop_rx) = mpsc::unbounded_channel::<String>();
        let started_at = Instant::now();
        let last_rx_secs = Arc::new(AtomicU64::new(0));

        let drop_w = drop_tx.clone();
        let _writer_task = AbortOnDrop(tokio::spawn(async move {
            let mut ctrl_closed = false;
            let mut data_closed = false;
            loop {
                let (ethertype, payload) = tokio::select! {
                    biased;
                    c = ctrl_rx.recv(), if !ctrl_closed => match c {
                        Some(v) => v,
                        None => { ctrl_closed = true; continue; }
                    },
                    d = data_rx.recv(), if !data_closed => match d {
                        Some(v) => v,
                        None => { data_closed = true; continue; }
                    },
                    else => break,
                };
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    framing::write_gp_frame(&mut tls_tx, ethertype, &payload),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        let _ = drop_w.send(format!("GlobalProtect tunnel write error: {e}"));
                        break;
                    }
                    Err(_) => {
                        let _ = drop_w
                            .send("GlobalProtect tunnel write timed out after 10s".to_string());
                        break;
                    }
                }
            }
        }));

        let tun_w = Arc::clone(&tun);
        let metrics_r = Arc::clone(&metrics);
        let last_rx_r = Arc::clone(&last_rx_secs);
        let drop_r = drop_tx.clone();
        let _reader_task = AbortOnDrop(tokio::spawn(async move {
            loop {
                match framing::read_gp_frame(&mut tls_rx).await {
                    Ok(frame) => {
                        last_rx_r.store(started_at.elapsed().as_secs(), Ordering::Relaxed);
                        if frame.ethertype == framing::GP_ETHERTYPE_IPV4
                            && frame.payload.first().map(|b| b >> 4) == Some(4)
                        {
                            if let Err(e) = tun_w.write_packet(&frame.payload).await {
                                warn!("TUN write failed: {e}");
                            } else {
                                metrics_r.rx_packets.fetch_add(1, Ordering::Relaxed);
                                metrics_r
                                    .rx_bytes
                                    .fetch_add(frame.payload.len() as u64, Ordering::Relaxed);
                            }
                        }
                    }
                    Err(e) => {
                        let _ = drop_r.send(format!("GlobalProtect tunnel closed: {e}"));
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
                        metrics_t.tx_packets.fetch_add(1, Ordering::Relaxed);
                        metrics_t.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        match data_tx_tun.try_send((framing::GP_ETHERTYPE_IPV4, buf[..n].to_vec()))
                        {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {}
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        debug!("TUN read ended: {e}");
                        let _ = drop_t.send(format!("TUN read error: {e}"));
                        break;
                    }
                }
            }
        }));

        let ctrl_tx_k = ctrl_tx.clone();
        let drop_k = drop_tx.clone();
        let last_rx_k = Arc::clone(&last_rx_secs);
        let _keepalive_task = AbortOnDrop(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            interval.tick().await;
            loop {
                interval.tick().await;
                let idle_secs = started_at
                    .elapsed()
                    .as_secs()
                    .saturating_sub(last_rx_k.load(Ordering::Relaxed));
                if idle_secs >= 35 {
                    let _ = drop_k.send(format!(
                        "GlobalProtect keepalive timed out (no gateway traffic for {idle_secs}s)"
                    ));
                    break;
                }
                match ctrl_tx_k.try_send((framing::GP_ETHERTYPE_KEEPALIVE, Vec::new())) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        let _ = drop_k
                            .send("GlobalProtect keepalive control queue saturated".to_string());
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
        }));

        let reason = tokio::select! {
            _ = wait_disconnect(disconnect_rx) => {
                let ep = HttpEndpoint {
                    tls_mode: &tls_mode,
                    resolved_addr,
                    host: &host,
                    host_header: &host_header,
                    bypass_mark,
                    user_agent: USER_AGENT,
                };
                let body = format!(
                    "authcookie={}&portal={}&user={}&domain={}&computer=rusty-vpnclient",
                    percent_encode_form(&authcookie),
                    percent_encode_form(&portal),
                    percent_encode_form(&user),
                    percent_encode_form(&domain),
                );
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
                "disconnected by user".to_string()
            }
            msg = drop_rx.recv() => {
                msg.unwrap_or_else(|| "tunnel stream ended".to_string())
            }
        };

        drop(ctrl_tx);
        drop(data_tx);
        if reason != "disconnected by user" {
            warn!("GlobalProtect VPN session interrupted: {reason}");
        }
        reason
    }
}
