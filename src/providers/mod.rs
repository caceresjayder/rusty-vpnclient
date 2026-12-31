pub mod anyconnect;
pub mod dns_bypass;
pub mod f5;
pub mod fortinet;
pub mod globalprotect;
pub mod http_util;
pub mod ppp;
pub mod stream_tunnel;
pub mod tls;
pub mod wireguard;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::sync::watch;
use zeroize::Zeroize;

pub(crate) async fn wait_disconnect(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

use crate::config::{validate_ipv4_cidr, ProfileConfig, VpnProvider};
use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::tls::TlsVerifyMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitTunnelRoute {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl SplitTunnelRoute {
    pub fn to_cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }

    pub fn from_ip_mask(ip_s: &str, mask_s: &str) -> Result<Self> {
        let ip: Ipv4Addr = ip_s
            .trim()
            .parse()
            .with_context(|| format!("invalid split-tunnel network IP '{ip_s}'"))?;
        let prefix = if let Ok(mask) = mask_s.trim().parse::<Ipv4Addr>() {
            netmask_to_prefix(mask)?
        } else if let Ok(p) = mask_s.trim().parse::<u8>() {
            if p > 32 {
                bail!("invalid split-tunnel prefix /{p}");
            }
            p
        } else {
            bail!("invalid split-tunnel mask '{mask_s}'");
        };
        let mask_u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        Ok(Self {
            network: Ipv4Addr::from(u32::from(ip) & mask_u32),
            prefix,
        })
    }

    pub fn from_cidr_str(raw: &str) -> Result<Self> {
        let (network, prefix) = validate_ipv4_cidr(raw)?;
        Ok(Self { network, prefix })
    }
}

/// Converts a contiguous IPv4 netmask (e.g. `255.255.255.0`) to a CIDR prefix length (`24`).
pub fn netmask_to_prefix(mask: Ipv4Addr) -> Result<u8> {
    let bits = u32::from(mask);
    if bits == 0 {
        return Ok(0);
    }
    let inv = !bits;
    if inv & (inv.wrapping_add(1)) != 0 {
        bail!("non-contiguous IPv4 netmask: {mask}");
    }
    Ok(bits.leading_ones() as u8)
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub mtu: u16,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_suffix: Option<String>,
    pub dns_domains: Vec<String>,
    pub split_routes: Vec<SplitTunnelRoute>,
    pub session_timeout_secs: Option<u64>,
}

impl TunnelConfig {
    /// Returns all unique corporate DNS domains (merging `dns_suffix` and `dns_domains`).
    pub fn all_dns_domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        for raw in self.dns_suffix.iter().chain(self.dns_domains.iter()) {
            let dom = raw.trim().trim_start_matches('.').trim_end_matches('.');
            if !dom.is_empty()
                && !out
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(dom))
            {
                out.push(dom.to_string());
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct AuthChallenge {
    pub prompt: String,
    pub tokeninfo: String,
}

#[derive(Clone)]
pub struct ConnectContext {
    pub profile: ProfileConfig,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub tls_mode: TlsVerifyMode,
    pub username: String,
    pub password: String,
    pub pre_cookie: Option<String>,
    pub wg_private_key: Option<String>,
    pub wg_preshared_key: Option<String>,
    pub bypass_mark: Option<u32>,
    pub fallback_addr: Option<SocketAddr>,
    pub prefer_fallback_addr: bool,
}

impl fmt::Debug for ConnectContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectContext")
            .field("profile", &self.profile)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("host_header", &self.host_header)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field(
                "pre_cookie",
                &self.pre_cookie.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "wg_private_key",
                &self.wg_private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "wg_preshared_key",
                &self.wg_preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bypass_mark", &self.bypass_mark)
            .field("fallback_addr", &self.fallback_addr)
            .field("prefer_fallback_addr", &self.prefer_fallback_addr)
            .finish()
    }
}

impl Zeroize for ConnectContext {
    fn zeroize(&mut self) {
        self.profile.zeroize();
        self.password.zeroize();
        if let Some(ref mut c) = self.pre_cookie {
            c.zeroize();
        }
        if let Some(ref mut k) = self.wg_private_key {
            k.zeroize();
        }
        if let Some(ref mut p) = self.wg_preshared_key {
            p.zeroize();
        }
    }
}

impl Drop for ConnectContext {
    fn drop(&mut self) {
        self.zeroize();
    }
}

pub enum VpnSession {
    Fortinet(Box<fortinet::FortiSession>),
    WireGuard(Box<wireguard::WireGuardSession>),
    AnyConnect(Box<anyconnect::AnyConnectSession>),
    GlobalProtect(Box<globalprotect::GlobalProtectSession>),
    F5(Box<f5::F5Session>),
}

impl VpnSession {
    pub async fn connect<F, Fut>(mut ctx: ConnectContext, mut otp_provider: F) -> Result<Self>
    where
        F: FnMut(AuthChallenge) -> Fut,
        Fut: std::future::Future<Output = Result<String>>,
    {
        match ctx.profile.provider {
            VpnProvider::Fortinet => {
                let sess = fortinet::FortiSession::connect(
                    fortinet::FortiConnectOptions {
                        host: std::mem::take(&mut ctx.host),
                        port: ctx.port,
                        host_header: std::mem::take(&mut ctx.host_header),
                        tls_mode: ctx.tls_mode.clone(),
                        username: std::mem::take(&mut ctx.username),
                        password: std::mem::take(&mut ctx.password),
                        realm: ctx.profile.realm.take(),
                        pre_cookie: ctx.pre_cookie.take(),
                        requested_mtu: ctx.profile.mtu,
                        bypass_mark: ctx.bypass_mark,
                        fallback_addr: ctx.fallback_addr,
                        prefer_fallback_addr: ctx.prefer_fallback_addr,
                    },
                    move |chal| {
                        let prompt = if !chal.chal_msg.is_empty() {
                            chal.chal_msg.clone()
                        } else if !chal.tokeninfo.is_empty() {
                            format!(
                                "Enter 2FA/OTP code ({}) [or leave empty for Push]: ",
                                chal.tokeninfo
                            )
                        } else {
                            "Enter 2FA/OTP code [or leave empty for Push]: ".to_string()
                        };
                        otp_provider(AuthChallenge {
                            prompt,
                            tokeninfo: chal.tokeninfo,
                        })
                    },
                )
                .await?;
                Ok(Self::Fortinet(Box::new(sess)))
            }
            VpnProvider::WireGuard => {
                let sess = wireguard::WireGuardSession::connect(&ctx).await?;
                Ok(Self::WireGuard(Box::new(sess)))
            }
            VpnProvider::AnyConnect => {
                let sess = anyconnect::AnyConnectSession::connect(ctx, otp_provider).await?;
                Ok(Self::AnyConnect(Box::new(sess)))
            }
            VpnProvider::GlobalProtect => {
                let sess = globalprotect::GlobalProtectSession::connect(ctx, otp_provider).await?;
                Ok(Self::GlobalProtect(Box::new(sess)))
            }
            VpnProvider::F5 => {
                let sess = f5::F5Session::connect(ctx, otp_provider).await?;
                Ok(Self::F5(Box::new(sess)))
            }
        }
    }

    pub fn provider(&self) -> VpnProvider {
        match self {
            Self::Fortinet(_) => VpnProvider::Fortinet,
            Self::WireGuard(_) => VpnProvider::WireGuard,
            Self::AnyConnect(_) => VpnProvider::AnyConnect,
            Self::GlobalProtect(_) => VpnProvider::GlobalProtect,
            Self::F5(_) => VpnProvider::F5,
        }
    }

    pub fn tunnel_config(&self) -> &TunnelConfig {
        match self {
            Self::Fortinet(s) => &s.tunnel_config,
            Self::WireGuard(s) => &s.tunnel_config,
            Self::AnyConnect(s) => &s.tunnel_config,
            Self::GlobalProtect(s) => &s.tunnel_config,
            Self::F5(s) => &s.tunnel_config,
        }
    }

    pub fn resolved_addr(&self) -> SocketAddr {
        match self {
            Self::Fortinet(s) => s.resolved_addr,
            Self::WireGuard(s) => s.resolved_addr,
            Self::AnyConnect(s) => s.resolved_addr,
            Self::GlobalProtect(s) => s.resolved_addr,
            Self::F5(s) => s.resolved_addr,
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Fortinet(s) => s.stream.get_ref().0.local_addr().ok(),
            Self::WireGuard(_) => None,
            Self::AnyConnect(s) => s.stream.get_ref().0.local_addr().ok(),
            Self::GlobalProtect(s) => s.stream.get_ref().0.local_addr().ok(),
            Self::F5(s) => s.stream.get_ref().0.local_addr().ok(),
        }
    }

    pub fn gateway_is_udp(&self) -> bool {
        self.provider().uses_udp()
    }

    pub fn session_cookie(&self) -> Option<String> {
        match self {
            Self::Fortinet(s) => Some(s.cookie.clone()),
            Self::WireGuard(_) => None,
            Self::AnyConnect(s) => Some(s.session_token.clone()),
            Self::GlobalProtect(s) => Some(s.authcookie.clone()),
            Self::F5(s) => Some(s.mrh_session.clone()),
        }
    }

    pub async fn logout(&self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            match self {
                Self::Fortinet(s) => s.logout().await,
                Self::WireGuard(_) => {}
                Self::AnyConnect(s) => s.logout().await,
                Self::GlobalProtect(s) => s.logout().await,
                Self::F5(s) => s.logout().await,
            }
        })
        .await;
    }

    pub async fn pump_session(
        &mut self,
        tun: Arc<TunDevice>,
        metrics: Arc<DaemonMetrics>,
        disconnect_rx: &mut watch::Receiver<bool>,
    ) -> String {
        match self {
            Self::Fortinet(s) => s.pump_session(tun, metrics, disconnect_rx).await,
            Self::WireGuard(s) => s.pump_session(tun, metrics, disconnect_rx).await,
            Self::AnyConnect(s) => s.pump_session(tun, metrics, disconnect_rx).await,
            Self::GlobalProtect(s) => s.pump_session(tun, metrics, disconnect_rx).await,
            Self::F5(s) => s.pump_session(tun, metrics, disconnect_rx).await,
        }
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

pub(crate) fn format_host_header(host: &str, port: u16) -> String {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if port == 443 {
        if clean.contains(':') {
            format!("[{clean}]")
        } else {
            clean.to_string()
        }
    } else if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

pub(crate) fn clamp_mtu_safe(server_mtu: u16, requested_mtu: u16) -> u16 {
    if requested_mtu < 576 {
        server_mtu.min(requested_mtu)
    } else {
        server_mtu.clamp(576, requested_mtu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tunnel_config_all_dns_domains_deduplicates_case_insensitively() {
        let cfg = TunnelConfig {
            local_ip: Ipv4Addr::new(10, 0, 0, 2),
            peer_ip: Ipv4Addr::new(10, 0, 0, 1),
            mtu: 1354,
            dns_servers: vec![Ipv4Addr::new(10, 0, 0, 10)],
            dns_suffix: Some(".Corp.Internal.".into()),
            dns_domains: vec![
                "corp.internal".into(),
                "dev.corp.internal".into(),
                " ".into(),
            ],
            split_routes: vec![],
            session_timeout_secs: None,
        };
        assert_eq!(
            cfg.all_dns_domains(),
            vec!["Corp.Internal", "dev.corp.internal"]
        );
    }

    #[test]
    fn test_connect_context_redacts_secrets_and_zeroizes() {
        let mut ctx = ConnectContext {
            profile: ProfileConfig::default(),
            host: "vpn.example.com".into(),
            port: 443,
            host_header: "vpn.example.com".into(),
            tls_mode: TlsVerifyMode::SystemRoots,
            username: "alice".into(),
            password: "super-secret-password".into(),
            pre_cookie: Some("secret-cookie".into()),
            wg_private_key: Some("secret-priv-key".into()),
            wg_preshared_key: Some("secret-psk".into()),
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        };
        let dbg = format!("{ctx:?}");
        assert!(!dbg.contains("super-secret-password"));
        assert!(!dbg.contains("secret-cookie"));
        assert!(!dbg.contains("secret-priv-key"));
        assert!(!dbg.contains("secret-psk"));
        assert!(dbg.contains("[REDACTED]"));

        ctx.zeroize();
        assert!(ctx.password.is_empty());
        assert_eq!(ctx.pre_cookie.as_deref(), Some(""));
        assert_eq!(ctx.wg_private_key.as_deref(), Some(""));
        assert_eq!(ctx.wg_preshared_key.as_deref(), Some(""));
    }
}
