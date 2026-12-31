use std::fs;
use std::net::{IpAddr, Ipv4Addr};

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};

use crate::config::{
    bypass_fwmark, canonicalize_mapped_cidrs, fwmark_mask, normalize_ipv4_cidr,
    validate_cgroup_name, validate_iface_name, validate_ipv4_cidr, DnsCaptureMode, DEFAULT_IFACE,
};

pub const NFT_TABLE_NAME: &str = "rusty_vpnclient";
pub const TAILSCALE_MAGICDNS_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
pub const TAILSCALE_MARK_MATCH: &str = "meta mark & 0x00ff0000 == 0x00080000";

/// Returns a collision-free per-instance nftables table name, keeping `rusty_vpnclient`
/// for the default `rvpn0` interface so upgrades cleanly replace legacy tables without
/// colliding across instances (e.g. `vpn-1` vs `vpn_1`).
pub fn nft_table_name(iface: &str) -> String {
    if iface == DEFAULT_IFACE || iface.trim().is_empty() {
        return NFT_TABLE_NAME.to_string();
    }
    let sanitized: String = iface
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let digest = Sha256::digest(iface.as_bytes());
    let suffix = hex::encode(&digest[..4]);
    format!("{NFT_TABLE_NAME}_{sanitized}_{suffix}")
}

/// Derives a collision-resistant conntrack zone ID in `1..=65535` from the full
/// `(fwmark, iface, cgroup)` tuple so instances sharing low-16 fwmark bits do not collide.
pub fn nft_ct_zone(cfg: &NftConfig) -> u16 {
    let mut hasher = Sha256::new();
    hasher.update(cfg.fwmark.to_be_bytes());
    hasher.update([0u8]);
    hasher.update(cfg.iface.as_bytes());
    hasher.update([0u8]);
    hasher.update(cfg.cgroup.as_bytes());
    let digest = hasher.finalize();
    let raw = u16::from_be_bytes([digest[0], digest[1]]);
    if raw == 0 {
        1
    } else {
        raw
    }
}

#[derive(Debug, Clone)]
pub struct NftConfig {
    pub cgroup: String,
    pub iface: String,
    pub fwmark: u32,
    pub dns_port: u16,
    pub dns_capture: DnsCaptureMode,
    pub captured_dns_ips: Vec<Ipv4Addr>,
    pub split_tunnel: bool,
    pub route_all_host: bool,
    pub mapped_cidrs: Vec<String>,
    pub local_lan_cidrs: Vec<String>,
    pub local_ip: Option<Ipv4Addr>,
    pub gateway_ip: Option<IpAddr>,
    pub gateway_port: u16,
    pub gateway_is_udp: bool,
    pub bypass_tailscale: bool,
    pub allow_ipv6: bool,
}

/// Parses `/etc/resolv.conf` for IPv4 nameservers and merges `127.0.0.53` and `127.0.0.54`
/// when `dns_capture == DnsCaptureMode::Resolv`.
pub fn collect_captured_dns_ips(mode: DnsCaptureMode, resolv_conf_path: &str) -> Vec<Ipv4Addr> {
    if mode != DnsCaptureMode::Resolv {
        return Vec::new();
    }
    let mut ips = vec![Ipv4Addr::new(127, 0, 0, 53), Ipv4Addr::new(127, 0, 0, 54)];
    if let Ok(content) = fs::read_to_string(resolv_conf_path) {
        for line in content.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            let mut parts = trimmed.split_whitespace();
            if parts.next() == Some("nameserver") {
                if let Some(ip_s) = parts.next() {
                    if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                        if !ip.is_unspecified() && !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
    }
    ips
}

pub(crate) fn cidr_is_strictly_inside(inner: &str, outer: &str) -> bool {
    let Ok((ip_a, pfx_a)) = validate_ipv4_cidr(inner) else {
        return false;
    };
    let Ok((ip_b, pfx_b)) = validate_ipv4_cidr(outer) else {
        return false;
    };
    if pfx_a <= pfx_b {
        return false;
    }
    let mask_b = if pfx_b == 0 {
        0u32
    } else {
        !0u32 << (32 - pfx_b)
    };
    (u32::from(ip_a) & mask_b) == u32::from(ip_b)
}

pub(crate) struct MarkExprs {
    mask: u32,
    inv_mask: u32,
}

impl MarkExprs {
    pub(crate) fn new(fwmark: u32) -> Self {
        let mask = fwmark_mask(fwmark);
        Self {
            mask,
            inv_mask: !mask,
        }
    }

    pub(crate) fn match_meta(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("meta mark 0x{val:x}")
        } else {
            format!("meta mark & 0x{:08x} == 0x{:x}", self.mask, val & self.mask)
        }
    }

    pub(crate) fn match_ct(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("ct mark 0x{val:x}")
        } else {
            format!("ct mark & 0x{:08x} == 0x{:x}", self.mask, val & self.mask)
        }
    }

    pub(crate) fn not_match_ct(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("ct mark != 0x{val:x}")
        } else {
            format!("ct mark & 0x{:08x} != 0x{:x}", self.mask, val & self.mask)
        }
    }

    pub(crate) fn set_meta(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("meta mark set 0x{val:x}")
        } else {
            format!(
                "meta mark set meta mark & 0x{:08x} | 0x{:x}",
                self.inv_mask,
                val & self.mask
            )
        }
    }

    pub(crate) fn set_ct(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("ct mark set 0x{val:x}")
        } else {
            format!(
                "ct mark set ct mark & 0x{:08x} | 0x{:x}",
                self.inv_mask,
                val & self.mask
            )
        }
    }
}

pub(crate) struct NftPolicy<'a> {
    pub(crate) cfg: &'a NftConfig,
    pub(crate) table_name: String,
    pub(crate) bypass_mark: u32,
    pub(crate) marks: MarkExprs,
    pub(crate) ct_zone: u16,
    pub(crate) use_ct_zone: bool,
    pub(crate) captured_dns_ips: Vec<Ipv4Addr>,
    pub(crate) dns_active: bool,
    pub(crate) mapped: Vec<String>,
    pub(crate) local_lans: Vec<String>,
}

impl<'a> NftPolicy<'a> {
    pub(crate) fn from_config(cfg: &'a NftConfig, use_ct_zone: bool) -> Result<Self> {
        validate_cgroup_name(&cfg.cgroup)?;
        validate_iface_name(&cfg.iface)?;
        if cfg.fwmark == 0 {
            bail!("nftables fwmark must be non-zero");
        }
        let mapped = canonicalize_mapped_cidrs(&cfg.mapped_cidrs)?;
        let mut local_lans = Vec::new();
        for raw in &cfg.local_lan_cidrs {
            if let Ok(c) = normalize_ipv4_cidr(raw) {
                if !local_lans.contains(&c) {
                    local_lans.push(c);
                }
            }
        }
        let mut captured_dns_ips = cfg.captured_dns_ips.clone();
        // In Full-PC + Tailscale coexistence, capture 100.100.100.100:53 into the local
        // forwarder instead of bypassing it directly via 100.64.0.0/10.
        if cfg.route_all_host
            && cfg.bypass_tailscale
            && cfg.dns_capture == DnsCaptureMode::Resolv
            && !captured_dns_ips.contains(&TAILSCALE_MAGICDNS_IP)
        {
            captured_dns_ips.push(TAILSCALE_MAGICDNS_IP);
        }
        let dns_active = match cfg.dns_capture {
            DnsCaptureMode::Resolv => !captured_dns_ips.is_empty(),
            DnsCaptureMode::All => true,
            DnsCaptureMode::None => false,
        };
        Ok(Self {
            cfg,
            table_name: nft_table_name(&cfg.iface),
            bypass_mark: bypass_fwmark(cfg.fwmark),
            marks: MarkExprs::new(cfg.fwmark),
            ct_zone: nft_ct_zone(cfg),
            use_ct_zone,
            captured_dns_ips,
            dns_active,
            mapped,
            local_lans,
        })
    }
}
