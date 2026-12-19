pub mod cgroup;
pub mod dns;
pub mod netlink;
pub mod nft;
pub mod resolved;
pub mod routing;
pub mod tun;

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{bail, Result};
use tracing::{info, warn};

use crate::config::{
    bypass_fwmark, validate_cgroup_name, validate_fwmark, validate_iface_name,
    validate_routing_table, DnsCaptureMode,
};
use crate::net::dns::{
    effective_dns_upstreams, start_dns_forwarder, DnsForwarderConfig, DnsForwarderHandle,
};
use crate::net::nft::{apply_ruleset, collect_captured_dns_ips, delete_table_for_iface, NftConfig};
use crate::net::routing::{
    clamp_tunnel_mtu, inspect_table_routes, is_tun_interface, probe_gateway_route, set_iface_mtu,
    setup_routing, tailscale_is_present, teardown_routing, RoutingParams, TableRouteOwnership,
};
use crate::net::tun::TunDevice;
use crate::providers::TunnelConfig;

fn is_in_cgnat(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 100 && (64..=127).contains(&oct[1])
}

#[derive(Debug, Clone)]
pub struct NetSetupParams {
    pub iface: String,
    pub cgroup: String,
    pub table_id: u32,
    pub fwmark: u32,
    pub rule_prio: u32,
    pub dns_capture: DnsCaptureMode,
    pub dns_fallback_on_nxdomain: bool,
    pub bypass_tailscale: bool,
    pub route_all_host: bool,
    pub split_tunnel: bool,
    pub extra_routes: Vec<String>,
    pub mapped_cidrs: Vec<String>,
    pub gateway_ip: Option<IpAddr>,
    pub gateway_port: u16,
    pub gateway_is_udp: bool,
    pub allow_ipv6: bool,
    pub fallback_cgroup: Option<String>,
    pub fallback_uid: u32,
}

pub struct NetGuard {
    params: NetSetupParams,
    dns_handle: Option<DnsForwarderHandle>,
    pub dns_port: u16,
    pub cgroup_ino: u64,
    effective_mtu: u16,
    local_ip: Ipv4Addr,
    last_local_lans: Vec<String>,
    last_captured_dns: Vec<Ipv4Addr>,
    last_tailscale_active: bool,
    resolved_configured: bool,
    torn_down: bool,
}

impl NetGuard {
    pub fn set_tunnel_ready(&self, ready: bool) {
        if let Some(ref dns_handle) = self.dns_handle {
            dns_handle.set_tunnel_ready(ready);
        }
    }

    pub fn effective_mtu(&self) -> u16 {
        self.effective_mtu
    }

    fn compute_effective_mtu(params: &NetSetupParams, configured_mtu: u16) -> u16 {
        let Some(gw_ip) = params.gateway_ip else {
            return configured_mtu;
        };
        let outer = probe_gateway_route(gw_ip, bypass_fwmark(params.fwmark)).and_then(|r| r.mtu);
        let clamped = clamp_tunnel_mtu(
            configured_mtu,
            outer,
            params.gateway_is_udp,
            gw_ip.is_ipv6(),
        );
        if clamped < configured_mtu {
            warn!(
                "Clamping tunnel MTU from {configured_mtu} to {clamped} (outer gateway path MTU={:?})",
                outer
            );
        }
        clamped
    }

    fn compute_tailscale_active(params: &NetSetupParams, local_ip: Ipv4Addr) -> bool {
        params.bypass_tailscale && tailscale_is_present() && !is_in_cgnat(local_ip)
    }

    /// Sets up all per-app network isolation resources in strict order:
    /// 1. cgroup v2 directory (must exist before nftables resolves its inode)
    /// 2. TUN device (already opened by caller so packet loop shares ownership)
    /// 3. Policy routing table & fwmark rule
    /// 4. Local DNS forwarder bound upstream via SO_BINDTODEVICE + SO_MARK
    /// 5. Atomic nftables `table inet rusty_vpnclient[_iface]`
    pub async fn setup(
        params: NetSetupParams,
        tun: &TunDevice,
        tunnel: &TunnelConfig,
    ) -> Result<Self> {
        // 1. Ensure cgroup v2 exists before loading nftables and before constructing NetGuard
        //    so early failures don't run teardown on an uninitialized guard.
        cgroup::ensure_cgroup(&params.cgroup)?;
        let cgroup_ino = cgroup::cgroup_inode(&params.cgroup)?;
        info!(
            "cgroup v2 ready at /sys/fs/cgroup/{} (ino={})",
            params.cgroup, cgroup_ino
        );

        if params.allow_ipv6 {
            warn!(
                "allow_ipv6=true: VPN tunnels currently carry IPv4 only; IPv6 traffic and IPv6 DNS will bypass the VPN"
            );
        }

        let effective_mtu = Self::compute_effective_mtu(&params, tunnel.mtu);
        let tailscale_active = Self::compute_tailscale_active(&params, tunnel.local_ip);

        let mut guard = Self {
            params: params.clone(),
            dns_handle: None,
            dns_port: 0,
            cgroup_ino,
            effective_mtu,
            local_ip: tunnel.local_ip,
            last_local_lans: Vec::new(),
            last_captured_dns: Vec::new(),
            last_tailscale_active: tailscale_active,
            resolved_configured: false,
            torn_down: false,
        };

        let effective_upstreams = effective_dns_upstreams(&tunnel.dns_servers);

        // 2. Configure TUN IP/MTU/rp_filter + src_valid_mark + policy routing table + ip rule
        let routing_params = RoutingParams {
            iface: tun.name().to_string(),
            local_ip: tunnel.local_ip,
            peer_ip: tunnel.peer_ip,
            mtu: effective_mtu,
            table_id: params.table_id,
            fwmark: params.fwmark,
            rule_prio: params.rule_prio,
            split_tunnel: params.split_tunnel,
            split_routes: tunnel.split_routes.clone(),
            extra_routes: params.extra_routes.clone(),
            mapped_cidrs: params.mapped_cidrs.clone(),
            dns_servers: effective_upstreams.clone(),
        };
        if let Err(e) = setup_routing(&routing_params) {
            guard.teardown();
            return Err(e);
        }

        // 3. Start local DNS forwarder
        let tailscale_dns = if tailscale_active && params.route_all_host {
            Some(Ipv4Addr::new(100, 100, 100, 100))
        } else {
            None
        };
        let dns_cfg = DnsForwarderConfig {
            upstreams: effective_upstreams.clone(),
            dns_suffix: tunnel.dns_suffix.clone(),
            allow_ipv6: params.allow_ipv6,
            bind_to_iface: Some(tun.name().to_string()),
            fwmark: Some(params.fwmark),
            fallback_on_nxdomain: params.dns_fallback_on_nxdomain,
            fallback_bypass_mark: Some(bypass_fwmark(params.fwmark)),
            tailscale_dns,
        };
        let dns_handle = match start_dns_forwarder(dns_cfg).await {
            Ok(h) => h,
            Err(e) => {
                guard.teardown();
                return Err(e);
            }
        };
        guard.dns_port = dns_handle.port;
        guard.dns_handle = Some(dns_handle);

        // 4. Apply atomic nftables ruleset
        let captured_dns = collect_captured_dns_ips(params.dns_capture, "/etc/resolv.conf");
        let local_lan_cidrs = if params.route_all_host || !params.mapped_cidrs.is_empty() {
            routing::collect_local_lan_cidrs(tun.name())
        } else {
            Vec::new()
        };
        guard.last_captured_dns = captured_dns.clone();
        guard.last_local_lans = local_lan_cidrs.clone();
        let nft_cfg = NftConfig {
            cgroup: params.cgroup.clone(),
            iface: tun.name().to_string(),
            fwmark: params.fwmark,
            dns_port: guard.dns_port,
            dns_capture: params.dns_capture,
            captured_dns_ips: captured_dns,
            split_tunnel: params.split_tunnel,
            route_all_host: params.route_all_host,
            mapped_cidrs: params.mapped_cidrs.clone(),
            local_lan_cidrs,
            local_ip: Some(tunnel.local_ip),
            gateway_ip: params.gateway_ip,
            gateway_port: params.gateway_port,
            gateway_is_udp: params.gateway_is_udp,
            bypass_tailscale: tailscale_active,
            allow_ipv6: params.allow_ipv6,
        };
        if let Err(e) = apply_ruleset(&nft_cfg) {
            guard.teardown();
            return Err(e);
        }

        // 5. Best-effort systemd-resolved integration & nsswitch warning
        let all_domains = tunnel.all_dns_domains();
        let resolved_domains = resolved::build_resolved_domains(
            params.route_all_host,
            params.split_tunnel,
            &all_domains,
            !params.mapped_cidrs.is_empty(),
        );
        if params.dns_capture != DnsCaptureMode::None && !resolved_domains.is_empty() {
            let default_route = params.route_all_host && !params.split_tunnel;
            guard.resolved_configured = resolved::configure_link_dns(
                tun.name(),
                &effective_upstreams,
                &resolved_domains,
                default_route,
            );
        } else if !params.route_all_host
            && params.dns_capture != DnsCaptureMode::None
            && resolved::nsswitch_uses_systemd_resolve()
        {
            warn!(
                "/etc/nsswitch.conf routes host lookups through systemd-resolved (`resolve`), which bypasses per-app port-53 capture; enable Full-PC mode (`route_all_host = true`) or pass `--nofilesystem=/run/systemd/resolve` for Flatpak apps if corporate DNS leaks"
            );
        }

        Ok(guard)
    }

    /// Hot-updates TUN routing, DNS upstreams, and nftables during an automatic reconnect
    /// without tearing down the cgroup or fail-closed kill-switch.
    pub async fn update_tunnel(
        &mut self,
        tun: &TunDevice,
        tunnel: &TunnelConfig,
        gateway_ip: Option<IpAddr>,
    ) -> Result<()> {
        self.params.gateway_ip = gateway_ip;
        self.local_ip = tunnel.local_ip;
        cgroup::ensure_cgroup(&self.params.cgroup)?;
        self.cgroup_ino = cgroup::cgroup_inode(&self.params.cgroup)?;

        let effective_mtu = Self::compute_effective_mtu(&self.params, tunnel.mtu);
        self.effective_mtu = effective_mtu;
        let tailscale_active = Self::compute_tailscale_active(&self.params, tunnel.local_ip);
        self.last_tailscale_active = tailscale_active;

        let effective_upstreams = effective_dns_upstreams(&tunnel.dns_servers);

        let routing_params = RoutingParams {
            iface: tun.name().to_string(),
            local_ip: tunnel.local_ip,
            peer_ip: tunnel.peer_ip,
            mtu: effective_mtu,
            table_id: self.params.table_id,
            fwmark: self.params.fwmark,
            rule_prio: self.params.rule_prio,
            split_tunnel: self.params.split_tunnel,
            split_routes: tunnel.split_routes.clone(),
            extra_routes: self.params.extra_routes.clone(),
            mapped_cidrs: self.params.mapped_cidrs.clone(),
            dns_servers: effective_upstreams.clone(),
        };
        setup_routing(&routing_params)?;

        let tailscale_dns = if tailscale_active && self.params.route_all_host {
            Some(Ipv4Addr::new(100, 100, 100, 100))
        } else {
            None
        };
        if let Some(ref dns_handle) = self.dns_handle {
            dns_handle
                .update_config(DnsForwarderConfig {
                    upstreams: effective_upstreams.clone(),
                    dns_suffix: tunnel.dns_suffix.clone(),
                    allow_ipv6: self.params.allow_ipv6,
                    bind_to_iface: Some(tun.name().to_string()),
                    fwmark: Some(self.params.fwmark),
                    fallback_on_nxdomain: self.params.dns_fallback_on_nxdomain,
                    fallback_bypass_mark: Some(bypass_fwmark(self.params.fwmark)),
                    tailscale_dns,
                })
                .await;
        }

        let captured_dns = collect_captured_dns_ips(self.params.dns_capture, "/etc/resolv.conf");
        let local_lan_cidrs = if self.params.route_all_host || !self.params.mapped_cidrs.is_empty()
        {
            routing::collect_local_lan_cidrs(tun.name())
        } else {
            Vec::new()
        };
        self.last_captured_dns = captured_dns.clone();
        self.last_local_lans = local_lan_cidrs.clone();
        let nft_cfg = NftConfig {
            cgroup: self.params.cgroup.clone(),
            iface: tun.name().to_string(),
            fwmark: self.params.fwmark,
            dns_port: self.dns_port,
            dns_capture: self.params.dns_capture,
            captured_dns_ips: captured_dns,
            split_tunnel: self.params.split_tunnel,
            route_all_host: self.params.route_all_host,
            mapped_cidrs: self.params.mapped_cidrs.clone(),
            local_lan_cidrs,
            local_ip: Some(tunnel.local_ip),
            gateway_ip: self.params.gateway_ip,
            gateway_port: self.params.gateway_port,
            gateway_is_udp: self.params.gateway_is_udp,
            bypass_tailscale: tailscale_active,
            allow_ipv6: self.params.allow_ipv6,
        };
        apply_ruleset(&nft_cfg)?;

        let all_domains = tunnel.all_dns_domains();
        let resolved_domains = resolved::build_resolved_domains(
            self.params.route_all_host,
            self.params.split_tunnel,
            &all_domains,
            !self.params.mapped_cidrs.is_empty(),
        );
        if self.params.dns_capture != DnsCaptureMode::None && !resolved_domains.is_empty() {
            let default_route = self.params.route_all_host && !self.params.split_tunnel;
            self.resolved_configured = resolved::configure_link_dns(
                tun.name(),
                &effective_upstreams,
                &resolved_domains,
                default_route,
            );
        } else if self.resolved_configured {
            resolved::revert_link_dns(tun.name());
            self.resolved_configured = false;
        }

        if let Some(ref dns_handle) = self.dns_handle {
            dns_handle.set_tunnel_ready(true);
        }
        Ok(())
    }

    /// Refreshes dynamic host LAN/Docker CIDRs, `/etc/resolv.conf` captured DNS servers,
    /// Tailscale coexistence status, and (optionally) roaming WireGuard outer MTU clamping
    /// when netlink signals host network changes. Returns `true` if rules or MTU changed.
    pub async fn refresh_host_env(&mut self, allow_mtu_shrink: bool) -> Result<bool> {
        let mut changed = false;

        if allow_mtu_shrink {
            let clamped = Self::compute_effective_mtu(&self.params, self.effective_mtu);
            if clamped < self.effective_mtu {
                if let Err(e) = set_iface_mtu(&self.params.iface, clamped) {
                    warn!(
                        "failed lowering {} MTU to {clamped}: {e:#}",
                        self.params.iface
                    );
                } else {
                    self.effective_mtu = clamped;
                    changed = true;
                }
            }
        }

        let captured_dns = collect_captured_dns_ips(self.params.dns_capture, "/etc/resolv.conf");
        let local_lan_cidrs = if self.params.route_all_host || !self.params.mapped_cidrs.is_empty()
        {
            routing::collect_local_lan_cidrs(&self.params.iface)
        } else {
            Vec::new()
        };
        let tailscale_active = Self::compute_tailscale_active(&self.params, self.local_ip);

        if captured_dns != self.last_captured_dns
            || local_lan_cidrs != self.last_local_lans
            || tailscale_active != self.last_tailscale_active
        {
            if let Some(ref dns_handle) = self.dns_handle {
                if tailscale_active != self.last_tailscale_active && self.params.route_all_host {
                    let mut cfg = (*dns_handle.current_config().await).clone();
                    cfg.tailscale_dns = if tailscale_active {
                        Some(Ipv4Addr::new(100, 100, 100, 100))
                    } else {
                        None
                    };
                    dns_handle.update_config(cfg).await;
                }
            }
            let nft_cfg = NftConfig {
                cgroup: self.params.cgroup.clone(),
                iface: self.params.iface.clone(),
                fwmark: self.params.fwmark,
                dns_port: self.dns_port,
                dns_capture: self.params.dns_capture,
                captured_dns_ips: captured_dns.clone(),
                split_tunnel: self.params.split_tunnel,
                route_all_host: self.params.route_all_host,
                mapped_cidrs: self.params.mapped_cidrs.clone(),
                local_lan_cidrs: local_lan_cidrs.clone(),
                local_ip: Some(self.local_ip),
                gateway_ip: self.params.gateway_ip,
                gateway_port: self.params.gateway_port,
                gateway_is_udp: self.params.gateway_is_udp,
                bypass_tailscale: tailscale_active,
                allow_ipv6: self.params.allow_ipv6,
            };
            apply_ruleset(&nft_cfg)?;
            self.last_captured_dns = captured_dns;
            self.last_local_lans = local_lan_cidrs;
            self.last_tailscale_active = tailscale_active;
            changed = true;
        }

        Ok(changed)
    }

    pub fn teardown(&mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;

        delete_table_for_iface(&self.params.iface);
        if self.resolved_configured {
            resolved::revert_link_dns(&self.params.iface);
            self.resolved_configured = false;
        }
        if let Some(h) = self.dns_handle.take() {
            h.shutdown();
        }
        teardown_routing(self.params.table_id, self.params.fwmark, &self.params.iface);
        if let Err(e) = cgroup::remove_cgroup(
            &self.params.cgroup,
            self.params.fallback_cgroup.as_deref(),
            self.params.fallback_uid,
        ) {
            warn!(
                "failed removing cgroup /sys/fs/cgroup/{}: {e:#}",
                self.params.cgroup
            );
        }
    }
}

impl Drop for NetGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

pub fn cleanup_stale(
    iface: &str,
    cgroup: &str,
    table_id: u32,
    fwmark: u32,
    socket_path: &str,
    fallback_uid: u32,
) -> Result<()> {
    cleanup_stale_network(iface, cgroup, table_id, fwmark, fallback_uid)?;
    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

/// Cleans up kernel network state (nftables, ip rule/table, TUN, cgroup) without removing a live daemon control socket.
pub fn cleanup_stale_network(
    iface: &str,
    cgroup: &str,
    table_id: u32,
    fwmark: u32,
    fallback_uid: u32,
) -> Result<()> {
    validate_iface_name(iface)?;
    validate_cgroup_name(cgroup)?;
    validate_routing_table(table_id)?;
    validate_fwmark(fwmark)?;

    if let TableRouteOwnership::ForeignDevice(other) = inspect_table_routes(table_id, iface) {
        bail!("refusing to flush routing table {table_id}: contains routes for '{other}'");
    }

    delete_table_for_iface(iface);
    if is_tun_interface(iface) {
        resolved::revert_link_dns(iface);
    }
    teardown_routing(table_id, fwmark, iface);
    cgroup::remove_cgroup(cgroup, None, fallback_uid)?;
    Ok(())
}

pub fn format_dns_list(ips: &[Ipv4Addr]) -> String {
    if ips.is_empty() {
        "none (fallback 1.1.1.1, 8.8.8.8)".to_string()
    } else {
        ips.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}
