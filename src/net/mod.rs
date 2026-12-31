pub mod cgroup;
pub mod dns;
pub mod netlink;
pub mod nft;
pub mod resolved;
pub mod routing;
pub mod tun;

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{bail, Context, Result};
use tracing::{info, warn};

use crate::config::{
    bypass_fwmark, validate_cgroup_name, validate_fwmark, validate_iface_name,
    validate_routing_table, DnsCaptureMode,
};
use crate::net::dns::{
    effective_dns_upstreams, start_dns_forwarder_with_domains, DnsForwarderConfig,
    DnsForwarderHandle,
};
use crate::net::nft::{apply_ruleset, collect_captured_dns_ips, delete_table_for_iface, NftConfig};
use crate::net::routing::{
    clamp_tunnel_mtu, inspect_table_routes, is_tun_interface, probe_gateway_route, set_iface_mtu,
    setup_routing_with_gateway, tailscale_is_present, teardown_routing, RoutingParams,
    TableRouteOwnership,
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
    configured_mtu: u16,
    effective_mtu: u16,
    local_ip: Ipv4Addr,
    last_local_lans: Vec<String>,
    last_captured_dns: Vec<Ipv4Addr>,
    last_tailscale_active: bool,
    last_routing_params: Option<RoutingParams>,
    resolved_configured: bool,
    torn_down: bool,
}

fn teardown_state_sync(params: &NetSetupParams, resolved_configured: bool) {
    // Tear down fail-closed: revert resolved -> detach/remove cgroup -> tear down routing
    // -> delete nftables table LAST so the kill-switch covers the entire teardown sequence.
    if resolved_configured {
        resolved::revert_link_dns(&params.iface);
    }
    if let Err(e) = cgroup::remove_cgroup(
        &params.cgroup,
        params.fallback_cgroup.as_deref(),
        params.fallback_uid,
    ) {
        warn!(
            "failed removing cgroup /sys/fs/cgroup/{}: {e:#}",
            params.cgroup
        );
    }
    teardown_routing(params.table_id, params.fwmark, &params.iface);
    delete_table_for_iface(&params.iface);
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

    fn record_effective_mtu(&mut self, mtu: u16) {
        self.effective_mtu = mtu;
        if let Some(ref mut rp) = self.last_routing_params {
            rp.mtu = mtu;
        }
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
        let iface_name = tun.name().to_string();
        let params_for_init = params.clone();
        let tunnel_mtu = tunnel.mtu;
        let tunnel_local_ip = tunnel.local_ip;

        // 1. Ensure cgroup v2 exists & compute initial MTU/tailscale state off the runtime worker.
        let (cgroup_ino, effective_mtu, tailscale_active) =
            tokio::task::spawn_blocking(move || {
                cgroup::ensure_cgroup(&params_for_init.cgroup)?;
                let ino = cgroup::cgroup_inode(&params_for_init.cgroup)?;
                let eff_mtu = Self::compute_effective_mtu(&params_for_init, tunnel_mtu);
                let ts = Self::compute_tailscale_active(&params_for_init, tunnel_local_ip);
                Ok::<_, anyhow::Error>((ino, eff_mtu, ts))
            })
            .await
            .context("network init task panicked")??;

        info!(
            "cgroup v2 ready at /sys/fs/cgroup/{} (ino={})",
            params.cgroup, cgroup_ino
        );

        if params.allow_ipv6 {
            warn!(
                "allow_ipv6=true: VPN tunnels currently carry IPv4 only; IPv6 traffic and IPv6 DNS will bypass the VPN"
            );
        }

        let mut guard = Self {
            params: params.clone(),
            dns_handle: None,
            dns_port: 0,
            cgroup_ino,
            configured_mtu: tunnel.mtu,
            effective_mtu,
            local_ip: tunnel.local_ip,
            last_local_lans: Vec::new(),
            last_captured_dns: Vec::new(),
            last_tailscale_active: tailscale_active,
            last_routing_params: None,
            resolved_configured: false,
            torn_down: false,
        };

        let effective_upstreams = effective_dns_upstreams(&tunnel.dns_servers);

        // 2. Configure TUN IP/MTU/rp_filter + src_valid_mark + policy routing table + ip rule
        let routing_params = RoutingParams {
            iface: iface_name.clone(),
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
        let rp_clone = routing_params.clone();
        let gw_ip = params.gateway_ip;
        let route_res =
            tokio::task::spawn_blocking(move || setup_routing_with_gateway(&rp_clone, gw_ip))
                .await
                .context("routing setup task panicked")?;
        if let Err(e) = route_res {
            guard.shutdown().await;
            return Err(e);
        }
        guard.last_routing_params = Some(routing_params);

        // 3. Start local DNS forwarder with VPN domains preloaded (zero unprotected window).
        let all_domains = tunnel.all_dns_domains();
        let tailscale_dns = if tailscale_active && params.route_all_host {
            Some(Ipv4Addr::new(100, 100, 100, 100))
        } else {
            None
        };
        let dns_cfg = DnsForwarderConfig {
            upstreams: effective_upstreams.clone(),
            dns_suffix: tunnel.dns_suffix.clone(),
            allow_ipv6: params.allow_ipv6,
            bind_to_iface: Some(iface_name.clone()),
            fwmark: Some(params.fwmark),
            fallback_on_nxdomain: params.dns_fallback_on_nxdomain,
            fallback_bypass_mark: Some(bypass_fwmark(params.fwmark)),
            tailscale_dns,
        };
        let dns_handle = match start_dns_forwarder_with_domains(dns_cfg, all_domains.clone()).await
        {
            Ok(h) => h,
            Err(e) => {
                guard.shutdown().await;
                return Err(e);
            }
        };
        guard.dns_port = dns_handle.port;
        guard.dns_handle = Some(dns_handle);

        // 4. Collect host DNS/LANs and apply atomic nftables ruleset.
        let dns_capture = params.dns_capture;
        let need_lans = params.route_all_host || !params.mapped_cidrs.is_empty();
        let iface_for_nft = iface_name.clone();
        let params_for_nft = params.clone();
        let dns_port = guard.dns_port;
        let nft_res = tokio::task::spawn_blocking(move || {
            let captured_dns = collect_captured_dns_ips(dns_capture, "/etc/resolv.conf");
            let local_lan_cidrs = if need_lans {
                routing::collect_local_lan_cidrs(&iface_for_nft)
            } else {
                Vec::new()
            };
            let nft_cfg = NftConfig {
                cgroup: params_for_nft.cgroup,
                iface: iface_for_nft,
                fwmark: params_for_nft.fwmark,
                dns_port,
                dns_capture: params_for_nft.dns_capture,
                captured_dns_ips: captured_dns.clone(),
                split_tunnel: params_for_nft.split_tunnel,
                route_all_host: params_for_nft.route_all_host,
                mapped_cidrs: params_for_nft.mapped_cidrs,
                local_lan_cidrs: local_lan_cidrs.clone(),
                local_ip: Some(tunnel_local_ip),
                gateway_ip: params_for_nft.gateway_ip,
                gateway_port: params_for_nft.gateway_port,
                gateway_is_udp: params_for_nft.gateway_is_udp,
                bypass_tailscale: tailscale_active,
                allow_ipv6: params_for_nft.allow_ipv6,
            };
            apply_ruleset(&nft_cfg)?;
            Ok::<_, anyhow::Error>((captured_dns, local_lan_cidrs))
        })
        .await
        .context("nftables setup task panicked")?;
        match nft_res {
            Ok((captured_dns, local_lan_cidrs)) => {
                guard.last_captured_dns = captured_dns;
                guard.last_local_lans = local_lan_cidrs;
            }
            Err(e) => {
                guard.shutdown().await;
                return Err(e);
            }
        }

        // 5. Best-effort systemd-resolved integration & nsswitch warning
        let resolved_domains = resolved::build_resolved_domains(
            params.route_all_host,
            params.split_tunnel,
            &all_domains,
            !params.mapped_cidrs.is_empty(),
        );
        let iface_for_res = iface_name;
        let dns_capture_res = params.dns_capture;
        let route_all_host = params.route_all_host;
        let split_tunnel = params.split_tunnel;
        let (resolved_ok, warn_nsswitch) = tokio::task::spawn_blocking(move || {
            if dns_capture_res != DnsCaptureMode::None && !resolved_domains.is_empty() {
                let default_route = route_all_host && !split_tunnel;
                let ok = resolved::configure_link_dns(
                    &iface_for_res,
                    &effective_upstreams,
                    &resolved_domains,
                    default_route,
                );
                (ok, false)
            } else {
                let warn_ns = !route_all_host
                    && dns_capture_res != DnsCaptureMode::None
                    && resolved::nsswitch_uses_systemd_resolve();
                (false, warn_ns)
            }
        })
        .await
        .context("systemd-resolved setup task panicked")?;
        guard.resolved_configured = resolved_ok;
        if warn_nsswitch {
            warn!(
                "/etc/nsswitch.conf routes host lookups through systemd-resolved (`resolve`), which bypasses per-app port-53 capture; enable Full-PC mode (`route_all_host = true`) or pass `--nofilesystem=/run/systemd/resolve` for Flatpak apps if corporate DNS leaks"
            );
        }

        Ok(guard)
    }

    /// Transactionally hot-updates TUN routing, DNS upstreams, and nftables during an
    /// automatic reconnect, staging candidate state and rolling back on partial failure.
    pub async fn update_tunnel(
        &mut self,
        tun: &TunDevice,
        tunnel: &TunnelConfig,
        gateway_ip: Option<IpAddr>,
    ) -> Result<()> {
        let iface_name = tun.name().to_string();
        let mut candidate_params = self.params.clone();
        candidate_params.gateway_ip = gateway_ip;
        let tunnel_mtu = tunnel.mtu;
        let tunnel_local_ip = tunnel.local_ip;

        // Stage cgroup + MTU + Tailscale + captured DNS + LAN CIDRs off the runtime thread.
        let stage_params = candidate_params.clone();
        let stage_iface = iface_name.clone();
        let (
            new_cgroup_ino,
            new_effective_mtu,
            new_tailscale_active,
            new_captured_dns,
            new_local_lans,
        ) = tokio::task::spawn_blocking(move || {
            cgroup::ensure_cgroup(&stage_params.cgroup)?;
            let ino = cgroup::cgroup_inode(&stage_params.cgroup)?;
            let eff_mtu = Self::compute_effective_mtu(&stage_params, tunnel_mtu);
            let ts = Self::compute_tailscale_active(&stage_params, tunnel_local_ip);
            let cap_dns = collect_captured_dns_ips(stage_params.dns_capture, "/etc/resolv.conf");
            let lans = if stage_params.route_all_host || !stage_params.mapped_cidrs.is_empty() {
                routing::collect_local_lan_cidrs(&stage_iface)
            } else {
                Vec::new()
            };
            Ok::<_, anyhow::Error>((ino, eff_mtu, ts, cap_dns, lans))
        })
        .await
        .context("update_tunnel staging task panicked")??;

        let effective_upstreams = effective_dns_upstreams(&tunnel.dns_servers);
        let new_routing_params = RoutingParams {
            iface: iface_name.clone(),
            local_ip: tunnel.local_ip,
            peer_ip: tunnel.peer_ip,
            mtu: new_effective_mtu,
            table_id: candidate_params.table_id,
            fwmark: candidate_params.fwmark,
            rule_prio: candidate_params.rule_prio,
            split_tunnel: candidate_params.split_tunnel,
            split_routes: tunnel.split_routes.clone(),
            extra_routes: candidate_params.extra_routes.clone(),
            mapped_cidrs: candidate_params.mapped_cidrs.clone(),
            dns_servers: effective_upstreams.clone(),
        };

        let prev_routing = self
            .last_routing_params
            .clone()
            .map(|rp| (rp, self.params.gateway_ip));
        apply_routing_with_rollback(
            new_routing_params.clone(),
            gateway_ip,
            prev_routing,
            setup_routing_with_gateway,
            setup_routing_with_gateway,
        )
        .await?;

        let prev_dns_state = if let Some(ref dns_handle) = self.dns_handle {
            let prev_cfg = (*dns_handle.current_config().await).clone();
            let prev_domains = dns_handle.current_vpn_domains().await.to_vec();
            Some((prev_cfg, prev_domains))
        } else {
            None
        };

        let all_domains = tunnel.all_dns_domains();
        let tailscale_dns = if new_tailscale_active && candidate_params.route_all_host {
            Some(Ipv4Addr::new(100, 100, 100, 100))
        } else {
            None
        };
        if let Some(ref dns_handle) = self.dns_handle {
            dns_handle
                .update_config_with_domains(
                    DnsForwarderConfig {
                        upstreams: effective_upstreams.clone(),
                        dns_suffix: tunnel.dns_suffix.clone(),
                        allow_ipv6: candidate_params.allow_ipv6,
                        bind_to_iface: Some(iface_name.clone()),
                        fwmark: Some(candidate_params.fwmark),
                        fallback_on_nxdomain: candidate_params.dns_fallback_on_nxdomain,
                        fallback_bypass_mark: Some(bypass_fwmark(candidate_params.fwmark)),
                        tailscale_dns,
                    },
                    all_domains.clone(),
                )
                .await;
        }

        let nft_cfg = NftConfig {
            cgroup: candidate_params.cgroup.clone(),
            iface: iface_name.clone(),
            fwmark: candidate_params.fwmark,
            dns_port: self.dns_port,
            dns_capture: candidate_params.dns_capture,
            captured_dns_ips: new_captured_dns.clone(),
            split_tunnel: candidate_params.split_tunnel,
            route_all_host: candidate_params.route_all_host,
            mapped_cidrs: candidate_params.mapped_cidrs.clone(),
            local_lan_cidrs: new_local_lans.clone(),
            local_ip: Some(tunnel.local_ip),
            gateway_ip: candidate_params.gateway_ip,
            gateway_port: candidate_params.gateway_port,
            gateway_is_udp: candidate_params.gateway_is_udp,
            bypass_tailscale: new_tailscale_active,
            allow_ipv6: candidate_params.allow_ipv6,
        };
        let nft_res = tokio::task::spawn_blocking(move || apply_ruleset(&nft_cfg))
            .await
            .context("update_tunnel nftables task panicked")?;
        if let Err(e) = nft_res {
            // Roll back DNS forwarder config and previous routing state on nftables failure.
            if let (Some(ref dns_handle), Some((prev_cfg, prev_domains))) =
                (&self.dns_handle, prev_dns_state)
            {
                dns_handle
                    .update_config_with_domains(prev_cfg, prev_domains)
                    .await;
            }
            if let Some(prev_rp) = self.last_routing_params.clone() {
                let prev_gw = self.params.gateway_ip;
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(rb_err) = setup_routing_with_gateway(&prev_rp, prev_gw) {
                        warn!("failed rolling back routing after nftables error: {rb_err:#}");
                    }
                })
                .await;
            }
            return Err(e);
        }

        let resolved_domains = resolved::build_resolved_domains(
            candidate_params.route_all_host,
            candidate_params.split_tunnel,
            &all_domains,
            !candidate_params.mapped_cidrs.is_empty(),
        );
        let prev_resolved = self.resolved_configured;
        let dns_cap = candidate_params.dns_capture;
        let route_all = candidate_params.route_all_host;
        let split = candidate_params.split_tunnel;
        let iface_res = iface_name;
        let new_resolved_configured = tokio::task::spawn_blocking(move || {
            if dns_cap != DnsCaptureMode::None && !resolved_domains.is_empty() {
                let default_route = route_all && !split;
                let ok = resolved::configure_link_dns(
                    &iface_res,
                    &effective_upstreams,
                    &resolved_domains,
                    default_route,
                );
                if !ok && prev_resolved {
                    // Revert prior link DNS so stale resolvectl config never leaks past teardown.
                    resolved::revert_link_dns(&iface_res);
                }
                ok
            } else {
                if prev_resolved {
                    resolved::revert_link_dns(&iface_res);
                }
                false
            }
        })
        .await
        .context("update_tunnel resolved task panicked")?;

        // Commit staged state only after all steps succeeded.
        self.params.gateway_ip = gateway_ip;
        self.local_ip = tunnel.local_ip;
        self.cgroup_ino = new_cgroup_ino;
        self.configured_mtu = tunnel.mtu;
        self.effective_mtu = new_effective_mtu;
        self.last_tailscale_active = new_tailscale_active;
        self.last_captured_dns = new_captured_dns;
        self.last_local_lans = new_local_lans;
        self.last_routing_params = Some(new_routing_params);
        self.resolved_configured = new_resolved_configured;

        if let Some(ref dns_handle) = self.dns_handle {
            dns_handle.set_tunnel_ready(true);
        }
        Ok(())
    }

    /// Refreshes dynamic host LAN/Docker CIDRs, `/etc/resolv.conf` captured DNS servers,
    /// Tailscale coexistence status, and (optionally) roaming WireGuard outer MTU clamping
    /// (allowing both shrink and restoration back up to `configured_mtu` on roam back).
    /// Returns `true` if rules or MTU changed.
    pub async fn refresh_host_env(&mut self, allow_mtu_adjust: bool) -> Result<bool> {
        let mut changed = false;
        let params_snap = self.params.clone();
        let configured_mtu = self.configured_mtu;
        let cur_effective_mtu = self.effective_mtu;
        let local_ip = self.local_ip;

        let (candidate_mtu, captured_dns, local_lan_cidrs, tailscale_active) =
            tokio::task::spawn_blocking(move || {
                let mtu = if allow_mtu_adjust {
                    Self::compute_effective_mtu(&params_snap, configured_mtu)
                } else {
                    cur_effective_mtu
                };
                let cap_dns = collect_captured_dns_ips(params_snap.dns_capture, "/etc/resolv.conf");
                let lans = if params_snap.route_all_host || !params_snap.mapped_cidrs.is_empty() {
                    routing::collect_local_lan_cidrs(&params_snap.iface)
                } else {
                    Vec::new()
                };
                let ts = Self::compute_tailscale_active(&params_snap, local_ip);
                (mtu, cap_dns, lans, ts)
            })
            .await
            .context("refresh_host_env probe task panicked")?;

        if allow_mtu_adjust && candidate_mtu != self.effective_mtu {
            let iface = self.params.iface.clone();
            let mtu_res = tokio::task::spawn_blocking(move || set_iface_mtu(&iface, candidate_mtu))
                .await
                .context("refresh_host_env MTU task panicked")?;
            if let Err(e) = mtu_res {
                warn!(
                    "failed adjusting {} MTU from {} to {candidate_mtu}: {e:#}",
                    self.params.iface, self.effective_mtu
                );
            } else {
                self.record_effective_mtu(candidate_mtu);
                changed = true;
            }
        }

        if captured_dns != self.last_captured_dns
            || local_lan_cidrs != self.last_local_lans
            || tailscale_active != self.last_tailscale_active
        {
            let prev_dns_cfg = if let Some(ref dns_handle) = self.dns_handle {
                if tailscale_active != self.last_tailscale_active && self.params.route_all_host {
                    let prev = (*dns_handle.current_config().await).clone();
                    let mut next = prev.clone();
                    next.tailscale_dns = if tailscale_active {
                        Some(Ipv4Addr::new(100, 100, 100, 100))
                    } else {
                        None
                    };
                    dns_handle.update_config(next).await;
                    Some(prev)
                } else {
                    None
                }
            } else {
                None
            };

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
            let nft_res = tokio::task::spawn_blocking(move || apply_ruleset(&nft_cfg))
                .await
                .context("refresh_host_env nftables task panicked")?;
            if let Err(e) = nft_res {
                if let (Some(ref dns_handle), Some(prev)) = (&self.dns_handle, prev_dns_cfg) {
                    dns_handle.update_config(prev).await;
                }
                return Err(e);
            }
            self.last_captured_dns = captured_dns;
            self.last_local_lans = local_lan_cidrs;
            self.last_tailscale_active = tailscale_active;
            changed = true;
        }

        Ok(changed)
    }

    /// Asynchronously tears down network isolation off the Tokio runtime threads,
    /// removing the nftables kill-switch LAST.
    pub async fn shutdown(mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;

        if let Some(h) = self.dns_handle.take() {
            h.set_tunnel_ready(false);
            h.shutdown();
        }
        let params = self.params.clone();
        let resolved_configured = self.resolved_configured;
        self.resolved_configured = false;

        let _ = tokio::task::spawn_blocking(move || {
            teardown_state_sync(&params, resolved_configured);
        })
        .await;
    }

    pub fn teardown(&mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;

        if let Some(h) = self.dns_handle.take() {
            h.set_tunnel_ready(false);
            h.shutdown();
        }
        let resolved_configured = self.resolved_configured;
        self.resolved_configured = false;
        teardown_state_sync(&self.params, resolved_configured);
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

/// Cleans up kernel network state (resolved, cgroup, ip rule/table, TUN, nftables last)
/// without removing a live daemon control socket.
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

    if is_tun_interface(iface) {
        resolved::revert_link_dns(iface);
    }
    cgroup::remove_cgroup(cgroup, None, fallback_uid)?;
    teardown_routing(table_id, fwmark, iface);
    delete_table_for_iface(iface);
    Ok(())
}

async fn apply_routing_with_rollback<FA, FR>(
    new_rp: RoutingParams,
    new_gw: Option<IpAddr>,
    prev_routing: Option<(RoutingParams, Option<IpAddr>)>,
    apply_fn: FA,
    rollback_fn: FR,
) -> Result<()>
where
    FA: FnOnce(&RoutingParams, Option<IpAddr>) -> Result<()> + Send + 'static,
    FR: FnOnce(&RoutingParams, Option<IpAddr>) -> Result<()> + Send + 'static,
{
    let res = tokio::task::spawn_blocking(move || apply_fn(&new_rp, new_gw))
        .await
        .context("update_tunnel routing task panicked")?;
    if let Err(e) = res {
        if let Some((prev_rp, prev_gw)) = prev_routing {
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(rb_err) = rollback_fn(&prev_rp, prev_gw) {
                    warn!("failed rolling back routing after update_tunnel error: {rb_err:#}");
                }
            })
            .await;
        }
        return Err(e);
    }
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

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    fn sample_routing_params(mtu: u16) -> RoutingParams {
        RoutingParams {
            iface: "rvpn0".into(),
            local_ip: Ipv4Addr::new(10, 99, 0, 2),
            peer_ip: Ipv4Addr::new(10, 99, 0, 1),
            mtu,
            table_id: 200,
            fwmark: 0x5650,
            rule_prio: 100,
            split_tunnel: false,
            split_routes: Vec::new(),
            extra_routes: Vec::new(),
            mapped_cidrs: Vec::new(),
            dns_servers: vec![Ipv4Addr::new(10, 99, 0, 53)],
        }
    }

    fn sample_setup_params() -> NetSetupParams {
        NetSetupParams {
            iface: "rvpn0".into(),
            cgroup: "rusty-vpnclient".into(),
            table_id: 200,
            fwmark: 0x5650,
            rule_prio: 100,
            dns_capture: DnsCaptureMode::Resolv,
            dns_fallback_on_nxdomain: false,
            bypass_tailscale: false,
            route_all_host: false,
            split_tunnel: false,
            extra_routes: Vec::new(),
            mapped_cidrs: Vec::new(),
            gateway_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
            gateway_port: 443,
            gateway_is_udp: false,
            allow_ipv6: false,
            fallback_cgroup: None,
            fallback_uid: 1000,
        }
    }

    #[test]
    fn test_is_in_cgnat_boundaries() {
        assert!(!is_in_cgnat(Ipv4Addr::new(100, 63, 255, 255)));
        assert!(is_in_cgnat(Ipv4Addr::new(100, 64, 0, 0)));
        assert!(is_in_cgnat(Ipv4Addr::new(100, 100, 100, 100)));
        assert!(is_in_cgnat(Ipv4Addr::new(100, 127, 255, 255)));
        assert!(!is_in_cgnat(Ipv4Addr::new(100, 128, 0, 0)));
        assert!(!is_in_cgnat(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[tokio::test]
    async fn test_record_effective_mtu_and_update_tunnel_routing_rollback() {
        let mut guard = NetGuard {
            params: sample_setup_params(),
            dns_handle: None,
            dns_port: 53531,
            cgroup_ino: 1,
            configured_mtu: 1420,
            effective_mtu: 1420,
            local_ip: Ipv4Addr::new(10, 99, 0, 2),
            last_local_lans: Vec::new(),
            last_captured_dns: Vec::new(),
            last_tailscale_active: false,
            last_routing_params: Some(sample_routing_params(1420)),
            resolved_configured: false,
            torn_down: true, // Prevent Drop from touching host network state.
        };

        guard.record_effective_mtu(1220);
        assert_eq!(guard.effective_mtu(), 1220);
        assert_eq!(guard.last_routing_params.as_ref().unwrap().mtu, 1220);

        let rolled_back = Arc::new(Mutex::new(None));
        let rb_cap = Arc::clone(&rolled_back);
        let prev = guard
            .last_routing_params
            .clone()
            .map(|rp| (rp, guard.params.gateway_ip));
        let next_gw = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
        let err = apply_routing_with_rollback(
            sample_routing_params(1380),
            next_gw,
            prev,
            |_, _| bail!("simulated rule add failure"),
            move |rp, gw| {
                *rb_cap.lock().unwrap() = Some((rp.mtu, gw));
                Ok(())
            },
        )
        .await;
        assert!(err.is_err());
        assert_eq!(
            *rolled_back.lock().unwrap(),
            Some((1220, guard.params.gateway_ip))
        );

        let rb_called = Arc::new(Mutex::new(false));
        let rb_flag = Arc::clone(&rb_called);
        let ok = apply_routing_with_rollback(
            sample_routing_params(1380),
            next_gw,
            guard
                .last_routing_params
                .clone()
                .map(|rp| (rp, guard.params.gateway_ip)),
            |_, _| Ok(()),
            move |_, _| {
                *rb_flag.lock().unwrap() = true;
                Ok(())
            },
        )
        .await;
        assert!(ok.is_ok());
        assert!(!*rb_called.lock().unwrap());
    }

    #[test]
    fn test_cleanup_stale_network_rejects_invalid_inputs() {
        assert!(cleanup_stale_network("../bad", "rusty-vpnclient", 200, 0x5650, 1000).is_err());
        assert!(cleanup_stale_network("rvpn0", "../bad", 200, 0x5650, 1000).is_err());
        assert!(cleanup_stale_network("rvpn0", "rusty-vpnclient", 0, 0x5650, 1000).is_err());
        assert!(cleanup_stale_network("rvpn0", "rusty-vpnclient", 200, 0, 1000).is_err());
    }
}
