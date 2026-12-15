pub mod cgroup;
pub mod dns;
#[cfg(target_os = "linux")]
pub mod nft;
#[cfg(target_os = "linux")]
pub mod routing;
pub mod tun;
#[cfg(windows)]
pub mod windows_net;

use std::net::Ipv4Addr;

#[cfg(target_os = "linux")]
use anyhow::Result;
#[cfg(target_os = "linux")]
use tracing::info;

use crate::config::{canonicalize_mapped_cidrs, normalize_ipv4_cidr, DnsCaptureMode};
#[cfg(target_os = "linux")]
use crate::net::dns::{start_dns_forwarder, DnsForwarderConfig, DnsForwarderHandle};
#[cfg(target_os = "linux")]
use crate::net::nft::{apply_ruleset, collect_captured_dns_ips, delete_table, NftConfig};
#[cfg(target_os = "linux")]
use crate::net::routing::{setup_routing, teardown_routing, RoutingParams};
#[cfg(target_os = "linux")]
use crate::net::tun::TunDevice;
use crate::providers::SplitTunnelRoute;
#[cfg(target_os = "linux")]
use crate::providers::TunnelConfig;

#[derive(Debug, Clone)]
pub struct NetSetupParams {
    pub iface: String,
    pub cgroup: String,
    pub table_id: u32,
    pub fwmark: u32,
    pub rule_prio: u32,
    pub dns_capture: DnsCaptureMode,
    pub route_all_host: bool,
    pub split_tunnel: bool,
    pub extra_routes: Vec<String>,
    pub mapped_cidrs: Vec<String>,
    pub gateway_ip: Option<Ipv4Addr>,
    pub gateway_port: u16,
    pub gateway_is_udp: bool,
    pub allow_ipv6: bool,
    pub fallback_cgroup: Option<String>,
    pub fallback_uid: u32,
}

#[cfg(target_os = "linux")]
mod linux_guard {
    use super::*;

    pub struct NetGuard {
        params: NetSetupParams,
        dns_handle: Option<DnsForwarderHandle>,
        pub dns_port: u16,
        torn_down: bool,
    }

    impl NetGuard {
        /// Sets up all per-app network isolation resources in strict order:
        /// 1. cgroup v2 directory (must exist before nftables resolves its inode)
        /// 2. TUN device (already opened by caller so packet loop shares ownership)
        /// 3. Policy routing table & fwmark rule
        /// 4. Local DNS forwarder bound upstream via SO_BINDTODEVICE + SO_MARK
        /// 5. Atomic nftables `table inet rusty_vpnclient`
        pub async fn setup(
            params: NetSetupParams,
            tun: &TunDevice,
            tunnel: &TunnelConfig,
        ) -> Result<Self> {
            let mut guard = Self {
                params: params.clone(),
                dns_handle: None,
                dns_port: 0,
                torn_down: false,
            };

            // 1. Ensure cgroup v2 exists before loading nftables
            cgroup::ensure_cgroup(&params.cgroup)?;
            info!("cgroup v2 ready at /sys/fs/cgroup/{}", params.cgroup);

            // 2. Configure TUN IP/MTU/rp_filter + policy routing table + ip rule
            let routing_params = RoutingParams {
                iface: tun.name().to_string(),
                local_ip: tunnel.local_ip,
                peer_ip: tunnel.peer_ip,
                mtu: tunnel.mtu,
                table_id: params.table_id,
                fwmark: params.fwmark,
                rule_prio: params.rule_prio,
                split_tunnel: params.split_tunnel,
                split_routes: tunnel.split_routes.clone(),
                extra_routes: params.extra_routes.clone(),
                mapped_cidrs: params.mapped_cidrs.clone(),
                dns_servers: tunnel.dns_servers.clone(),
            };
            if let Err(e) = setup_routing(&routing_params) {
                guard.teardown();
                return Err(e);
            }

            // 3. Start local DNS forwarder
            let dns_cfg = DnsForwarderConfig {
                upstreams: tunnel.dns_servers.clone(),
                dns_suffix: tunnel.dns_suffix.clone(),
                allow_ipv6: params.allow_ipv6,
                bind_to_iface: Some(tun.name().to_string()),
                fwmark: Some(params.fwmark),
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
            let local_lan_cidrs = if params.route_all_host {
                routing::collect_local_lan_cidrs(tun.name())
            } else {
                Vec::new()
            };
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
                gateway_ip: params.gateway_ip,
                gateway_port: params.gateway_port,
                gateway_is_udp: params.gateway_is_udp,
                allow_ipv6: params.allow_ipv6,
            };
            if let Err(e) = apply_ruleset(&nft_cfg) {
                guard.teardown();
                return Err(e);
            }

            Ok(guard)
        }

        /// Hot-updates TUN routing, DNS upstreams, and nftables during an automatic reconnect
        /// without tearing down the cgroup or fail-closed kill-switch.
        pub async fn update_tunnel(
            &mut self,
            tun: &TunDevice,
            tunnel: &TunnelConfig,
            gateway_ip: Option<Ipv4Addr>,
        ) -> Result<()> {
            self.params.gateway_ip = gateway_ip;
            let routing_params = RoutingParams {
                iface: tun.name().to_string(),
                local_ip: tunnel.local_ip,
                peer_ip: tunnel.peer_ip,
                mtu: tunnel.mtu,
                table_id: self.params.table_id,
                fwmark: self.params.fwmark,
                rule_prio: self.params.rule_prio,
                split_tunnel: self.params.split_tunnel,
                split_routes: tunnel.split_routes.clone(),
                extra_routes: self.params.extra_routes.clone(),
                mapped_cidrs: self.params.mapped_cidrs.clone(),
                dns_servers: tunnel.dns_servers.clone(),
            };
            setup_routing(&routing_params)?;

            if let Some(ref dns_handle) = self.dns_handle {
                dns_handle
                    .update_config(DnsForwarderConfig {
                        upstreams: tunnel.dns_servers.clone(),
                        dns_suffix: tunnel.dns_suffix.clone(),
                        allow_ipv6: self.params.allow_ipv6,
                        bind_to_iface: Some(tun.name().to_string()),
                        fwmark: Some(self.params.fwmark),
                    })
                    .await;
            }

            let captured_dns =
                collect_captured_dns_ips(self.params.dns_capture, "/etc/resolv.conf");
            let local_lan_cidrs = if self.params.route_all_host {
                routing::collect_local_lan_cidrs(tun.name())
            } else {
                Vec::new()
            };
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
                gateway_ip: self.params.gateway_ip,
                gateway_port: self.params.gateway_port,
                gateway_is_udp: self.params.gateway_is_udp,
                allow_ipv6: self.params.allow_ipv6,
            };
            apply_ruleset(&nft_cfg)?;
            Ok(())
        }

        pub fn teardown(&mut self) {
            if self.torn_down {
                return;
            }
            self.torn_down = true;

            delete_table();
            if let Some(h) = self.dns_handle.take() {
                h.shutdown();
            }
            teardown_routing(self.params.table_id, self.params.fwmark, &self.params.iface);
            let _ = cgroup::remove_cgroup(
                &self.params.cgroup,
                self.params.fallback_cgroup.as_deref(),
                self.params.fallback_uid,
            );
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
        delete_table();
        teardown_routing(table_id, fwmark, iface);
        cgroup::remove_cgroup(cgroup, None, fallback_uid)?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux_guard::{cleanup_stale, cleanup_stale_network, NetGuard};

#[cfg(windows)]
pub use windows_net::{cleanup_stale, cleanup_stale_network, NetGuard};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedIpv4Route {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

fn parse_cidr_to_planned(raw: &str) -> Option<PlannedIpv4Route> {
    let norm = normalize_ipv4_cidr(raw).ok()?;
    let (ip_s, pfx_s) = norm.split_once('/')?;
    let network = ip_s.parse::<Ipv4Addr>().ok()?;
    let prefix = pfx_s.parse::<u8>().ok()?;
    Some(PlannedIpv4Route { network, prefix })
}

/// Computes the Windows IPv4 routes to install on Wintun for Full PC or Mapped Subnets / Split Tunnel.
/// Returns `(effective_full_pc, routes)`.
pub fn plan_windows_vpn_routes(
    route_all_host: bool,
    split_tunnel: bool,
    mapped_cidrs: &[String],
    split_routes: &[SplitTunnelRoute],
    extra_routes: &[String],
    dns_servers: &[Ipv4Addr],
) -> (bool, Vec<PlannedIpv4Route>) {
    let canonical_mapped = canonicalize_mapped_cidrs(mapped_cidrs).unwrap_or_default();
    let canonical_extra = canonicalize_mapped_cidrs(extra_routes).unwrap_or_default();
    let effective_full_pc = route_all_host
        || (!split_tunnel
            && canonical_mapped.is_empty()
            && split_routes.is_empty()
            && canonical_extra.is_empty());

    let mut routes: Vec<PlannedIpv4Route> = Vec::new();
    let mut push_unique = |r: PlannedIpv4Route| {
        if !routes.contains(&r) {
            routes.push(r);
        }
    };

    if effective_full_pc {
        push_unique(PlannedIpv4Route {
            network: Ipv4Addr::new(0, 0, 0, 0),
            prefix: 1,
        });
        push_unique(PlannedIpv4Route {
            network: Ipv4Addr::new(128, 0, 0, 0),
            prefix: 1,
        });
    } else {
        for cidr in &canonical_mapped {
            if let Some(r) = parse_cidr_to_planned(cidr) {
                push_unique(r);
            }
        }
        if split_tunnel {
            for sr in split_routes {
                if sr.prefix > 0 {
                    push_unique(PlannedIpv4Route {
                        network: sr.network,
                        prefix: sr.prefix,
                    });
                }
            }
            for cidr in &canonical_extra {
                if let Some(r) = parse_cidr_to_planned(cidr) {
                    push_unique(r);
                }
            }
        }
    }

    for &dns in dns_servers {
        if !dns.is_unspecified() && !dns.is_loopback() {
            push_unique(PlannedIpv4Route {
                network: dns,
                prefix: 32,
            });
        }
    }

    (effective_full_pc, routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plan_windows_vpn_routes_full_pc_and_mapped_subnets() {
        let dns = vec![Ipv4Addr::new(10, 10, 1, 41)];

        // 1. Default full-PC route (0.0.0.0/1 + 128.0.0.0/1 + /32 DNS)
        let (full, r1) = plan_windows_vpn_routes(true, false, &[], &[], &[], &dns);
        assert!(full);
        assert_eq!(
            r1,
            vec![
                PlannedIpv4Route {
                    network: Ipv4Addr::new(0, 0, 0, 0),
                    prefix: 1
                },
                PlannedIpv4Route {
                    network: Ipv4Addr::new(128, 0, 0, 0),
                    prefix: 1
                },
                PlannedIpv4Route {
                    network: Ipv4Addr::new(10, 10, 1, 41),
                    prefix: 32
                },
            ]
        );

        // 2. Mapped subnets without Full PC -> only mapped CIDRs + DNS
        let mapped = vec!["10.10.0.0/16".to_string(), "192.168.50.10".to_string()];
        let (full2, r2) = plan_windows_vpn_routes(false, false, &mapped, &[], &[], &dns);
        assert!(!full2);
        assert_eq!(
            r2,
            vec![
                PlannedIpv4Route {
                    network: Ipv4Addr::new(10, 10, 0, 0),
                    prefix: 16
                },
                PlannedIpv4Route {
                    network: Ipv4Addr::new(192, 168, 50, 10),
                    prefix: 32
                },
                PlannedIpv4Route {
                    network: Ipv4Addr::new(10, 10, 1, 41),
                    prefix: 32
                },
            ]
        );

        // 3. Split tunnel + extra route + mapped CIDR
        let split = vec![SplitTunnelRoute {
            network: Ipv4Addr::new(172, 16, 0, 0),
            prefix: 12,
        }];
        let extra = vec!["10.200.0.0/24".to_string()];
        let (full3, r3) = plan_windows_vpn_routes(false, true, &mapped, &split, &extra, &dns);
        assert!(!full3);
        assert_eq!(r3.len(), 5);
    }
}
