use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
    DeleteUnicastIpAddressEntry, GetBestRoute2, GetIpInterfaceEntry, InitializeIpForwardEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, RouteProtocolNetMgmt, AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN,
    SOCKADDR_INET,
};

use crate::net::tun::TunDevice;
use crate::net::{plan_windows_vpn_routes, NetSetupParams, PlannedIpv4Route};
use crate::providers::TunnelConfig;

const IPV6_BLOCK_RULE_NAME: &str = "RustyVPNClient-BlockIPv6";

fn make_sockaddr_inet_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    }
}

fn configure_interface_mtu_and_metric(luid: NET_LUID_LH, mtu: u16) -> Result<()> {
    let mut row: MIB_IPINTERFACE_ROW = unsafe {
        let mut r = MIB_IPINTERFACE_ROW::default();
        InitializeIpInterfaceEntry(&mut r);
        r
    };
    row.Family = AF_INET;
    row.InterfaceLuid = luid;

    let rc = unsafe { GetIpInterfaceEntry(&mut row) };
    if rc != 0 {
        bail!(
            "GetIpInterfaceEntry failed with Win32 error {rc} ({})",
            std::io::Error::from_raw_os_error(rc as i32)
        );
    }

    row.NlMtu = mtu as u32;
    row.UseAutomaticMetric = 0;
    row.Metric = 5;
    row.SitePrefixLength = 0;

    let set_rc = unsafe { SetIpInterfaceEntry(&mut row) };
    if set_rc != 0 {
        bail!(
            "SetIpInterfaceEntry(MTU={mtu}, Metric=5) failed with Win32 error {set_rc} ({})",
            std::io::Error::from_raw_os_error(set_rc as i32)
        );
    }
    Ok(())
}

fn set_unicast_ipv4(luid: NET_LUID_LH, local_ip: Ipv4Addr) -> Result<MIB_UNICASTIPADDRESS_ROW> {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe {
        let mut r = MIB_UNICASTIPADDRESS_ROW::default();
        InitializeUnicastIpAddressEntry(&mut r);
        r
    };
    row.InterfaceLuid = luid;
    row.Address = make_sockaddr_inet_v4(local_ip);
    row.OnLinkPrefixLength = 32;
    row.DadState = IpDadStatePreferred;

    let rc = unsafe { CreateUnicastIpAddressEntry(&row) };
    if rc != 0 && rc != ERROR_ALREADY_EXISTS && rc != ERROR_OBJECT_ALREADY_EXISTS {
        bail!(
            "CreateUnicastIpAddressEntry({local_ip}/32) failed with Win32 error {rc} ({})",
            std::io::Error::from_raw_os_error(rc as i32)
        );
    }
    Ok(row)
}

fn build_forward_row(
    luid: NET_LUID_LH,
    dst: Ipv4Addr,
    prefix: u8,
    next_hop: Ipv4Addr,
    metric: u32,
) -> MIB_IPFORWARD_ROW2 {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe {
        let mut r = MIB_IPFORWARD_ROW2::default();
        InitializeIpForwardEntry(&mut r);
        r
    };
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = make_sockaddr_inet_v4(dst);
    row.DestinationPrefix.PrefixLength = prefix;
    row.NextHop = make_sockaddr_inet_v4(next_hop);
    row.Metric = metric;
    row.Protocol = RouteProtocolNetMgmt;
    row
}

fn add_route_row(row: &MIB_IPFORWARD_ROW2) -> Result<()> {
    let rc = unsafe { CreateIpForwardEntry2(row) };
    if rc != 0 && rc != ERROR_ALREADY_EXISTS && rc != ERROR_OBJECT_ALREADY_EXISTS {
        bail!(
            "CreateIpForwardEntry2 failed with Win32 error {rc} ({})",
            std::io::Error::from_raw_os_error(rc as i32)
        );
    }
    Ok(())
}

fn add_gateway_bypass_route(gw_ip: Ipv4Addr) -> Option<MIB_IPFORWARD_ROW2> {
    let dst = make_sockaddr_inet_v4(gw_ip);
    let mut best_route = MIB_IPFORWARD_ROW2::default();
    let mut best_src = SOCKADDR_INET::default();
    let rc = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &dst,
            0,
            &mut best_route,
            &mut best_src,
        )
    };
    if rc != 0 {
        warn!("GetBestRoute2 for gateway {gw_ip} returned Win32 error {rc}; skipping bypass route");
        return None;
    }

    let next_hop =
        unsafe { Ipv4Addr::from(best_route.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()) };
    let bypass = build_forward_row(best_route.InterfaceLuid, gw_ip, 32, next_hop, 1);
    match add_route_row(&bypass) {
        Ok(()) => {
            info!("added Windows gateway bypass route {gw_ip}/32 via {next_hop}");
            Some(bypass)
        }
        Err(e) => {
            warn!("failed installing gateway bypass route for {gw_ip}/32: {e:#}");
            None
        }
    }
}

fn apply_ipv6_block_rule(enable: bool) {
    // Delete any existing rule first so state stays idempotent
    let _ = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={IPV6_BLOCK_RULE_NAME}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    if enable {
        let out = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={IPV6_BLOCK_RULE_NAME}"),
                "dir=out",
                "action=block",
                "remoteip=::/0",
                "protocol=any",
                "enable=yes",
            ])
            .stdin(Stdio::null())
            .output();
        if let Ok(o) = out {
            if !o.status.success() {
                warn!(
                    "failed applying Windows IPv6 leak-block firewall rule: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                );
            }
        }
    }
}

fn flush_windows_dns() {
    let _ = Command::new("ipconfig")
        .arg("/flushdns")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub struct NetGuard {
    params: NetSetupParams,
    luid: NET_LUID_LH,
    unicast_row: Option<MIB_UNICASTIPADDRESS_ROW>,
    added_routes: Vec<MIB_IPFORWARD_ROW2>,
    ipv6_blocked: bool,
    pub dns_port: u16,
    torn_down: bool,
}

impl NetGuard {
    pub async fn setup(
        params: NetSetupParams,
        tun: &TunDevice,
        tunnel: &TunnelConfig,
    ) -> Result<Self> {
        let luid = NET_LUID_LH {
            Value: tun.luid_value(),
        };
        let mut guard = Self {
            params,
            luid,
            unicast_row: None,
            added_routes: Vec::new(),
            ipv6_blocked: false,
            dns_port: 53,
            torn_down: false,
        };

        if let Err(e) = guard.apply_tunnel(tun, tunnel) {
            guard.teardown();
            return Err(e);
        }
        Ok(guard)
    }

    fn apply_tunnel(&mut self, tun: &TunDevice, tunnel: &TunnelConfig) -> Result<()> {
        configure_interface_mtu_and_metric(self.luid, tunnel.mtu)?;
        let urow = set_unicast_ipv4(self.luid, tunnel.local_ip)?;
        self.unicast_row = Some(urow);

        let dns_ips: Vec<IpAddr> = tunnel.dns_servers.iter().copied().map(IpAddr::V4).collect();
        if !dns_ips.is_empty() {
            tun.adapter()
                .set_dns_servers(&dns_ips)
                .context("failed setting DNS servers on Wintun adapter")?;
        }

        if let Some(gw) = self.params.gateway_ip {
            if let Some(bypass) = add_gateway_bypass_route(gw) {
                self.added_routes.push(bypass);
            }
        }

        let (effective_full_pc, routes) = plan_windows_vpn_routes(
            self.params.route_all_host,
            self.params.split_tunnel,
            &self.params.mapped_cidrs,
            &tunnel.split_routes,
            &self.params.extra_routes,
            &tunnel.dns_servers,
        );

        for PlannedIpv4Route { network, prefix } in routes {
            let row = build_forward_row(self.luid, network, prefix, Ipv4Addr::UNSPECIFIED, 5);
            add_route_row(&row).with_context(|| {
                format!("failed installing Windows VPN route {network}/{prefix}")
            })?;
            self.added_routes.push(row);
        }

        if effective_full_pc && !self.params.allow_ipv6 {
            apply_ipv6_block_rule(true);
            self.ipv6_blocked = true;
        } else if self.ipv6_blocked {
            apply_ipv6_block_rule(false);
            self.ipv6_blocked = false;
        }

        flush_windows_dns();
        info!(
            "Windows Wintun routes configured on '{}' (ip={}, mtu={}, routes={}, full_pc={})",
            tun.name(),
            tunnel.local_ip,
            tunnel.mtu,
            self.added_routes.len(),
            effective_full_pc
        );
        Ok(())
    }

    pub async fn update_tunnel(
        &mut self,
        tun: &TunDevice,
        tunnel: &TunnelConfig,
        gateway_ip: Option<Ipv4Addr>,
    ) -> Result<()> {
        self.clear_routes_and_addr();
        self.params.gateway_ip = gateway_ip;
        self.apply_tunnel(tun, tunnel)
    }

    fn clear_routes_and_addr(&mut self) {
        if self.ipv6_blocked {
            apply_ipv6_block_rule(false);
            self.ipv6_blocked = false;
        }
        for row in self.added_routes.drain(..).rev() {
            let rc = unsafe { DeleteIpForwardEntry2(&row) };
            if rc != 0 && rc != ERROR_NOT_FOUND {
                warn!("DeleteIpForwardEntry2 returned Win32 error {rc}");
            }
        }
        if let Some(ref urow) = self.unicast_row.take() {
            let rc = unsafe { DeleteUnicastIpAddressEntry(urow) };
            if rc != 0 && rc != ERROR_NOT_FOUND {
                warn!("DeleteUnicastIpAddressEntry returned Win32 error {rc}");
            }
        }
    }

    pub fn teardown(&mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        self.clear_routes_and_addr();
        flush_windows_dns();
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
    _socket_path: &str,
    fallback_uid: u32,
) -> Result<()> {
    cleanup_stale_network(iface, cgroup, table_id, fwmark, fallback_uid)
}

pub fn cleanup_stale_network(
    _iface: &str,
    _cgroup: &str,
    _table_id: u32,
    _fwmark: u32,
    _fallback_uid: u32,
) -> Result<()> {
    apply_ipv6_block_rule(false);
    flush_windows_dns();
    Ok(())
}
