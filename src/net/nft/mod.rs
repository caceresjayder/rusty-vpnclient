mod policy;
mod render;

pub use policy::{
    collect_captured_dns_ips, nft_ct_zone, nft_table_name, NftConfig, NFT_TABLE_NAME,
};
pub(crate) use render::run_command_with_stdin;
pub use render::{
    apply_ruleset, delete_table, delete_table_for_iface, nft_table_exists_for_iface,
    render_ruleset, render_ruleset_with_options,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};

    use crate::config::DnsCaptureMode;

    use super::render::is_ct_zone_unsupported_error;
    use super::*;

    fn base_cfg() -> NftConfig {
        NftConfig {
            cgroup: "rusty-vpnclient".into(),
            iface: "rvpn0".into(),
            fwmark: 0x5650,
            dns_port: 53531,
            dns_capture: DnsCaptureMode::Resolv,
            captured_dns_ips: vec![Ipv4Addr::new(127, 0, 0, 53), Ipv4Addr::new(127, 0, 0, 54)],
            split_tunnel: false,
            route_all_host: false,
            mapped_cidrs: vec![],
            local_lan_cidrs: vec![],
            local_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
            gateway_ip: None,
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: false,
            allow_ipv6: false,
        }
    }

    #[test]
    fn test_table_name_and_ct_zone_collision_resistance() {
        assert_eq!(nft_table_name("rvpn0"), NFT_TABLE_NAME);
        assert_ne!(nft_table_name("vpn-1"), nft_table_name("vpn_1"));

        let c1 = NftConfig {
            iface: "vpn-1".into(),
            fwmark: 0x10050,
            ..base_cfg()
        };
        let c2 = NftConfig {
            iface: "vpn_1".into(),
            fwmark: 0x20050,
            ..base_cfg()
        };
        assert_ne!(nft_ct_zone(&c1), 0);
        assert_ne!(nft_ct_zone(&c2), 0);
        assert_ne!(nft_ct_zone(&c1), nft_ct_zone(&c2));
    }

    #[test]
    fn test_render_full_tunnel_resolv_ruleset() {
        let cfg = base_cfg();
        let s = render_ruleset(&cfg).unwrap();
        assert!(s.contains("delete table inet rusty_vpnclient"));
        assert!(s.contains("socket cgroupv2 level 1 \"rusty-vpnclient\" ip daddr { 127.0.0.53, 127.0.0.54 } udp dport 53 dnat ip to 127.0.0.1:53531"));
        assert!(
            s.contains("meta nfproto ipv6 ip6 daddr != ::1 reject with icmpv6 admin-prohibited")
        );
        assert!(!s.contains("reject with icmp host-unreachable"));
        assert!(
            s.contains("meta mark & 0x0000ffff == 0x5650 oifname != { \"lo\", \"rvpn0\" } drop")
        );
        assert!(s.contains("ct mark & 0x0000ffff == 0x5650 oifname != { \"lo\", \"rvpn0\" } drop"));
        assert!(s.contains("meta nfproto ipv4 ct mark & 0x0000ffff == 0x5650 meta mark set meta mark & 0xffff0000 | 0x5650 return"));
        assert!(s.contains("meta nfproto ipv4 oifname \"rvpn0\" ip saddr != 10.200.0.2 masquerade"));
        assert!(s.contains("tcp option maxseg size set rt mtu"));

        // Local DNS forwarder port 53531 is restricted to the VPN cgroup.
        let filter_sec = s.split("chain output_filter").nth(1).unwrap();
        let allow_cg = filter_sec
            .find("socket cgroupv2 level 1 \"rusty-vpnclient\" ip daddr 127.0.0.1 udp dport 53531 accept")
            .unwrap();
        let reject_other_udp = filter_sec
            .find("ip daddr 127.0.0.1 udp dport 53531 reject")
            .unwrap();
        let reject_other_tcp = filter_sec
            .find("ip daddr 127.0.0.1 tcp dport 53531 reject with tcp reset")
            .unwrap();
        let lo_pos = filter_sec.find("oifname \"lo\" accept").unwrap();
        assert!(allow_cg < reject_other_udp);
        assert!(reject_other_udp < lo_pos);
        assert!(reject_other_tcp < lo_pos);
        assert!(!filter_sec.contains("ct status dnat ip daddr 127.0.0.1"));

        // invalid/untracked packets dropped outside loopback/bypass.
        assert!(filter_sec.contains(
            "socket cgroupv2 level 1 \"rusty-vpnclient\" ct state invalid,untracked drop"
        ));
    }

    #[test]
    fn test_render_split_tunnel_all_dns_allow_ipv6() {
        let cfg = NftConfig {
            cgroup: "workvpn".into(),
            iface: "vpn1".into(),
            fwmark: 0x5651,
            dns_port: 40053,
            dns_capture: DnsCaptureMode::All,
            captured_dns_ips: vec![],
            split_tunnel: true,
            route_all_host: false,
            mapped_cidrs: vec![],
            local_lan_cidrs: vec![],
            local_ip: None,
            gateway_ip: None,
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: false,
            allow_ipv6: true,
        };
        let s = render_ruleset(&cfg).unwrap();
        assert!(s.contains(&format!("table inet {}", nft_table_name("vpn1"))));
        assert!(s.contains("table inet rusty_vpnclient_vpn1_"));
        assert!(s.contains("meta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.1:40053"));
        assert!(!s.contains("icmpv6 admin-prohibited"));
        assert!(!s.contains("postrouting_filter"));
    }

    #[test]
    fn test_render_dns_none() {
        let cfg = NftConfig {
            dns_port: 53000,
            dns_capture: DnsCaptureMode::None,
            captured_dns_ips: vec![],
            local_ip: None,
            ..base_cfg()
        };
        let s = render_ruleset(&cfg).unwrap();
        assert!(!s.contains("dnat ip to"));
    }

    #[test]
    fn test_render_mapped_cidrs_ruleset_no_meta_mark_zero_and_bypass_gateway() {
        let cfg = NftConfig {
            dns_port: 53000,
            captured_dns_ips: vec![],
            mapped_cidrs: vec!["10.10.1.0/16".into(), "10.10.1.100".into()],
            local_ip: None,
            gateway_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100))),
            ..base_cfg()
        };
        let s = render_ruleset(&cfg).unwrap();
        let route_sec = s.split("chain output_route").nth(1).unwrap();
        let bypass_pos = route_sec
            .find(
                "meta mark & 0x0000ffff == 0x5651 ct mark set ct mark & 0xffff0000 | 0x5651 return",
            )
            .unwrap();
        let lo_pos = route_sec.find("ip daddr 127.0.0.0/8 return").unwrap();
        let cidr_rule = "meta nfproto ipv4 ct state new ip daddr 10.10.0.0/16 meta mark set meta mark & 0xffff0000 | 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return";
        let host_rule = "meta nfproto ipv4 ct state new ip daddr 10.10.1.100/32 meta mark set meta mark & 0xffff0000 | 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return";

        let cidr_pos = route_sec.find(cidr_rule).unwrap();
        let host_pos = route_sec.find(host_rule).unwrap();
        assert!(bypass_pos < lo_pos);
        assert!(lo_pos < cidr_pos);
        assert!(cidr_pos < host_pos);
        assert!(!s.contains("ip daddr 198.51.100.100 tcp dport 443"));
        assert!(!s.contains("meta mark 0"));

        let mut bad_cfg = cfg;
        bad_cfg.mapped_cidrs = vec!["0.0.0.0/0".into()];
        assert!(render_ruleset(&bad_cfg).is_err());
    }

    #[test]
    fn test_render_route_all_host_ruleset_hardened() {
        let cfg = NftConfig {
            dns_capture: DnsCaptureMode::All,
            captured_dns_ips: vec![],
            route_all_host: true,
            mapped_cidrs: vec!["10.10.0.0/16".into()],
            local_lan_cidrs: vec!["192.168.50.0/24".into()],
            local_ip: Some(Ipv4Addr::new(10, 99, 0, 20)),
            gateway_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100))),
            bypass_tailscale: true,
            ..base_cfg()
        };
        let s = render_ruleset(&cfg).unwrap();

        let bypass_pos = s
            .find(
                "meta mark & 0x0000ffff == 0x5651 ct mark set ct mark & 0xffff0000 | 0x5651 return",
            )
            .unwrap();
        let dns_mark_pos = s
            .find("meta nfproto ipv4 meta mark & 0x0000ffff == 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return")
            .unwrap();
        let dns_skip_pos = s.find("meta nfproto ipv4 udp dport 53 return").unwrap();
        let lan_pos = s.find("ip daddr 192.168.50.0/24 return").unwrap();
        let ts_pos = s.find("ip daddr 100.64.0.0/10 return").unwrap();
        let catchall_pos = s
            .find("meta nfproto ipv4 ct state new meta mark set meta mark & 0xffff0000 | 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return")
            .unwrap();

        assert!(bypass_pos < dns_mark_pos);
        assert!(dns_mark_pos < dns_skip_pos);
        assert!(dns_skip_pos < lan_pos);
        assert!(lan_pos < ts_pos);
        assert!(ts_pos < catchall_pos);

        // No blanket meta mark != 0 bypass and no meta mark 0 carveout anywhere.
        assert!(!s.contains("meta mark != 0"));
        assert!(!s.contains("meta mark 0"));

        // No unconditional 100.100.100.100:53 bypass; routed via local forwarder instead.
        let route_section = s.split("chain output_route").nth(1).unwrap();
        let nat_section = s.split("chain output_nat").nth(1).unwrap();
        assert!(!route_section.contains("ip daddr 100.100.100.100 udp dport 53 return"));
        assert!(!nat_section.contains("ip daddr 100.100.100.100 udp dport 53 return"));

        let nat_mark_pos = nat_section
            .find("meta mark & 0x0000ffff == 0x5650 return")
            .unwrap();
        let nat_dnat_pos = nat_section
            .find("meta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.1:53531")
            .unwrap();
        assert!(nat_mark_pos < nat_dnat_pos);

        // Tailscale mark accepted unconditionally at the top of output_filter (IPv4 & IPv6);
        // no shadowed duplicate IPv6 mark rule is emitted.
        let filter_sec = s.split("chain output_filter").nth(1).unwrap();
        let filter_bypass_pos = filter_sec
            .find("        meta mark & 0x0000ffff == 0x5651 accept\n")
            .unwrap();
        let filter_ts_pos = filter_sec
            .find("        meta mark & 0x00ff0000 == 0x00080000 accept\n")
            .unwrap();
        let filter_invalid_pos = filter_sec
            .find("        ct state invalid,untracked drop\n")
            .unwrap();
        let filter_v6_reject_pos = filter_sec
            .find("        meta nfproto ipv6 reject with icmpv6 admin-prohibited\n")
            .unwrap();
        assert!(filter_bypass_pos < filter_invalid_pos);
        assert!(filter_ts_pos < filter_invalid_pos);
        assert!(filter_invalid_pos < filter_v6_reject_pos);
        assert!(
            !filter_sec.contains("meta nfproto ipv6 meta mark & 0x00ff0000 == 0x00080000 accept")
        );
        assert!(filter_sec.contains("ip6 daddr fd7a:115c:a1e0::/48 accept"));

        // Full-PC output_filter allows DNATed DNS and VPN cgroup, rejects direct un-DNATed local access,
        // drops invalid/untracked packets, and omits shadowed gateway IP:port rules.
        assert!(filter_sec.contains("ct status dnat ip daddr 127.0.0.1 udp dport 53531 accept"));
        assert!(filter_sec.contains("ip daddr 127.0.0.1 udp dport 53531 reject"));
        assert!(!s.contains("ip daddr 198.51.100.100 tcp dport 443"));

        let post_sec = s.split("chain postrouting_filter").nth(1).unwrap();
        assert!(
            post_sec.contains("oifname != { \"lo\", \"rvpn0\" } ct state invalid,untracked drop")
        );

        // When bypass_tailscale == false, no Tailscale mark bypass is emitted.
        let no_ts_cfg = NftConfig {
            bypass_tailscale: false,
            ..cfg.clone()
        };
        let no_ts_s = render_ruleset(&no_ts_cfg).unwrap();
        assert!(!no_ts_s.contains("0x00080000"));
        assert!(!no_ts_s.contains("meta mark != 0"));

        // Resolv mode with bypass_tailscale adds 100.100.100.100 to captured DNS set.
        let resolv_ts_cfg = NftConfig {
            dns_capture: DnsCaptureMode::Resolv,
            captured_dns_ips: vec![Ipv4Addr::new(127, 0, 0, 53)],
            ..cfg.clone()
        };
        let resolv_ts_s = render_ruleset(&resolv_ts_cfg).unwrap();
        assert!(resolv_ts_s.contains("ip daddr { 127.0.0.53, 100.100.100.100 } udp dport 53 dnat"));

        // UDP gateway (WireGuard) relies on top-level bypass_fwmark rules (no shadowed IP:port duplicates).
        let wg_cfg = NftConfig {
            gateway_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
            gateway_port: 51820,
            gateway_is_udp: true,
            ..cfg
        };
        let wg_s = render_ruleset(&wg_cfg).unwrap();
        assert!(wg_s.contains(
            "meta mark & 0x0000ffff == 0x5651 ct mark set ct mark & 0xffff0000 | 0x5651 return"
        ));
        assert!(wg_s.contains("        meta mark & 0x0000ffff == 0x5651 accept\n"));
        assert!(!wg_s.contains("ip daddr 198.51.100.10 udp dport 51820"));
    }

    #[test]
    fn test_render_uses_numeric_chain_priorities_for_older_nftables() {
        let cfg = NftConfig {
            captured_dns_ips: vec![Ipv4Addr::new(127, 0, 0, 53)],
            local_ip: None,
            ..base_cfg()
        };
        let s = render_ruleset(&cfg).unwrap();
        assert!(s.contains("type filter hook output priority -300; policy accept;"));
        assert!(s.contains("type filter hook prerouting priority -300; policy accept;"));
        assert!(s.contains("type route hook output priority -150; policy accept;"));
        assert!(s.contains("type nat hook output priority -105; policy accept;"));
        assert!(s.contains("type filter hook output priority 0; policy accept;"));
        assert!(s.contains("type filter hook postrouting priority -150; policy accept;"));
        assert!(s.contains("type filter hook postrouting priority 0; policy accept;"));
        assert!(s.contains("type nat hook postrouting priority 100; policy accept;"));
        assert!(s.contains("type filter hook prerouting priority -150; policy accept;"));

        for forbidden in [
            "priority raw",
            "priority dstnat",
            "priority srcnat",
            "priority mangle",
            "priority filter",
        ] {
            assert!(
                !s.contains(forbidden),
                "unexpected symbolic priority `{forbidden}` in ruleset:\n{s}"
            );
        }
    }

    #[test]
    fn test_collect_captured_dns_ips_requires_whitespace_after_nameserver() {
        let dir = std::env::temp_dir().join(format!("rvpn-resolv-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("resolv.conf");
        fs::write(
            &path,
            "nameserver1.2.3.4\n# nameserver 9.9.9.9\nnameserver\t192.168.1.1 # home\nnameserver 10.10.0.2\n",
        )
        .unwrap();
        let ips = collect_captured_dns_ips(DnsCaptureMode::Resolv, path.to_str().unwrap());
        let _ = fs::remove_dir_all(&dir);
        assert!(ips.contains(&Ipv4Addr::new(127, 0, 0, 53)));
        assert!(ips.contains(&Ipv4Addr::new(127, 0, 0, 54)));
        assert!(ips.contains(&Ipv4Addr::new(192, 168, 1, 1)));
        assert!(ips.contains(&Ipv4Addr::new(10, 10, 0, 2)));
        assert!(!ips.contains(&Ipv4Addr::new(1, 2, 3, 4)));
        assert!(!ips.contains(&Ipv4Addr::new(9, 9, 9, 9)));
    }

    #[test]
    fn test_ct_zone_unconditional_nat_oifname_and_ipv6_dot_blocking() {
        let cfg = NftConfig {
            captured_dns_ips: vec![Ipv4Addr::new(127, 0, 0, 53)],
            local_ip: None,
            ..base_cfg()
        };
        let zone = nft_ct_zone(&cfg);
        let per_app = render_ruleset(&cfg).unwrap();
        assert!(per_app.contains("chain output_raw"));
        assert!(per_app.contains("chain prerouting_raw"));
        assert!(per_app.contains(&format!("ct zone set {zone}")));
        assert!(per_app.contains(&format!(
            "ip saddr 127.0.0.1 udp sport 53531 ct zone set {zone}"
        )));
        assert!(per_app.contains(&format!(
            "iifname \"lo\" ip daddr 127.0.0.1 udp dport 53531 ct zone set {zone}"
        )));

        let nat_sec = per_app.split("chain output_nat").nth(1).unwrap();
        assert!(nat_sec.contains("meta mark & 0x0000ffff == 0x5650 return"));
        assert!(nat_sec.contains("meta mark & 0x0000ffff == 0x5651 return"));

        let route_sec = per_app.split("chain output_route").nth(1).unwrap();
        let oif_pos = route_sec
            .find("meta nfproto ipv4 oifname \"rvpn0\" meta mark set meta mark & 0xffff0000 | 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return")
            .unwrap();
        let dns_ret_pos = route_sec.find("udp dport 53 return").unwrap();
        assert!(oif_pos < dns_ret_pos);
        assert!(route_sec.contains("ct state new socket cgroupv2 level 1 \"rusty-vpnclient\""));

        let filter_sec = per_app.split("chain output_filter").nth(1).unwrap();
        let mark_accept_pos = filter_sec
            .find("meta mark & 0x0000ffff == 0x5650 accept")
            .unwrap();
        let ipv6_dns_pos = filter_sec
            .find(
                "socket cgroupv2 level 1 \"rusty-vpnclient\" meta nfproto ipv6 udp dport 53 reject",
            )
            .unwrap();
        let dot_pos = filter_sec
            .find("socket cgroupv2 level 1 \"rusty-vpnclient\" tcp dport 853 reject with tcp reset")
            .unwrap();
        let lo_accept_pos = filter_sec.find("oifname \"lo\" accept").unwrap();
        assert!(mark_accept_pos < ipv6_dns_pos);
        assert!(ipv6_dns_pos < dot_pos);
        assert!(dot_pos < lo_accept_pos);
        assert!(filter_sec.contains("ct state established,related ct mark & 0x0000ffff != 0x5650 meta l4proto tcp reject with tcp reset"));

        let host_cfg = NftConfig {
            route_all_host: true,
            ..cfg.clone()
        };
        let host_s = render_ruleset(&host_cfg).unwrap();
        assert!(!host_s.contains("chain output_raw"));
        assert!(!host_s.contains("chain prerouting_raw"));
        let host_filter = host_s.split("chain output_filter").nth(1).unwrap();
        let h_v6_dns = host_filter
            .find("meta nfproto ipv6 udp dport 53 reject")
            .unwrap();
        let h_dot = host_filter.find("udp dport 853 reject").unwrap();
        let h_lo = host_filter.find("oifname \"lo\" accept").unwrap();
        let h_v6_lo = host_filter.find("ip6 daddr ::1 accept").unwrap();
        let h_v6_ll = host_filter.find("ip6 daddr fe80::/10 accept").unwrap();
        assert!(h_v6_dns < h_lo && h_dot < h_lo && h_lo < h_v6_lo && h_v6_lo < h_v6_ll);

        let none_cfg = NftConfig {
            dns_capture: DnsCaptureMode::None,
            ..cfg.clone()
        };
        let none_s = render_ruleset(&none_cfg).unwrap();
        assert!(!none_s.contains("chain output_raw"));
        assert!(!none_s.contains("dport 853"));

        let no_zone_s = render_ruleset_with_options(&cfg, false).unwrap();
        assert!(!no_zone_s.contains("chain output_raw"));
    }

    #[test]
    fn test_mapped_cidrs_ordering_split_killswitch_and_ipv6_gateway() {
        let cfg = NftConfig {
            captured_dns_ips: vec![],
            split_tunnel: true,
            mapped_cidrs: vec!["192.168.0.0/16".into(), "192.168.50.50/32".into()],
            local_lan_cidrs: vec!["192.168.50.0/24".into()],
            local_ip: Some(Ipv4Addr::new(10, 200, 0, 5)),
            ..base_cfg()
        };
        let s = render_ruleset(&cfg).unwrap();
        let route_sec = s.split("chain output_route").nth(1).unwrap();
        let dhcp_pos = route_sec.find("udp sport 68 udp dport 67 return").unwrap();
        let host_pos = route_sec.find("ip daddr 192.168.50.50/32").unwrap();
        let lan_pos = route_sec.find("ip daddr 192.168.50.0/24 return").unwrap();
        let wide_pos = route_sec.find("ip daddr 192.168.0.0/16").unwrap();
        assert!(dhcp_pos < host_pos && host_pos < lan_pos && lan_pos < wide_pos);

        assert!(s.contains("chain postrouting_filter"));
        assert!(s.contains("ip daddr { 192.168.0.0/16, 192.168.50.50/32 }"));
        assert!(s.contains(
            "ip daddr { 192.168.0.0/16, 192.168.50.50/32 } oifname != { \"lo\", \"rvpn0\" } ct state invalid,untracked drop"
        ));

        let v6_cfg = NftConfig {
            route_all_host: true,
            split_tunnel: false,
            gateway_ip: Some("2001:db8::1".parse().unwrap()),
            gateway_port: 51820,
            gateway_is_udp: true,
            ..cfg
        };
        let v6_s = render_ruleset(&v6_cfg).unwrap();
        let v6_filter = v6_s.split("chain output_filter").nth(1).unwrap();
        let v6_bypass = v6_filter
            .find("        meta mark & 0x0000ffff == 0x5651 accept\n")
            .unwrap();
        let v6_reject = v6_filter
            .find("        meta nfproto ipv6 reject with icmpv6 admin-prohibited\n")
            .unwrap();
        assert!(v6_bypass < v6_reject);
        assert!(!v6_s.contains("ip6 daddr 2001:db8::1"));
    }

    #[test]
    fn test_ct_zone_error_matching_is_narrow() {
        assert!(is_ct_zone_unsupported_error(
            "Error: Could not process rule: Operation not supported\n  ct zone set 1234"
        ));
        assert!(is_ct_zone_unsupported_error(
            "Error: syntax error, unexpected zone"
        ));
        assert!(!is_ct_zone_unsupported_error(
            "Error: Could not process rule: Operation not supported\n  socket cgroupv2 level 1"
        ));
        assert!(!is_ct_zone_unsupported_error(
            "Error: table in timezone foo not supported"
        ));
    }

    #[test]
    fn test_run_command_with_stdin_large_payload_no_deadlock() {
        let payload = "rule line\n".repeat(20_000); // ~200 KiB (> 64 KiB pipe buffer)
        let (status, stdout, stderr) = run_command_with_stdin("/bin/cat", &[], &payload).unwrap();
        assert!(status.success());
        assert!(stderr.is_empty());
        assert_eq!(stdout.len(), payload.len());
    }
}
