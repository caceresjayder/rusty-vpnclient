use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

use crate::config::validate_iface_name;

const NLMSG_HDRLEN: usize = 16;
const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTMSG_LEN: usize = 12;
const FIB_RULE_HDR_LEN: usize = 12;
const RTA_HDRLEN: usize = 4;
const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;
const FRA_TABLE: u16 = 15;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetlinkChange {
    pub link_changed: bool,
    pub addr_changed: bool,
    pub route_changed: bool,
    pub rule_changed: bool,
    pub overflowed: bool,
}

impl NetlinkChange {
    pub fn any(self) -> bool {
        self.link_changed
            || self.addr_changed
            || self.route_changed
            || self.rule_changed
            || self.overflowed
    }

    fn merge(&mut self, other: NetlinkChange) {
        self.link_changed |= other.link_changed;
        self.addr_changed |= other.addr_changed;
        self.route_changed |= other.route_changed;
        self.rule_changed |= other.rule_changed;
        self.overflowed |= other.overflowed;
    }
}

pub struct NetlinkRouteWatcher {
    fd: AsyncFd<OwnedFd>,
    ignore_ifindex: Option<u32>,
    ignore_table: Option<u32>,
}

impl NetlinkRouteWatcher {
    /// Opens a non-blocking `NETLINK_ROUTE` socket subscribed to link, IPv4/IPv6 route,
    /// address, and policy-rule change notifications.
    pub fn open() -> Result<Self> {
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed opening AF_NETLINK socket");
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // Linux `linux/rtnetlink.h`: RTMGRP_IPV6_RULE = 1 << (RTNLGRP_IPV6_RULE - 1) = 0x40000.
        const RTMGRP_IPV6_RULE: u32 = 1u32 << (libc::RTNLGRP_IPV6_RULE - 1);
        let groups = (libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV4_RULE
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV6_ROUTE) as u32
            | RTMGRP_IPV6_RULE;

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0;
        addr.nl_groups = groups;

        let rc = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed binding NETLINK_ROUTE socket");
        }

        Self::from_owned_fd(owned)
    }

    fn from_owned_fd(owned: OwnedFd) -> Result<Self> {
        // SAFETY: `owned` is an open OwnedFd whose descriptor remains valid
        // for the entire lifetime of the AsyncFd wrapper.
        let fd = unsafe { AsyncFd::register_with_interest(owned, Interest::READABLE) }
            .map_err(|e| anyhow::anyhow!("failed wrapping netlink socket in AsyncFd: {e}"))?;
        Ok(Self {
            fd,
            ignore_ifindex: None,
            ignore_table: None,
        })
    }

    /// Ignores self-induced link, address, and route churn for the specified interface name
    /// (e.g. `rvpn0` MTU/address updates).
    pub fn set_ignored_iface(&mut self, iface: Option<&str>) {
        self.ignore_ifindex = iface.and_then(resolve_ifindex);
    }

    /// Ignores self-induced route and rule churn for the specified routing table ID.
    pub fn set_ignored_table(&mut self, table_id: Option<u32>) {
        self.ignore_table = table_id;
    }

    #[cfg(test)]
    fn from_fd(owned: OwnedFd) -> Result<Self> {
        Self::from_owned_fd(owned)
    }

    fn drain_available(&self) -> Result<DrainStatus> {
        let mut buf = [0u8; 8192];
        let mut changes = NetlinkChange::default();
        for _ in 0..256 {
            let n = unsafe {
                libc::recv(
                    self.fd.get_ref().as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n > 0 {
                let parsed = parse_netlink_datagram(
                    &buf[..n as usize],
                    self.ignore_ifindex,
                    self.ignore_table,
                );
                changes.merge(parsed);
                continue;
            }
            if n == 0 {
                bail!("netlink socket closed");
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => {
                    return Ok(DrainStatus {
                        changes,
                        hit_eagain: true,
                    });
                }
                Some(e) if e == libc::EINTR => continue,
                Some(e) if e == libc::ENOBUFS => {
                    changes.overflowed = true;
                    continue;
                }
                _ => return Err(err).context("netlink recv error"),
            }
        }
        Ok(DrainStatus {
            changes,
            hit_eagain: false,
        })
    }

    /// Waits until at least one relevant route/rule/link/addr notification arrives, then
    /// coalesces follow-up bursts for `debounce` before returning.
    pub async fn wait_change(&mut self, debounce: Duration) -> Result<()> {
        let _ = self.wait_change_event(debounce).await?;
        Ok(())
    }

    /// Same as `wait_change`, returning structured event flags for callers that want to
    /// distinguish link/address/route/rule updates or `ENOBUFS` overflow.
    pub async fn wait_change_event(&mut self, debounce: Duration) -> Result<NetlinkChange> {
        let mut aggregated = NetlinkChange::default();
        loop {
            let mut guard = self.fd.readable().await?;
            let status = self.drain_available().context("netlink drain failed")?;
            if status.hit_eagain {
                guard.clear_ready();
            } else {
                guard.retain_ready();
            }
            drop(guard);
            if status.changes.any() {
                aggregated.merge(status.changes);
                break;
            }
            tokio::task::yield_now().await;
        }

        if debounce.is_zero() {
            return Ok(aggregated);
        }

        let deadline = tokio::time::Instant::now() + debounce;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.fd.readable()).await {
                Ok(Ok(mut guard)) => {
                    let status = self.drain_available().context("netlink drain failed")?;
                    aggregated.merge(status.changes);
                    if status.hit_eagain {
                        guard.clear_ready();
                    } else {
                        guard.retain_ready();
                        drop(guard);
                        tokio::task::yield_now().await;
                    }
                }
                Ok(Err(e)) => return Err(e).context("netlink readable wait failed"),
                Err(_) => break,
            }
        }
        Ok(aggregated)
    }
}

fn resolve_ifindex(iface: &str) -> Option<u32> {
    if validate_iface_name(iface).is_err() {
        return None;
    }
    fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|&i| i > 0)
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn find_u32_attr(attrs: &[u8], target_type: u16) -> Option<u32> {
    let mut off = 0usize;
    while off + RTA_HDRLEN <= attrs.len() {
        let rta_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & 0x7fff;
        if rta_len < RTA_HDRLEN || off + rta_len > attrs.len() {
            break;
        }
        if rta_type == target_type && rta_len >= RTA_HDRLEN + 4 {
            let v = &attrs[off + RTA_HDRLEN..off + RTA_HDRLEN + 4];
            return Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
        }
        let step = align4(rta_len);
        if step == 0 {
            break;
        }
        off = match off.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
    None
}

fn parse_netlink_datagram(
    data: &[u8],
    ignore_ifindex: Option<u32>,
    ignore_table: Option<u32>,
) -> NetlinkChange {
    let mut out = NetlinkChange::default();
    if data.len() < NLMSG_HDRLEN {
        // Non-netlink test payloads or truncated kernel frames fail open as a generic change.
        out.route_changed = true;
        return out;
    }
    let mut off = 0usize;
    let mut saw_header = false;
    while off + NLMSG_HDRLEN <= data.len() {
        let nlmsg_len = u32::from_ne_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
        ]) as usize;
        let nlmsg_type = u16::from_ne_bytes([data[off + 4], data[off + 5]]);
        if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > data.len() {
            if !saw_header {
                out.route_changed = true;
            }
            break;
        }
        saw_header = true;
        let payload = &data[off + NLMSG_HDRLEN..off + nlmsg_len];
        match nlmsg_type {
            libc::RTM_NEWLINK | libc::RTM_DELLINK => {
                let ifi_idx = if payload.len() >= IFINFOMSG_LEN {
                    let i = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    (i > 0).then_some(i as u32)
                } else {
                    None
                };
                if ignore_ifindex.is_none() || ifi_idx != ignore_ifindex {
                    out.link_changed = true;
                }
            }
            libc::RTM_NEWADDR | libc::RTM_DELADDR => {
                let ifa_idx = if payload.len() >= IFADDRMSG_LEN {
                    Some(u32::from_ne_bytes([
                        payload[4], payload[5], payload[6], payload[7],
                    ]))
                } else {
                    None
                };
                if ignore_ifindex.is_none() || ifa_idx != ignore_ifindex {
                    out.addr_changed = true;
                }
            }
            libc::RTM_NEWROUTE | libc::RTM_DELROUTE => {
                let mut ignored = false;
                if payload.len() >= RTMSG_LEN {
                    let rtm_table = u32::from(payload[4]);
                    let attrs = &payload[RTMSG_LEN..];
                    let oif = find_u32_attr(attrs, RTA_OIF);
                    let table = find_u32_attr(attrs, RTA_TABLE).unwrap_or(rtm_table);
                    if (ignore_ifindex.is_some() && oif == ignore_ifindex)
                        || (ignore_table.is_some() && Some(table) == ignore_table)
                    {
                        ignored = true;
                    }
                }
                if !ignored {
                    out.route_changed = true;
                }
            }
            libc::RTM_NEWRULE | libc::RTM_DELRULE => {
                let mut ignored = false;
                if payload.len() >= FIB_RULE_HDR_LEN {
                    let hdr_table = u32::from(payload[4]);
                    let attrs = &payload[FIB_RULE_HDR_LEN..];
                    let table = find_u32_attr(attrs, FRA_TABLE).unwrap_or(hdr_table);
                    if ignore_table.is_some() && Some(table) == ignore_table {
                        ignored = true;
                    }
                }
                if !ignored {
                    out.rule_changed = true;
                }
            }
            _ => {}
        }

        let step = align4(nlmsg_len);
        if step == 0 {
            break;
        }
        off = match off.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct DrainStatus {
    changes: NetlinkChange,
    hit_eagain: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_dgram_pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(
            rc,
            0,
            "socketpair failed: {}",
            std::io::Error::last_os_error()
        );
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn send_dgram(fd: &OwnedFd, data: &[u8]) -> Result<(), std::io::Error> {
        let rc = unsafe {
            libc::send(
                fd.as_raw_fd(),
                data.as_ptr() as *const libc::c_void,
                data.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn build_nlmsg(msg_type: u16, payload: &[u8]) -> Vec<u8> {
        let total = NLMSG_HDRLEN + payload.len();
        let mut msg = vec![0u8; total];
        msg[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
        msg[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        msg[NLMSG_HDRLEN..].copy_from_slice(payload);
        msg
    }

    #[test]
    fn test_parse_netlink_filters_ignored_iface_and_table() {
        let mut ifinfo_rvpn = [0u8; IFINFOMSG_LEN];
        ifinfo_rvpn[4..8].copy_from_slice(&42i32.to_ne_bytes());
        let msg_self_link = build_nlmsg(libc::RTM_NEWLINK, &ifinfo_rvpn);
        assert!(!parse_netlink_datagram(&msg_self_link, Some(42), Some(200)).any());
        assert!(parse_netlink_datagram(&msg_self_link, Some(7), Some(200)).link_changed);

        let mut rt_payload = vec![0u8; RTMSG_LEN + RTA_HDRLEN + 4];
        rt_payload[4] = 200; // table 200
        rt_payload[RTMSG_LEN..RTMSG_LEN + 2].copy_from_slice(&8u16.to_ne_bytes());
        rt_payload[RTMSG_LEN + 2..RTMSG_LEN + 4].copy_from_slice(&RTA_OIF.to_ne_bytes());
        rt_payload[RTMSG_LEN + 4..RTMSG_LEN + 8].copy_from_slice(&42u32.to_ne_bytes());
        let msg_self_route = build_nlmsg(libc::RTM_NEWROUTE, &rt_payload);
        assert!(!parse_netlink_datagram(&msg_self_route, Some(42), Some(200)).any());

        rt_payload[4] = 254;
        rt_payload[RTMSG_LEN + 4..RTMSG_LEN + 8].copy_from_slice(&7u32.to_ne_bytes());
        let msg_host_route = build_nlmsg(libc::RTM_NEWROUTE, &rt_payload);
        assert!(parse_netlink_datagram(&msg_host_route, Some(42), Some(200)).route_changed);
    }

    #[tokio::test]
    async fn test_netlink_watcher_open() {
        match NetlinkRouteWatcher::open() {
            Ok(_w) => {}
            Err(e) => {
                let msg = format!("{e:#}");
                if !msg.contains("Operation not permitted")
                    && !msg.contains("Address family not supported")
                {
                    panic!("unexpected NetlinkRouteWatcher::open error: {msg}");
                }
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_wait_change_clears_readiness_and_does_not_starve_runtime() {
        let (rx, tx) = create_dgram_pair();
        let mut watcher = NetlinkRouteWatcher::from_fd(rx).unwrap();

        send_dgram(&tx, b"ev1").unwrap();
        let first = tokio::time::timeout(
            Duration::from_millis(500),
            watcher.wait_change(Duration::from_millis(20)),
        )
        .await;
        assert!(
            matches!(first, Ok(Ok(()))),
            "first wait_change should succeed: {first:?}"
        );

        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = done_tx.send(());
        });

        let idle = tokio::time::timeout(
            Duration::from_millis(120),
            watcher.wait_change(Duration::from_millis(20)),
        )
        .await;
        assert!(
            idle.is_err(),
            "wait_change should stay Pending when no new datagram was sent, got {idle:?}"
        );

        let task_res = tokio::time::timeout(Duration::from_millis(200), done_rx).await;
        assert!(
            matches!(task_res, Ok(Ok(()))),
            "concurrent task should not be starved: {task_res:?}"
        );

        send_dgram(&tx, b"ev2").unwrap();
        let second = tokio::time::timeout(
            Duration::from_millis(500),
            watcher.wait_change(Duration::from_millis(20)),
        )
        .await;
        assert!(
            matches!(second, Ok(Ok(()))),
            "second wait_change should fire after clear_ready: {second:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_wait_change_coalesces_burst_and_rearms() {
        let (rx, tx) = create_dgram_pair();
        let mut watcher = NetlinkRouteWatcher::from_fd(rx).unwrap();

        for i in 0..32u8 {
            if let Err(e) = send_dgram(&tx, &[i]) {
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    break;
                }
                panic!("unexpected send error: {e}");
            }
        }

        let burst = tokio::time::timeout(
            Duration::from_millis(500),
            watcher.wait_change(Duration::from_millis(30)),
        )
        .await;
        assert!(
            matches!(burst, Ok(Ok(()))),
            "burst wait_change should succeed: {burst:?}"
        );

        let next = tokio::time::timeout(
            Duration::from_millis(80),
            watcher.wait_change(Duration::from_millis(10)),
        )
        .await;
        assert!(
            next.is_err(),
            "wait_change after burst drain should remain Pending: {next:?}"
        );
    }
}
