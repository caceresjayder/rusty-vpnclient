use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

pub struct NetlinkRouteWatcher {
    fd: AsyncFd<OwnedFd>,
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

        let groups = (libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV4_RULE
            | libc::RTMGRP_IPV6_ROUTE) as u32;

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

        // SAFETY: `owned` is a newly created, open OwnedFd whose descriptor remains valid
        // for the entire lifetime of the AsyncFd wrapper.
        Self::from_owned_fd(owned)
    }

    fn from_owned_fd(owned: OwnedFd) -> Result<Self> {
        // SAFETY: `owned` is an open OwnedFd whose descriptor remains valid
        // for the entire lifetime of the AsyncFd wrapper.
        let fd = unsafe { AsyncFd::register_with_interest(owned, Interest::READABLE) }
            .map_err(|e| anyhow::anyhow!("failed wrapping netlink socket in AsyncFd: {e}"))?;
        Ok(Self { fd })
    }

    #[cfg(test)]
    fn from_fd(owned: OwnedFd) -> Result<Self> {
        Self::from_owned_fd(owned)
    }

    fn drain_available(&self) -> Result<DrainStatus> {
        let mut buf = [0u8; 8192];
        let mut saw_event = false;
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
                saw_event = true;
                continue;
            }
            if n == 0 {
                bail!("netlink socket closed");
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => {
                    return Ok(DrainStatus {
                        saw_event,
                        hit_eagain: true,
                    });
                }
                Some(e) if e == libc::EINTR => continue,
                Some(e) if e == libc::ENOBUFS => {
                    saw_event = true;
                    continue;
                }
                _ => return Err(err).context("netlink recv error"),
            }
        }
        Ok(DrainStatus {
            saw_event,
            hit_eagain: false,
        })
    }

    /// Waits until at least one route/rule/link/addr notification arrives, then coalesces
    /// follow-up bursts for `debounce` before returning.
    pub async fn wait_change(&mut self, debounce: Duration) -> Result<()> {
        loop {
            let mut guard = self.fd.readable().await?;
            let status = self.drain_available().context("netlink drain failed")?;
            if status.hit_eagain {
                guard.clear_ready();
            } else {
                guard.retain_ready();
            }
            drop(guard);
            if status.saw_event {
                break;
            }
            tokio::task::yield_now().await;
        }

        if debounce.is_zero() {
            return Ok(());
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
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct DrainStatus {
    saw_event: bool,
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
