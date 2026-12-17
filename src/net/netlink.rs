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
        let fd = unsafe { AsyncFd::register_with_interest(owned, Interest::READABLE) }
            .map_err(|e| anyhow::anyhow!("failed wrapping netlink socket in AsyncFd: {e}"))?;
        Ok(Self { fd })
    }

    fn drain_available(&self) -> Result<bool> {
        let mut buf = [0u8; 8192];
        let mut saw_event = false;
        loop {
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
                Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => break,
                Some(e) if e == libc::EINTR => continue,
                Some(e) if e == libc::ENOBUFS => {
                    saw_event = true;
                    continue;
                }
                _ => return Err(err).context("netlink recv error"),
            }
        }
        Ok(saw_event)
    }

    /// Waits until at least one route/rule/link/addr notification arrives, then coalesces
    /// follow-up bursts for `debounce` before returning.
    pub async fn wait_change(&mut self, debounce: Duration) -> Result<()> {
        loop {
            let mut guard = self.fd.readable().await?;
            let saw_event = match guard.try_io(|_| {
                self.drain_available()
                    .map_err(|e| std::io::Error::other(format!("{e:#}")))
            }) {
                Ok(Ok(saw)) => saw,
                Ok(Err(e)) => return Err(e).context("netlink drain failed"),
                Err(_would_block) => false,
            };
            if saw_event {
                break;
            }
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
                    let _ = guard.try_io(|_| {
                        self.drain_available()
                            .map_err(|e| std::io::Error::other(format!("{e:#}")))
                    });
                }
                Ok(Err(e)) => return Err(e).context("netlink readable wait failed"),
                Err(_) => break,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
