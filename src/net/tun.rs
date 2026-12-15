#[cfg(target_os = "linux")]
mod linux_tun {
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;

    use anyhow::{bail, Context, Result};
    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    pub struct TunDevice {
        fd: AsyncFd<OwnedFd>,
        name: String,
    }

    impl TunDevice {
        pub fn open(iface: &str) -> Result<Self> {
            if iface.is_empty() || iface.len() >= libc::IFNAMSIZ {
                bail!("invalid TUN interface name '{iface}'");
            }

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open("/dev/net/tun")
                .context(
                    "failed opening /dev/net/tun (are you running with sudo / CAP_NET_ADMIN?)",
                )?;

            let owned = unsafe { OwnedFd::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(file)) };

            let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
            let c_name = CString::new(iface).context("interface name contains NUL byte")?;
            let bytes = c_name.as_bytes_with_nul();
            for (dst, &src) in ifr.ifr_name.iter_mut().zip(bytes.iter()) {
                *dst = src as libc::c_char;
            }
            ifr.ifr_ifru.ifru_flags = IFF_TUN | IFF_NO_PI;

            let rc = unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                bail!("ioctl(TUNSETIFF) for '{iface}' failed: {err}");
            }

            let actual_name = unsafe {
                let ptr = ifr.ifr_name.as_ptr();
                std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
            };

            // SAFETY: `owned` is an OwnedFd whose descriptor remains open and unchanged for the lifetime of `AsyncFd`.
            let async_fd = unsafe { AsyncFd::register(owned) }
                .map_err(|e| e.into_parts().1)
                .context("failed wrapping TUN fd in AsyncFd")?;
            Ok(Self {
                fd: async_fd,
                name: actual_name,
            })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.fd.ready(Interest::READABLE).await?;
                match guard.try_io(|inner| {
                    let n = unsafe {
                        libc::read(
                            inner.get_ref().as_raw_fd(),
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                        )
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(result) => return result,
                    Err(_would_block) => continue,
                }
            }
        }

        pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.fd.ready(Interest::WRITABLE).await?;
                match guard.try_io(|inner| {
                    let n = unsafe {
                        libc::write(
                            inner.get_ref().as_raw_fd(),
                            pkt.as_ptr() as *const libc::c_void,
                            pkt.len(),
                        )
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(result) => return result,
                    Err(_would_block) => continue,
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_tun::TunDevice;

#[cfg(windows)]
#[path = "tun_windows.rs"]
mod tun_windows;

#[cfg(windows)]
pub use tun_windows::TunDevice;
