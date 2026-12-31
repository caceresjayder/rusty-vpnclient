use std::ffi::CString;
use std::fs::DirBuilder;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

use crate::config::validate_socket_path;
use crate::ipc::protocol::{
    IpcRequest, IpcResponse, PeerCred, IPC_IO_TIMEOUT, MAX_IPC_REQUEST_BYTES,
    MAX_IPC_RESPONSE_BYTES,
};

static BIND_UMASK_LOCK: Mutex<()> = Mutex::new(());

struct UmaskGuard {
    previous: libc::mode_t,
}

impl UmaskGuard {
    fn set(mask: libc::mode_t) -> Self {
        let previous = unsafe { libc::umask(mask) };
        Self { previous }
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.previous);
        }
    }
}

pub fn get_peer_cred(stream: &UnixStream) -> Result<PeerCred> {
    let mut ucred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        bail!("getsockopt(SO_PEERCRED) failed: {err}");
    }
    if ucred.pid <= 0 {
        bail!("kernel did not provide valid peer PID via SO_PEERCRED");
    }
    Ok(PeerCred {
        pid: ucred.pid as u32,
        uid: ucred.uid,
        gid: ucred.gid,
    })
}

/// Returns `true` when the IPC server peer UID is root (`0`) or the current effective UID.
pub fn is_authorized_server_uid(peer_uid: u32, self_euid: u32) -> bool {
    peer_uid == 0 || peer_uid == self_euid
}

/// Verifies the server process owning the connected Unix socket via `SO_PEERCRED` before
/// transmitting any request or credentials.
pub fn verify_server_peer_cred(stream: &UnixStream) -> Result<PeerCred> {
    let cred = get_peer_cred(stream)?;
    let self_euid = unsafe { libc::geteuid() };
    if !is_authorized_server_uid(cred.uid, self_euid) {
        bail!(
            "refusing IPC connection to unauthorized server UID {} (expected 0 or {self_euid})",
            cred.uid
        );
    }
    Ok(cred)
}

fn open_parent_dir_nofollow(parent: &Path) -> io::Result<OwnedFd> {
    let c_parent = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    let fd = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstatat_nofollow(dir_fd: &OwnedFd, name: &CString) -> io::Result<Option<libc::stat>> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err);
    }
    Ok(Some(st))
}

fn unlink_socket_at(dir_fd: &OwnedFd, name: &CString, display_path: &Path) -> Result<()> {
    let Some(st) = fstatat_nofollow(dir_fd, name)
        .with_context(|| format!("failed statting {}", display_path.display()))?
    else {
        return Ok(());
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        bail!(
            "refusing to remove non-socket path {}",
            display_path.display()
        );
    }
    let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), name.as_ptr(), 0) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::NotFound {
            return Err(err).with_context(|| {
                format!("failed removing stale socket {}", display_path.display())
            });
        }
    }
    Ok(())
}

/// Removes `socket_path` only if it exists and is a Unix domain socket (`symlink_metadata` +
/// dirfd `fstatat(..., AT_SYMLINK_NOFOLLOW)`). Refuses symlinks, regular files, and directories.
pub fn remove_socket_if_socket(socket_path: &Path) -> Result<()> {
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"));
    let Some(fname) = socket_path.file_name() else {
        bail!("invalid socket path {}", socket_path.display());
    };
    let c_name = CString::new(fname.as_bytes()).context("socket filename contains NUL byte")?;
    let dir_fd = match open_parent_dir_nofollow(parent) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "refusing unsafe socket parent directory {}",
                    parent.display()
                )
            });
        }
    };
    unlink_socket_at(&dir_fd, &c_name, socket_path)
}

fn chown_pinned_fd(fd: &OwnedFd, uid: u32, gid: u32) -> io::Result<()> {
    // `fchown()` always returns EBADF on O_PATH fds on Linux; `fchownat(..., AT_EMPTY_PATH)`
    // operates on the pinned inode without re-resolving a path.
    let rc = unsafe {
        libc::fchownat(
            fd.as_raw_fd(),
            c"".as_ptr(),
            uid,
            gid,
            libc::AT_EMPTY_PATH,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Binds the control socket securely:
/// - Validates `socket_path` via `crate::config::validate_socket_path`
/// - Never widens permissions of an existing parent directory
/// - Refuses symlinked parent directories and non-socket existing targets
/// - Creates the socket atomically with mode `0600` (via `umask(0o077)` + pinned `chmod`)
/// - Pins the socket inode via `O_PATH|O_NOFOLLOW` and uses `fchownat(..., AT_EMPTY_PATH)`
pub fn bind_control_socket(
    socket_path: &Path,
    allowed_uid: u32,
    allowed_gid: u32,
) -> Result<UnixListener> {
    let raw = socket_path
        .to_str()
        .context("control socket path is not valid UTF-8")?;
    validate_socket_path(raw)?;

    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("socket path must have a parent directory")?;
    let fname = socket_path
        .file_name()
        .context("socket path must have a filename")?;
    let c_name = CString::new(fname.as_bytes()).context("socket filename contains NUL byte")?;

    let dir_fd = match open_parent_dir_nofollow(parent) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Create only missing directory components; never chmod existing directories.
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .with_context(|| format!("failed creating socket dir {}", parent.display()))?;
            open_parent_dir_nofollow(parent).with_context(|| {
                format!(
                    "failed opening socket parent directory {} (O_NOFOLLOW)",
                    parent.display()
                )
            })?
        }
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "refusing unsafe socket parent directory {} (O_NOFOLLOW)",
                    parent.display()
                )
            });
        }
    };

    unlink_socket_at(&dir_fd, &c_name, socket_path)?;

    let listener = {
        let _guard = BIND_UMASK_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Use 0o077 (never 0o177) so concurrent directory creations keep the owner +x bit,
        // while the socket is born owner-only (0o700) with zero group/other exposure window.
        let _umask = UmaskGuard::set(0o077);
        UnixListener::bind(socket_path)
            .with_context(|| format!("failed binding control socket {}", socket_path.display()))?
    };

    let euid = unsafe { libc::geteuid() };
    let st = match fstatat_nofollow(&dir_fd, &c_name)
        .with_context(|| format!("failed verifying bound socket {}", socket_path.display()))?
    {
        Some(st) => st,
        None => {
            drop(listener);
            bail!(
                "bound control socket {} disappeared immediately after bind",
                socket_path.display()
            );
        }
    };

    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK || st.st_uid != euid {
        drop(listener);
        bail!(
            "bound control socket {} failed ownership/type verification",
            socket_path.display()
        );
    }
    if (st.st_mode & 0o077) != 0 {
        drop(listener);
        let _ = unlink_socket_at(&dir_fd, &c_name, socket_path);
        bail!(
            "bound control socket {} was created with unexpected group/other mode {:o}",
            socket_path.display(),
            st.st_mode & 0o777
        );
    }

    // Pin the socket inode via O_PATH|O_NOFOLLOW and tighten 0o700 -> 0o600 without path TOCTOU.
    let sock_path_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if sock_path_fd < 0 {
        let err = io::Error::last_os_error();
        drop(listener);
        let _ = unlink_socket_at(&dir_fd, &c_name, socket_path);
        return Err(err).with_context(|| {
            format!(
                "failed pinning bound socket {} with O_PATH|O_NOFOLLOW",
                socket_path.display()
            )
        });
    }
    let sock_fd_guard = unsafe { OwnedFd::from_raw_fd(sock_path_fd) };
    let mut fd_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(sock_fd_guard.as_raw_fd(), &mut fd_st) } < 0
        || (fd_st.st_mode & libc::S_IFMT) != libc::S_IFSOCK
        || fd_st.st_dev != st.st_dev
        || fd_st.st_ino != st.st_ino
    {
        drop(listener);
        let _ = unlink_socket_at(&dir_fd, &c_name, socket_path);
        bail!(
            "bound control socket {} changed during inode verification",
            socket_path.display()
        );
    }
    let proc_fd_path = CString::new(format!("/proc/self/fd/{}", sock_fd_guard.as_raw_fd()))
        .expect("numeric proc fd path has no NUL");
    if unsafe { libc::chmod(proc_fd_path.as_ptr(), 0o600) } < 0 {
        let err = io::Error::last_os_error();
        drop(listener);
        let _ = unlink_socket_at(&dir_fd, &c_name, socket_path);
        return Err(err).with_context(|| {
            format!("failed chmod 0600 on {}", socket_path.display())
        });
    }

    if euid == 0 && allowed_uid != 0 {
        if let Err(err) = chown_pinned_fd(&sock_fd_guard, allowed_uid, allowed_gid) {
            drop(listener);
            let _ = unlink_socket_at(&dir_fd, &c_name, socket_path);
            return Err(err).with_context(|| {
                format!(
                    "fchownat({}, AT_EMPTY_PATH, {}, {}) failed",
                    socket_path.display(),
                    allowed_uid,
                    allowed_gid
                )
            });
        }
    }

    Ok(listener)
}

async fn read_capped_line<R: AsyncRead + Unpin>(
    reader: R,
    max_bytes: usize,
    timeout: Duration,
    label: &str,
) -> Result<Option<Zeroizing<String>>> {
    let limited = reader.take((max_bytes + 1) as u64);
    let mut buf_reader = BufReader::new(limited);
    let mut line = Zeroizing::new(String::new());
    let n = tokio::time::timeout(timeout, buf_reader.read_line(&mut line))
        .await
        .with_context(|| format!("timed out reading {label}"))?
        .with_context(|| format!("failed reading {label}"))?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() > max_bytes {
        bail!("{label} exceeds maximum size of {max_bytes} bytes");
    }
    Ok(Some(line))
}

/// Reads a single newline-delimited IPC request capped at `MAX_IPC_REQUEST_BYTES`
/// within `IPC_IO_TIMEOUT`. Returns `Ok(None)` on clean EOF.
pub async fn read_ipc_request_line<R: AsyncRead + Unpin>(
    reader: R,
) -> Result<Option<Zeroizing<String>>> {
    read_capped_line(
        reader,
        MAX_IPC_REQUEST_BYTES,
        IPC_IO_TIMEOUT,
        "IPC request",
    )
    .await
}

/// Reads a single newline-delimited IPC response capped at `MAX_IPC_RESPONSE_BYTES`
/// within `IPC_IO_TIMEOUT`. Returns `Ok(None)` on clean EOF.
pub async fn read_ipc_response_line<R: AsyncRead + Unpin>(
    reader: R,
) -> Result<Option<Zeroizing<String>>> {
    read_capped_line(
        reader,
        MAX_IPC_RESPONSE_BYTES,
        IPC_IO_TIMEOUT,
        "IPC response",
    )
    .await
}

/// Writes an `IpcResponse` JSON line with an explicit timeout.
pub async fn write_ipc_response_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &IpcResponse,
    timeout: Duration,
) -> Result<()> {
    let mut json = Zeroizing::new(serde_json::to_string(resp)?);
    json.push('\n');
    tokio::time::timeout(timeout, async {
        writer.write_all(json.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .context("timed out writing IPC response")??;
    Ok(())
}

/// Writes an `IpcResponse` JSON line within `IPC_IO_TIMEOUT`.
pub async fn write_ipc_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &IpcResponse,
) -> Result<()> {
    write_ipc_response_with_timeout(writer, resp, IPC_IO_TIMEOUT).await
}

fn ipc_request_timeout(req: &IpcRequest) -> Duration {
    match req {
        IpcRequest::Connect { .. }
        | IpcRequest::Disconnect
        | IpcRequest::CancelAuth
        | IpcRequest::Cleanup { .. } => Duration::from_secs(12),
        _ => Duration::from_secs(5),
    }
}

pub async fn send_ipc_request(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse> {
    let raw = socket_path
        .to_str()
        .context("control socket path is not valid UTF-8")?;
    validate_socket_path(raw)?;

    let dur = ipc_request_timeout(req);
    tokio::time::timeout(dur, async {
        let stream = UnixStream::connect(socket_path).await.with_context(|| {
            format!(
                "failed connecting to rusty-vpnclient daemon at {} (is `sudo rusty-vpnclient up` running?)",
                socket_path.display()
            )
        })?;

        verify_server_peer_cred(&stream)?;

        let (read_half, mut write_half) = stream.into_split();
        let mut json = Zeroizing::new(serde_json::to_string(req)?);
        json.push('\n');
        write_half.write_all(json.as_bytes()).await?;
        write_half.flush().await?;
        drop(json);

        let Some(line) = read_ipc_response_line(read_half).await? else {
            bail!("rusty-vpnclient daemon closed IPC connection without a response");
        };
        let resp: IpcResponse =
            serde_json::from_str(&line).context("malformed IPC response from daemon")?;
        Ok(resp)
    })
    .await
    .with_context(|| {
        format!(
            "IPC request to {} timed out after {}s",
            socket_path.display(),
            dur.as_secs()
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn test_chown_pinned_fd_uses_empty_path_on_o_path_socket() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-fchownat-test-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");
        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();

        let dir_fd = open_parent_dir_nofollow(&dir).unwrap();
        let c_name = CString::new("control.sock").unwrap();
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(raw_fd >= 0);
        let op_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(op_fd.as_raw_fd(), &mut st) }, 0);
        assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFSOCK);

        // `fchown` on O_PATH returns EBADF on Linux; AT_EMPTY_PATH must succeed on the same fd.
        assert_eq!(
            unsafe { libc::fchown(op_fd.as_raw_fd(), st.st_uid, st.st_gid) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
        chown_pinned_fd(&op_fd, st.st_uid, st.st_gid).unwrap();

        drop(op_fd);
        drop(listener);
        let _ = fs::remove_dir_all(&dir);
    }
}
