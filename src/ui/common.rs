use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command as TokioCommand;

use crate::config::validate_socket_path;
use crate::updater::{
    apply_staged_with_privilege, default_target_user_ids, detect_install_method, stage_update,
    ArchTarget, ElevationMethod, UpdateOutcome, UpdaterEndpoints, CURRENT_VERSION,
};

pub const WG_CONF_MAX_BYTES: usize = 256 * 1024;
pub const ALLOWED_RELEASE_URL_PREFIX: &str = "https://github.com/caceresjayder/rusty-vpnclient";

/// Zeroizes plaintext credential fields inside an `IpcRequest` before dropping it.
pub fn zeroize_ipc_request(req: &mut crate::ipc::IpcRequest) {
    use zeroize::Zeroize;
    match req {
        crate::ipc::IpcRequest::Connect {
            password,
            otp,
            cookie,
            wg_private_key,
            wg_preshared_key,
            ..
        } => {
            for s in [password, otp, cookie, wg_private_key, wg_preshared_key]
                .into_iter()
                .flatten()
            {
                s.zeroize();
            }
        }
        crate::ipc::IpcRequest::SubmitOtp { code } => {
            code.zeroize();
        }
        _ => {}
    }
}

/// Validates that a release URL points strictly to HTTPS on `github.com` under this repository.
pub fn is_allowed_release_url(url: &str) -> bool {
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return false;
    }
    let Some(rest) = url.strip_prefix(ALLOWED_RELEASE_URL_PREFIX) else {
        return false;
    };
    rest.is_empty()
        || rest.starts_with('/')
        || rest.starts_with('?')
        || rest.starts_with('#')
}

/// Validates a control socket path via `crate::config::validate_socket_path`.
pub fn validate_ipc_socket_path(socket_path: &Path) -> Result<()> {
    let raw = socket_path
        .to_str()
        .context("control socket path is not valid UTF-8")?;
    validate_socket_path(raw)
}

/// Resolves the first existing executable path from an absolute candidate list.
pub fn resolve_system_bin(candidates: &[&'static str]) -> &'static str {
    for &path in candidates {
        if Path::new(path).exists() {
            return path;
        }
    }
    candidates[0]
}

fn cstring_from_bytes(bytes: &[u8], label: &str) -> Result<CString> {
    CString::new(bytes).with_context(|| format!("{label} contains interior NUL byte"))
}

pub fn validate_bare_filename(name: &str) -> Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        bail!("invalid bare filename '{name}'");
    }
    cstring_from_bytes(name.as_bytes(), "filename")
}

/// Opens a directory strictly without following a symlink at its final component.
pub fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens an existing subdirectory chain below `base` using `openat(..., O_DIRECTORY | O_NOFOLLOW)`.
/// Returns `Ok(None)` if any intermediate component does not exist (`ENOENT`).
pub fn open_existing_dir_chain_nofollow(base: &Path, rel: &Path) -> Result<Option<OwnedFd>> {
    let mut cur = match open_dir_nofollow(base) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed opening directory {} (O_NOFOLLOW)", base.display()))
        }
    };

    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            bail!(
                "refusing non-normal path component in relative directory {}",
                rel.display()
            );
        };
        let c_part = cstring_from_bytes(part.as_bytes(), "path component")?;
        let fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err).with_context(|| {
                format!(
                    "refusing unsafe or inaccessible directory component '{}' under {}",
                    part.to_string_lossy(),
                    base.display()
                )
            });
        }
        cur = unsafe { OwnedFd::from_raw_fd(fd) };
    }

    Ok(Some(cur))
}

/// Calls `fstat` on an open file descriptor.
pub fn fstat_fd(fd: &OwnedFd) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

/// Ensures `base/rel` exists without following symlinks at any component inside `base`.
/// Uses `mkdirat(..., mode)` so newly created directories start with `mode` immediately, and
/// optionally `fchown`s newly created directories via the opened dirfd when running as root.
pub fn ensure_dir_chain_nofollow(
    base: &Path,
    rel: &Path,
    mode: libc::mode_t,
    chown_owner: Option<(u32, u32)>,
) -> Result<OwnedFd> {
    let is_root = unsafe { libc::geteuid() } == 0;
    let mut cur = match open_dir_nofollow(base) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = base.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("failed creating parent {}", parent.display()))?;
            }
            let c_base = cstring_from_bytes(base.as_os_str().as_bytes(), "base directory")?;
            let rc = unsafe { libc::mkdir(c_base.as_ptr(), mode) };
            let created = if rc == 0 {
                true
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::AlreadyExists {
                    false
                } else {
                    return Err(err).with_context(|| format!("failed creating {}", base.display()));
                }
            };
            let fd = open_dir_nofollow(base)
                .with_context(|| format!("failed opening {} (O_NOFOLLOW)", base.display()))?;
            if created && is_root {
                if let Some((uid, gid)) = chown_owner.filter(|(u, _)| *u != 0) {
                    if unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 {
                        return Err(io::Error::last_os_error())
                            .with_context(|| format!("fchown failed for {}", base.display()));
                    }
                }
            }
            fd
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed opening {} (O_NOFOLLOW)", base.display()))
        }
    };

    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            bail!(
                "refusing non-normal path component in relative directory {}",
                rel.display()
            );
        };
        let c_part = cstring_from_bytes(part.as_bytes(), "path component")?;
        let mk_rc = unsafe { libc::mkdirat(cur.as_raw_fd(), c_part.as_ptr(), mode) };
        let created = if mk_rc == 0 {
            true
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::AlreadyExists {
                false
            } else {
                return Err(err).with_context(|| {
                    format!(
                        "failed creating directory '{}' under {}",
                        part.to_string_lossy(),
                        base.display()
                    )
                });
            }
        };

        let next_fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!(
                    "refusing symlink or non-directory '{}' under {}",
                    part.to_string_lossy(),
                    base.display()
                )
            });
        }
        let next = unsafe { OwnedFd::from_raw_fd(next_fd) };
        if created && is_root {
            if let Some((uid, gid)) = chown_owner.filter(|(u, _)| *u != 0) {
                if unsafe { libc::fchown(next.as_raw_fd(), uid, gid) } != 0 {
                    return Err(io::Error::last_os_error()).with_context(|| {
                        format!(
                            "fchown failed for directory '{}' under {}",
                            part.to_string_lossy(),
                            base.display()
                        )
                    });
                }
            }
        }
        cur = next;
    }

    Ok(cur)
}

/// Opens a regular file strictly without following symlinks and without blocking on FIFOs,
/// verifying `S_ISREG` and capping the read to `max_bytes`.
pub fn read_file_capped_nofollow(path: &Path, max_bytes: usize) -> Result<String> {
    let c_path = cstring_from_bytes(path.as_os_str().as_bytes(), "file path")?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("failed opening {} (O_NOFOLLOW)", path.display()));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = fstat_fd(&owned)
        .with_context(|| format!("failed stating {}", path.display()))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        bail!("{} is not a regular file", path.display());
    }
    if st.st_size < 0 || (st.st_size as u64) > (max_bytes as u64) {
        bail!(
            "{} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }

    let mut file = File::from(owned);
    let mut buf = Vec::with_capacity((st.st_size as usize).min(max_bytes) + 1);
    (&mut file)
        .take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading {}", path.display()))?;
    if buf.len() > max_bytes {
        bail!(
            "{} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }
    String::from_utf8(buf).with_context(|| format!("{} is not valid UTF-8", path.display()))
}

/// Reads an async stream completely while retaining at most `cap` bytes in memory.
pub async fn read_capped_stream<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> String {
    let mut kept = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// Drains a reader task with a short timeout and explicitly aborts it on timeout so pipe fds
/// and tasks never leak if a grandchild keeps stdout/stderr open.
async fn finish_reader_task(task: Option<tokio::task::JoinHandle<String>>) -> String {
    let Some(mut handle) = task else {
        return String::new();
    };
    match tokio::time::timeout(Duration::from_millis(250), &mut handle).await {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => String::new(),
        Err(_) => {
            handle.abort();
            let _ = handle.await;
            String::new()
        }
    }
}

/// Spawns an application inside the VPN cgroup via `rusty-vpnclient run --socket ... -- ...`,
/// monitors exit/output without leaking pipe-reader tasks, and reports completion via `on_finish`.
pub fn launch_monitored_app(
    socket_path: &Path,
    label: String,
    command: &str,
    on_finish: impl FnOnce(bool, String) + Send + 'static,
) -> Result<()> {
    use crate::ui::apps::{
        command_exists_in_path_with_env, current_exe_sanitized, is_likely_long_lived_gui_app,
        split_command_line, unwrap_command_prefixes,
    };

    validate_ipc_socket_path(socket_path)?;
    let argv = split_command_line(command)?;
    let unwrapped = unwrap_command_prefixes(&argv);
    if unwrapped.argv.is_empty() {
        bail!("application command cannot be empty");
    }
    if !command_exists_in_path_with_env(&unwrapped.argv[0], &unwrapped.env_vars) {
        bail!(
            "application '{}' is not installed (not found in PATH)",
            unwrapped.argv[0]
        );
    }
    let exe = current_exe_sanitized()?;
    let long_lived_gui = is_likely_long_lived_gui_app(&unwrapped.argv);

    let mut cmd = TokioCommand::new(exe);
    cmd.arg("run")
        .arg("--socket")
        .arg(socket_path)
        .arg("--")
        .args(&argv)
        .stdin(Stdio::null());
    if long_lived_gui {
        // Avoid Chrome/Brave `>(exec cat)` pipe hangs and `SIGPIPE` kills if UI/Tray restarts.
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed spawning `{}` in VPN cgroup", unwrapped.argv[0]))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let started = Instant::now();
    tokio::spawn(async move {
        let out_task =
            stdout.map(|r| tokio::spawn(async move { read_capped_stream(r, 4096).await }));
        let err_task =
            stderr.map(|r| tokio::spawn(async move { read_capped_stream(r, 4096).await }));
        let status_res = child.wait().await;
        let elapsed = started.elapsed();

        let out_str = finish_reader_task(out_task).await;
        let err_str = finish_reader_task(err_task).await;

        match status_res {
            Ok(status) if !status.success() => {
                if !long_lived_gui || elapsed < Duration::from_secs(3) {
                    let detail = err_str.trim();
                    let text = if detail.is_empty() {
                        format!("{label} exited with {status}")
                    } else {
                        format!("{label} failed: {detail}")
                    };
                    on_finish(true, text);
                }
            }
            Ok(_) => {
                let clean_out = out_str
                    .trim()
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join(" | ");
                if !clean_out.is_empty() {
                    let truncated: String = clean_out.chars().take(240).collect();
                    on_finish(false, format!("{label} -> {truncated}"));
                }
            }
            Err(e) => {
                on_finish(true, format!("Failed waiting for {label}: {e}"));
            }
        }
    });
    Ok(())
}

/// Shared stage + privilege-apply self-update pipeline used by both the desktop UI and tray.
pub async fn perform_self_update(
    target_tag: &str,
    elevation: ElevationMethod,
    on_progress: impl Fn(String) + Send,
) -> Result<UpdateOutcome> {
    on_progress("Downloading release & verifying SHA-256...".to_string());
    let install_method = detect_install_method()?;
    let arch = ArchTarget::current()?;
    let endpoints = UpdaterEndpoints::github_default();
    let staged = stage_update(&endpoints, target_tag, install_method.clone(), arch).await?;

    if install_method.needs_root() && unsafe { libc::geteuid() } != 0 {
        on_progress("Waiting for administrator authentication (pkexec)...".to_string());
    } else {
        on_progress("Installing verified update...".to_string());
    }

    let (uid, gid) = default_target_user_ids();
    let to_version = staged.version.clone();
    let to_tag = staged.tag.clone();
    let sha256 = staged.sha256.clone();
    let install_method_label = install_method.display_label().to_string();
    let binary_path = install_method.binary_path().to_path_buf();

    let report = tokio::task::spawn_blocking(move || {
        apply_staged_with_privilege(&staged, elevation, uid, gid)
    })
    .await
    .context("update installer task panicked")??;

    Ok(UpdateOutcome {
        from_version: CURRENT_VERSION.to_string(),
        to_version,
        to_tag,
        sha256,
        install_method_label,
        binary_path,
        restarted_daemon: report.restarted_daemon,
        restarted_tray: report.restarted_tray,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    pub(crate) struct TestTempDir(pub(crate) PathBuf);

    impl TestTempDir {
        pub(crate) fn new(prefix: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "rusty-vpnclient-{prefix}-{}-{seq}-{nanos}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_is_allowed_release_url() {
        assert!(is_allowed_release_url(
            "https://github.com/caceresjayder/rusty-vpnclient/releases/tag/v0.2.0"
        ));
        assert!(is_allowed_release_url(
            "https://github.com/caceresjayder/rusty-vpnclient"
        ));
        assert!(!is_allowed_release_url(
            "http://github.com/caceresjayder/rusty-vpnclient/releases/tag/v0.2.0"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com.evil.com/caceresjayder/rusty-vpnclient/releases/tag/v0.2.0"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/caceresjayder/rusty-vpnclient-evil/releases/tag/v0.2.0"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/other/repo/releases/tag/v0.2.0"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/caceresjayder/rusty-vpnclient/releases/tag/v0.2.0\nfoo"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/caceresjayder/rusty-vpnclient\\@evil.com"
        ));
        assert!(!is_allowed_release_url("javascript:alert(1)"));
    }

    #[test]
    fn test_read_file_capped_nofollow() {
        let tmp = TestTempDir::new("capped-read");
        let regular = tmp.0.join("ok.conf");
        std::fs::write(&regular, "[Interface]\nAddress = 10.0.0.2/32\n").unwrap();
        assert!(read_file_capped_nofollow(&regular, 1024)
            .unwrap()
            .contains("10.0.0.2/32"));

        let link = tmp.0.join("link.conf");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(read_file_capped_nofollow(&link, 1024).is_err());

        let big = tmp.0.join("big.conf");
        std::fs::write(&big, vec![b'a'; 128]).unwrap();
        assert!(read_file_capped_nofollow(&big, 64).is_err());
    }

    #[tokio::test]
    async fn test_read_capped_stream_caps_output() {
        let data = b"abcdef0123456789".to_vec();
        let out = read_capped_stream(&data[..], 6).await;
        assert_eq!(out, "abcdef");
    }

    #[tokio::test]
    async fn test_finish_reader_task_aborts_on_timeout() {
        let task = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            "late".to_string()
        });
        let out = finish_reader_task(Some(task)).await;
        assert!(out.is_empty());
    }
}
