use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command as TokioCommand;

use crate::config::{invoking_user_identity, validate_socket_path};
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

fn reject_trailing_slash(path: &Path) -> io::Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > 1 && bytes.ends_with(b"/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory path must not end with a trailing slash",
        ));
    }
    Ok(())
}

fn is_invoking_home(path: &Path) -> bool {
    invoking_user_identity().2.as_deref() == Some(path)
}

/// Opens a directory strictly without following a symlink at its final component
/// and rejecting trailing slashes (except `"/"`) because Linux `open("symlink/", O_NOFOLLOW)`
/// otherwise follows the symlink.
pub fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    reject_trailing_slash(path)?;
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

fn open_canonical_anchor_dir(anchor: &Path) -> io::Result<OwnedFd> {
    let meta = fs::symlink_metadata(anchor)?;
    if !meta.file_type().is_symlink() {
        return open_dir_nofollow(anchor);
    }
    let canon = fs::canonicalize(anchor).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing dangling symlink anchor {}", anchor.display()),
            )
        } else {
            e
        }
    })?;
    open_dir_nofollow(&canon)
}

fn is_symlink_open_err(err: &io::Error, path: &Path) -> bool {
    matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
        && fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn open_existing_dir_chain_impl(
    base: &Path,
    rel: &Path,
    trust_anchor: bool,
) -> Result<Option<OwnedFd>> {
    reject_trailing_slash(base)
        .with_context(|| format!("refusing trailing slash on directory {}", base.display()))?;
    let mut cur = match open_dir_nofollow(base) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e)
            if is_symlink_open_err(&e, base)
                && (trust_anchor || is_invoking_home(base)) =>
        {
            open_canonical_anchor_dir(base).with_context(|| {
                format!(
                    "failed opening trusted anchor directory {}",
                    base.display()
                )
            })?
        }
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

/// Opens an existing subdirectory chain below `base` using `openat(..., O_DIRECTORY | O_NOFOLLOW)`.
/// Returns `Ok(None)` if any intermediate component does not exist (`ENOENT`).
/// Allows a symlink only when `base` matches the invoking user's `$HOME`.
pub fn open_existing_dir_chain_nofollow(base: &Path, rel: &Path) -> Result<Option<OwnedFd>> {
    open_existing_dir_chain_impl(base, rel, false)
}

/// Opens an existing subdirectory chain below an explicit trusted root anchor (such as `$HOME`),
/// allowing a symlink only at `anchor` itself while enforcing strict `O_NOFOLLOW` on every child
/// component below it.
pub fn open_existing_dir_chain_with_anchor(anchor: &Path, rel: &Path) -> Result<Option<OwnedFd>> {
    open_existing_dir_chain_impl(anchor, rel, true)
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

fn step_or_create_dir_nofollow(
    cur: &OwnedFd,
    part: &OsStr,
    display_base: &Path,
    mode: libc::mode_t,
    is_root: bool,
    chown_owner: Option<(u32, u32)>,
) -> Result<OwnedFd> {
    let c_part = cstring_from_bytes(part.as_bytes(), "path component")?;
    let open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(cur.as_raw_fd(), c_part.as_ptr(), open_flags) };
    if fd >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    let open_err = io::Error::last_os_error();
    if open_err.kind() != io::ErrorKind::NotFound {
        return Err(open_err).with_context(|| {
            format!(
                "refusing unsafe or inaccessible directory component '{}' under {}",
                part.to_string_lossy(),
                display_base.display()
            )
        });
    }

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
                    display_base.display()
                )
            });
        }
    };

    let next_fd = unsafe { libc::openat(cur.as_raw_fd(), c_part.as_ptr(), open_flags) };
    if next_fd < 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!(
                "refusing symlink or non-directory '{}' under {}",
                part.to_string_lossy(),
                display_base.display()
            )
        });
    }
    let next = unsafe { OwnedFd::from_raw_fd(next_fd) };
    if created && is_root {
        if let Some((uid, gid)) = chown_owner.filter(|(u, _)| *u != 0) {
            let st = fstat_fd(&next).with_context(|| {
                format!(
                    "fstat failed for directory '{}' under {}",
                    part.to_string_lossy(),
                    display_base.display()
                )
            })?;
            if st.st_uid != 0 {
                bail!(
                    "refusing fchown on concurrently replaced directory '{}' under {}",
                    part.to_string_lossy(),
                    display_base.display()
                );
            }
            if unsafe { libc::fchown(next.as_raw_fd(), uid, gid) } != 0 {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!(
                        "fchown failed for directory '{}' under {}",
                        part.to_string_lossy(),
                        display_base.display()
                    )
                });
            }
        }
    }
    Ok(next)
}

fn ensure_base_dir_nofollow(
    base: &Path,
    mode: libc::mode_t,
    is_root: bool,
    chown_owner: Option<(u32, u32)>,
) -> Result<OwnedFd> {
    let mut comps = base.components().peekable();
    let mut cur = match comps.peek() {
        Some(Component::RootDir) => {
            comps.next();
            open_dir_nofollow(Path::new("/"))
                .context("failed opening trusted root directory '/'")?
        }
        Some(Component::Normal(_)) => open_dir_nofollow(Path::new("."))
            .context("failed opening current working directory '.'")?,
        _ => bail!(
            "refusing non-normal starting component in base directory {}",
            base.display()
        ),
    };

    for comp in comps {
        let Component::Normal(part) = comp else {
            bail!(
                "refusing non-normal path component in base directory {}",
                base.display()
            );
        };
        cur = step_or_create_dir_nofollow(&cur, part, base, mode, is_root, chown_owner)?;
    }
    Ok(cur)
}

fn ensure_dir_chain_impl(
    base: &Path,
    rel: &Path,
    mode: libc::mode_t,
    chown_owner: Option<(u32, u32)>,
    trust_anchor: bool,
) -> Result<OwnedFd> {
    reject_trailing_slash(base)
        .with_context(|| format!("refusing trailing slash on directory {}", base.display()))?;
    let is_root = unsafe { libc::geteuid() } == 0;
    let mut cur = match open_dir_nofollow(base) {
        Ok(fd) => fd,
        Err(e)
            if is_symlink_open_err(&e, base)
                && (trust_anchor || is_invoking_home(base)) =>
        {
            open_canonical_anchor_dir(base).with_context(|| {
                format!(
                    "failed opening trusted anchor directory {}",
                    base.display()
                )
            })?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ensure_base_dir_nofollow(base, mode, is_root, chown_owner)?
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
        cur = step_or_create_dir_nofollow(&cur, part, base, mode, is_root, chown_owner)?;
    }

    Ok(cur)
}

/// Ensures `base/rel` exists without following symlinks at any component inside `base` (or when
/// creating missing parents of `base`, walking from `/` with `mkdirat`/`openat(..., O_NOFOLLOW)`
/// and `fchown`ing newly created directories via the opened dirfd when running as root).
/// Allows a symlink only when `base` matches the invoking user's `$HOME`.
pub fn ensure_dir_chain_nofollow(
    base: &Path,
    rel: &Path,
    mode: libc::mode_t,
    chown_owner: Option<(u32, u32)>,
) -> Result<OwnedFd> {
    ensure_dir_chain_impl(base, rel, mode, chown_owner, false)
}

/// Ensures `anchor/rel` exists for an explicit trusted root anchor (such as `$HOME`), allowing a
/// symlink only at `anchor` itself while enforcing strict `O_NOFOLLOW` on every child component
/// below it and walking from `/` with `mkdirat`/`openat`/`fchown` when `anchor` does not exist.
pub fn ensure_dir_chain_with_anchor(
    anchor: &Path,
    rel: &Path,
    mode: libc::mode_t,
    chown_owner: Option<(u32, u32)>,
) -> Result<OwnedFd> {
    ensure_dir_chain_impl(anchor, rel, mode, chown_owner, true)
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

    #[test]
    fn test_open_dir_nofollow_rejects_trailing_slash_except_root() {
        let tmp = TestTempDir::new("trailing-slash");
        let real = tmp.0.join("real");
        std::fs::create_dir(&real).unwrap();
        let link = tmp.0.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(open_dir_nofollow(Path::new("/")).is_ok());
        assert!(open_dir_nofollow(&real).is_ok());
        assert!(open_dir_nofollow(&link).is_err());

        let real_slash = PathBuf::from(format!("{}/", real.display()));
        let link_slash = PathBuf::from(format!("{}/", link.display()));
        assert_eq!(
            open_dir_nofollow(&real_slash).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            open_dir_nofollow(&link_slash).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(ensure_dir_chain_nofollow(&link_slash, Path::new("sub"), 0o700, None).is_err());
        assert!(!real.join("sub").exists());
    }

    #[test]
    fn test_ensure_dir_chain_nofollow_walks_parent_and_rejects_symlink_parent() {
        let tmp = TestTempDir::new("dir-chain-parent");
        let victim = TestTempDir::new("dir-chain-victim");
        let sym_parent = tmp.0.join("sym-parent");
        std::os::unix::fs::symlink(&victim.0, &sym_parent).unwrap();

        // Missing base under symlinked parent must fail without touching victim.
        let bad_base = sym_parent.join("new-base");
        assert!(ensure_dir_chain_nofollow(&bad_base, Path::new("leaf"), 0o700, None).is_err());
        assert!(!victim.0.join("new-base").exists());

        // Missing multi-level base without symlinks succeeds via mkdirat/openat walk.
        let good_base = tmp.0.join("a/b/c");
        let fd = ensure_dir_chain_nofollow(&good_base, Path::new("d/e"), 0o700, None).unwrap();
        assert!(fstat_fd(&fd).is_ok());
        assert!(good_base.join("d/e").is_dir());
    }

    #[test]
    fn test_dir_chain_with_anchor_supports_symlinked_home_only_at_root() {
        let tmp = TestTempDir::new("dir-chain-anchor");
        let real_home = tmp.0.join("real-home");
        std::fs::create_dir(&real_home).unwrap();
        let sym_home = tmp.0.join("sym-home");
        std::os::unix::fs::symlink(&real_home, &sym_home).unwrap();

        // Trailing slash on anchor is still rejected.
        let sym_home_slash = PathBuf::from(format!("{}/", sym_home.display()));
        assert!(ensure_dir_chain_with_anchor(&sym_home_slash, Path::new("ok"), 0o700, None).is_err());

        // Symlinked anchor succeeds and opens/creates real child directory.
        assert!(ensure_dir_chain_with_anchor(&sym_home, Path::new(".local/state"), 0o700, None).is_ok());
        assert!(real_home.join(".local/state").is_dir());
        assert!(open_existing_dir_chain_with_anchor(&sym_home, Path::new(".local/state"))
            .unwrap()
            .is_some());

        // Symlinked child below symlinked anchor is still refused.
        let victim = TestTempDir::new("dir-chain-anchor-victim");
        std::os::unix::fs::symlink(&victim.0, real_home.join(".local/evil")).unwrap();
        assert!(ensure_dir_chain_with_anchor(&sym_home, Path::new(".local/evil/sub"), 0o700, None).is_err());
        assert!(open_existing_dir_chain_with_anchor(&sym_home, Path::new(".local/evil")).is_err());
        assert!(!victim.0.join("sub").exists());

        // Dangling symlink anchor must fail instead of creating the target.
        let dangling = tmp.0.join("dangling-home");
        let missing_target = tmp.0.join("should-not-be-created");
        std::os::unix::fs::symlink(&missing_target, &dangling).unwrap();
        assert!(ensure_dir_chain_with_anchor(&dangling, Path::new("sub"), 0o700, None).is_err());
        assert!(open_existing_dir_chain_with_anchor(&dangling, Path::new("sub")).is_err());
        assert!(!missing_target.exists());
    }
}
