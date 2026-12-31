use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rand::RngCore;
use tracing::warn;

use crate::config::{
    invoking_user_identity, user_home_for_uid, username_for_uid, validate_socket_path,
};
use crate::ipc::{is_authorized_server_uid, IpcRequest, IpcResponse, MAX_IPC_RESPONSE_BYTES};
use crate::ui::desktop::{
    find_rusty_pids, install_desktop_entry_for, install_tray_autostart_for, is_daemon_cmdline,
    restart_user_tray_session, stop_user_tray_session, stop_user_ui_sessions,
    terminate_pids_gracefully, uninstall_desktop_entry_for, uninstall_tray_autostart_for,
};

pub const DEFAULT_INSTALL_BIN: &str = "/usr/local/bin/rusty-vpnclient";
pub const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/rusty-vpnclient.service";
pub const SYSTEMD_UNIT_NAME: &str = "rusty-vpnclient.service";
pub const POLKIT_RULE_PATH: &str = "/etc/polkit-1/rules.d/50-rusty-vpnclient.rules";
const POLKIT_RULES_DIR: &str = "/etc/polkit-1/rules.d";

/// Returns `true` when the persistent systemd service unit file is installed.
pub fn is_daemon_unit_installed() -> bool {
    Path::new(SYSTEMD_UNIT_PATH).exists()
}

fn resolve_systemctl_path() -> &'static Path {
    for candidate in ["/usr/bin/systemctl", "/bin/systemctl"] {
        let p = Path::new(candidate);
        if p.exists() {
            return p;
        }
    }
    Path::new("/usr/bin/systemctl")
}

/// Returns `true` when `rusty-vpnclient.service` is currently reported active by systemd.
pub fn is_daemon_service_active() -> bool {
    Command::new(resolve_systemctl_path())
        .args(["is-active", "--quiet", SYSTEMD_UNIT_NAME])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn manage_installed_daemon_service(verb: &str, allow_interactive_auth: bool) -> Result<()> {
    if !is_daemon_unit_installed() {
        bail!("{SYSTEMD_UNIT_NAME} is not installed; run `sudo rusty-vpnclient install`");
    }
    let systemctl = resolve_systemctl_path();
    let mut cmd = Command::new(systemctl);
    if !allow_interactive_auth {
        cmd.arg("--no-ask-password");
    }
    let out = cmd
        .args([verb, SYSTEMD_UNIT_NAME])
        .output()
        .with_context(|| {
            format!(
                "failed running `{} {verb} {SYSTEMD_UNIT_NAME}`",
                systemctl.display()
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr.trim();
        if detail.is_empty() {
            bail!(
                "`systemctl {verb} {SYSTEMD_UNIT_NAME}` failed ({})",
                out.status
            );
        } else {
            bail!(
                "`systemctl {verb} {SYSTEMD_UNIT_NAME}` failed ({}): {detail}",
                out.status
            );
        }
    }
    Ok(())
}

/// Starts the installed `rusty-vpnclient.service` unit via `systemctl`.
pub fn start_installed_daemon_service(allow_interactive_auth: bool) -> Result<()> {
    manage_installed_daemon_service("start", allow_interactive_auth)
}

/// Stops the installed `rusty-vpnclient.service` unit via `systemctl`.
pub fn stop_installed_daemon_service(allow_interactive_auth: bool) -> Result<()> {
    manage_installed_daemon_service("stop", allow_interactive_auth)
}

/// Renders a Polkit JS authorization rule allowing `username` to start, stop, or restart
/// `rusty-vpnclient.service` without an administrator password prompt.
pub fn render_polkit_rule(username: &str) -> Result<String> {
    let user = username.trim();
    if user.is_empty()
        || user.len() > 64
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!("invalid username '{username}' for polkit rule");
    }
    Ok(format!(
        "// Installed by rusty-vpnclient so the configured desktop user can start/stop\n\
         // rusty-vpnclient.service from the active local session without repeated prompts.\n\
         polkit.addRule(function(action, subject) {{\n\
             if (action.id == \"org.freedesktop.systemd1.manage-units\" &&\n\
                 action.lookup(\"unit\") == \"{SYSTEMD_UNIT_NAME}\" &&\n\
                 subject.user == \"{user}\" &&\n\
                 subject.local &&\n\
                 subject.active) {{\n\
                 var verb = action.lookup(\"verb\");\n\
                 if (verb == \"start\" || verb == \"stop\" || verb == \"restart\") {{\n\
                     return polkit.Result.YES;\n\
                 }}\n\
             }}\n\
         }});\n"
    ))
}

#[derive(Debug, Clone)]
pub struct FullInstallReport {
    pub binary: PathBuf,
    pub socket_path: String,
    pub allowed_uid: u32,
    pub desktop_entry: PathBuf,
    pub icon_path: PathBuf,
    pub tray_autostart: PathBuf,
    pub tray_started: bool,
    pub stopped_ui_count: usize,
}

/// Stops `rusty-vpnclient.service` (if installed) and terminates any running standalone
/// `rusty-vpnclient daemon` / `rusty-vpnclient up` processes before binary replacement or uninstall.
pub fn stop_running_daemon() -> usize {
    let _ = Command::new(resolve_systemctl_path())
        .args(["stop", SYSTEMD_UNIT_NAME])
        .output();
    let pids = find_rusty_pids(None, is_daemon_cmdline);
    terminate_pids_gracefully(&pids, Duration::from_secs(5))
}

fn path_in_protected_home(p: &Path) -> bool {
    p.starts_with("/home") || p.starts_with("/root") || p.starts_with("/run/user")
}

fn validate_unit_path(path: &Path, label: &str) -> Result<String> {
    let s = path
        .to_str()
        .with_context(|| format!("{label} is not valid UTF-8"))?;
    if s.is_empty() {
        bail!("{label} cannot be empty");
    }
    if !path.is_absolute() || !s.starts_with('/') {
        bail!("{label} '{s}' must be an absolute path");
    }
    if s.ends_with('/') {
        bail!("{label} '{s}' must not end with '/'");
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || s.split('/').any(|seg| seg == "." || seg == "..")
        || s.contains("..")
    {
        bail!("{label} '{s}' must not contain '.' or '..' path segments");
    }
    for ch in s.chars() {
        if ch == '\0'
            || ch == '\r'
            || ch == '\n'
            || ch.is_whitespace()
            || ch.is_control()
            || matches!(ch, '"' | '\'' | '\\' | '%' | '$')
        {
            bail!("{label} '{s}' contains forbidden character");
        }
    }
    Ok(s.to_string())
}

fn validate_rw_socket_parent(parent: &Path) -> Result<()> {
    const FORBIDDEN_EXACT: &[&str] = &[
        "/",
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
        "/var",
        "/var/run",
        "/var/run/user",
        "/var/log",
        "/var/lib",
        "/var/cache",
        "/var/spool",
        "/run",
        "/run/user",
        "/run/systemd",
        "/run/dbus",
        "/var/run/systemd",
        "/var/run/dbus",
        "/opt",
        "/home",
        "/root",
        "/tmp",
    ];
    if FORBIDDEN_EXACT.iter().any(|p| parent == Path::new(p)) {
        bail!(
            "refusing to widen systemd ReadWritePaths= to sensitive directory '{}'",
            parent.display()
        );
    }
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
        "/var/log",
        "/var/lib",
        "/var/cache",
        "/var/spool",
        "/run/systemd",
        "/run/dbus",
        "/var/run/systemd",
        "/var/run/dbus",
    ];
    if FORBIDDEN_PREFIXES
        .iter()
        .any(|p| parent.starts_with(Path::new(p)))
    {
        bail!(
            "refusing to widen systemd ReadWritePaths= under protected system path '{}'",
            parent.display()
        );
    }
    let comps: Vec<Component<'_>> = parent.components().collect();
    if comps.len() == 3
        && matches!(comps[0], Component::RootDir)
        && comps[1] == Component::Normal(OsStr::new("home"))
    {
        bail!(
            "refusing to widen systemd ReadWritePaths= to user home directory '{}'",
            parent.display()
        );
    }
    if (comps.len() == 4
        && matches!(comps[0], Component::RootDir)
        && comps[1] == Component::Normal(OsStr::new("run"))
        && comps[2] == Component::Normal(OsStr::new("user")))
        || (comps.len() == 5
            && matches!(comps[0], Component::RootDir)
            && comps[1] == Component::Normal(OsStr::new("var"))
            && comps[2] == Component::Normal(OsStr::new("run"))
            && comps[3] == Component::Normal(OsStr::new("user")))
    {
        bail!(
            "refusing to widen systemd ReadWritePaths= to user runtime directory '{}'",
            parent.display()
        );
    }
    Ok(())
}

pub fn render_systemd_unit(
    bin_path: &Path,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> Result<String> {
    let bin = validate_unit_path(bin_path, "binary path")?;
    validate_socket_path(socket_path)?;
    let sock = validate_unit_path(Path::new(socket_path), "socket path")?;
    let sock_path = Path::new(&sock);
    let protect_home = if path_in_protected_home(bin_path) || path_in_protected_home(sock_path) {
        "ProtectHome=read-only"
    } else {
        "ProtectHome=yes"
    };
    let extra_rw_paths_line = match sock_path.parent() {
        Some(parent)
            if !parent.as_os_str().is_empty()
                && parent != Path::new("/")
                && parent != Path::new("/run/rusty-vpnclient") =>
        {
            validate_rw_socket_parent(parent)?;
            format!("ReadWritePaths={}\n", parent.display())
        }
        _ => String::new(),
    };
    Ok(format!(
        "[Unit]\n\
         Description=Rusty VPNClient persistent multi-provider per-app VPN daemon\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin} daemon --allowed-uid {allowed_uid} --allowed-gid {allowed_gid} --socket {sock}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         RuntimeDirectory=rusty-vpnclient\n\
         RuntimeDirectoryMode=0755\n\
         RuntimeDirectoryPreserve=yes\n\
         KillMode=process\n\
         TimeoutStopSec=15\n\
         LimitNOFILE=65536\n\
         LimitCORE=0\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER\n\
         AmbientCapabilities=\n\
         ProtectSystem=strict\n\
         {protect_home}\n\
         {extra_rw_paths_line}\
         PrivateTmp=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectClock=yes\n\
         DevicePolicy=closed\n\
         DeviceAllow=/dev/net/tun rw\n\
         LockPersonality=yes\n\
         RestrictSUIDSGID=yes\n\
         RestrictNamespaces=yes\n\
         RestrictRealtime=yes\n\
         MemoryDenyWriteExecute=yes\n\
         RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    let systemctl = resolve_systemctl_path();
    let out = Command::new(systemctl)
        .args(args)
        .output()
        .with_context(|| {
            format!(
                "failed running `{} {}`",
                systemctl.display(),
                args.join(" ")
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`{} {}` failed ({}): {}",
            systemctl.display(),
            args.join(" "),
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

fn rollback_pre_restore_actions(enable_attempted: bool) -> &'static [&'static [&'static str]] {
    if enable_attempted {
        &[
            &["stop", SYSTEMD_UNIT_NAME],
            &["disable", SYSTEMD_UNIT_NAME],
        ]
    } else {
        &[]
    }
}

fn random_suffix() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn fsync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent)
        {
            let _ = dir.sync_all();
        }
    }
}

fn write_file_atomic_secure(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("target path missing parent directory")?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("target path missing filename")?;
    let tmp = parent.join(format!(".{fname}.tmp.{}", random_suffix()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .with_context(|| format!("failed creating staged file {}", tmp.display()))?;
    let write_res = (|| -> Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("failed writing staged file {}", tmp.display()));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("failed installing {}", path.display()));
    }
    fsync_parent_dir(path);
    Ok(())
}

fn stage_binary_copy_secure(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .with_context(|| format!("failed creating {}", parent.display()))?;
        }
    }
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("target binary path missing parent directory")?;
    let fname = dst
        .file_name()
        .and_then(|s| s.to_str())
        .context("target binary path missing filename")?;
    let tmp_bin = parent.join(format!(".{fname}.new.{}", random_suffix()));

    let mut src_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(src)
        .with_context(|| format!("failed opening source binary {}", src.display()))?;
    let mut dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_bin)
        .with_context(|| format!("failed creating staged binary {}", tmp_bin.display()))?;

    let copy_res = (|| -> Result<()> {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = src_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            dst_file.write_all(&buf[..n])?;
        }
        dst_file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        drop(dst_file);
        let _ = fs::remove_file(&tmp_bin);
        return Err(e)
            .with_context(|| format!("failed copying {} to {}", src.display(), tmp_bin.display()));
    }
    drop(dst_file);

    if let Err(e) = fs::rename(&tmp_bin, dst) {
        let _ = fs::remove_file(&tmp_bin);
        return Err(e).with_context(|| format!("failed installing binary to {}", dst.display()));
    }
    fsync_parent_dir(dst);
    Ok(())
}

struct FileBackup {
    target: PathBuf,
    backup: Option<PathBuf>,
    symlink_target: Option<PathBuf>,
    existed: bool,
    mode: u32,
}

impl FileBackup {
    fn capture(target: &Path, default_mode: u32) -> Result<Self> {
        let meta = match fs::symlink_metadata(target) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    target: target.to_path_buf(),
                    backup: None,
                    symlink_target: None,
                    existed: false,
                    mode: default_mode,
                });
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed inspecting {} for backup", target.display()));
            }
        };
        if meta.file_type().is_symlink() {
            let link_dest = fs::read_link(target)
                .with_context(|| format!("failed reading symlink target {}", target.display()))?;
            return Ok(Self {
                target: target.to_path_buf(),
                backup: None,
                symlink_target: Some(link_dest),
                existed: true,
                mode: default_mode,
            });
        }
        if !meta.file_type().is_file() {
            bail!("refusing to back up non-regular path {}", target.display());
        }
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("backup target missing parent directory")?;
        let fname = target
            .file_name()
            .and_then(|s| s.to_str())
            .context("backup target missing filename")?;
        let backup_path = parent.join(format!(".{fname}.bak.{}", random_suffix()));
        let mut src = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(target)
            .with_context(|| format!("failed opening {} for backup", target.display()))?;
        let preserved_mode = src
            .metadata()
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or_else(|_| meta.permissions().mode() & 0o7777);
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&backup_path)
            .with_context(|| format!("failed creating backup {}", backup_path.display()))?;
        let copy_res = (|| -> Result<()> {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n])?;
            }
            dst.sync_all()?;
            Ok(())
        })();
        if let Err(e) = copy_res {
            drop(dst);
            let _ = fs::remove_file(&backup_path);
            return Err(e);
        }
        Ok(Self {
            target: target.to_path_buf(),
            backup: Some(backup_path),
            symlink_target: None,
            existed: true,
            mode: preserved_mode,
        })
    }

    fn restore(&mut self) {
        if let Some(ref link_dest) = self.symlink_target {
            let _ = fs::remove_file(&self.target);
            let _ = symlink(link_dest, &self.target);
            fsync_parent_dir(&self.target);
        } else if let Some(bak) = self.backup.take() {
            let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(self.mode));
            let _ = fs::rename(&bak, &self.target);
            fsync_parent_dir(&self.target);
        } else if !self.existed {
            let _ = fs::remove_file(&self.target);
            fsync_parent_dir(&self.target);
        }
    }

    fn commit(&mut self) {
        if let Some(bak) = self.backup.take() {
            let _ = fs::remove_file(&bak);
        }
    }
}

impl Drop for FileBackup {
    fn drop(&mut self) {
        if let Some(bak) = self.backup.take() {
            let _ = fs::remove_file(&bak);
        }
    }
}

fn ping_persistent_daemon_blocking(socket_path: &Path) -> bool {
    let Ok(mut stream) = StdUnixStream::connect(socket_path) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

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
    if rc < 0 || !is_authorized_server_uid(ucred.uid, unsafe { libc::geteuid() }) {
        return false;
    }

    let Ok(mut payload) = serde_json::to_string(&IpcRequest::Ping) else {
        return false;
    };
    payload.push('\n');
    if stream.write_all(payload.as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }

    let mut line = String::new();
    let limited = stream.take((MAX_IPC_RESPONSE_BYTES + 1) as u64);
    let mut reader = BufReader::new(limited);
    let Ok(n) = reader.read_line(&mut line) else {
        return false;
    };
    if n == 0 || line.len() > MAX_IPC_RESPONSE_BYTES {
        return false;
    }
    matches!(
        serde_json::from_str::<IpcResponse>(&line),
        Ok(IpcResponse::Pong { persistent: true })
    )
}

pub fn install_daemon(
    target_bin: &Path,
    copy_binary: bool,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient install-daemon` requires root privileges (use `sudo rusty-vpnclient install-daemon`)");
    }

    // Validate paths and render unit content BEFORE stopping the running daemon or mutating disk.
    let unit_content = render_systemd_unit(target_bin, allowed_uid, allowed_gid, socket_path)?;

    let mut bin_backup = FileBackup::capture(target_bin, 0o755)?;
    let mut unit_backup = FileBackup::capture(Path::new(SYSTEMD_UNIT_PATH), 0o644)?;
    let mut polkit_backup = FileBackup::capture(Path::new(POLKIT_RULE_PATH), 0o644)?;

    let rollback = |bin_b: &mut FileBackup,
                    unit_b: &mut FileBackup,
                    pk_b: &mut FileBackup,
                    enable_attempted: bool| {
        let systemctl = resolve_systemctl_path();
        for args in rollback_pre_restore_actions(enable_attempted) {
            let _ = Command::new(systemctl).args(*args).output();
        }
        unit_b.restore();
        pk_b.restore();
        bin_b.restore();
        let _ = Command::new(systemctl).args(["daemon-reload"]).output();
    };

    stop_running_daemon();

    if copy_binary {
        let current =
            std::env::current_exe().context("failed locating current rusty-vpnclient binary")?;
        let current_canon = fs::canonicalize(&current).unwrap_or(current);
        let target_canon = fs::canonicalize(target_bin).ok();

        if target_canon.as_ref() != Some(&current_canon) {
            if let Err(e) = stage_binary_copy_secure(&current_canon, target_bin) {
                rollback(&mut bin_backup, &mut unit_backup, &mut polkit_backup, false);
                return Err(e);
            }
        }
    }

    if !target_bin.exists() {
        rollback(&mut bin_backup, &mut unit_backup, &mut polkit_backup, false);
        bail!("target binary {} does not exist", target_bin.display());
    }

    if let Err(e) =
        write_file_atomic_secure(Path::new(SYSTEMD_UNIT_PATH), unit_content.as_bytes(), 0o644)
    {
        rollback(&mut bin_backup, &mut unit_backup, &mut polkit_backup, false);
        return Err(e);
    }

    if allowed_uid == 0 {
        if Path::new(POLKIT_RULE_PATH).exists() {
            let _ = fs::remove_file(POLKIT_RULE_PATH);
        }
    } else if Path::new(POLKIT_RULES_DIR).is_dir() {
        match username_for_uid(allowed_uid) {
            Some(username) => match render_polkit_rule(&username) {
                Ok(rule) => {
                    if let Err(e) = write_file_atomic_secure(
                        Path::new(POLKIT_RULE_PATH),
                        rule.as_bytes(),
                        0o644,
                    ) {
                        warn!("failed installing polkit rule at {POLKIT_RULE_PATH}: {e:#}");
                    }
                }
                Err(e) => warn!("skipping polkit rule install: {e:#}"),
            },
            None => warn!("could not resolve username for uid {allowed_uid}; skipping polkit rule"),
        }
    }

    if let Err(e) = run_systemctl(&["daemon-reload"]) {
        rollback(&mut bin_backup, &mut unit_backup, &mut polkit_backup, false);
        return Err(e);
    }
    if let Err(e) = run_systemctl(&["enable", "--now", SYSTEMD_UNIT_NAME]) {
        rollback(&mut bin_backup, &mut unit_backup, &mut polkit_backup, true);
        return Err(e);
    }

    let sock = Path::new(socket_path);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if ping_persistent_daemon_blocking(sock) {
            bin_backup.commit();
            unit_backup.commit();
            polkit_backup.commit();
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    rollback(&mut bin_backup, &mut unit_backup, &mut polkit_backup, true);
    bail!(
        "systemd started {SYSTEMD_UNIT_NAME}, but daemon failed IPC Ping readiness check on {} within 5s (rolled back; check `journalctl -u {SYSTEMD_UNIT_NAME}`)",
        sock.display()
    )
}

pub fn uninstall_daemon() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient uninstall-daemon` requires root privileges (use `sudo rusty-vpnclient uninstall-daemon`)");
    }

    let _ = Command::new(resolve_systemctl_path())
        .args(["disable", "--now", SYSTEMD_UNIT_NAME])
        .output();
    stop_running_daemon();

    if Path::new(SYSTEMD_UNIT_PATH).exists() {
        fs::remove_file(SYSTEMD_UNIT_PATH)
            .with_context(|| format!("failed removing {SYSTEMD_UNIT_PATH}"))?;
    }
    if Path::new(POLKIT_RULE_PATH).exists() {
        let _ = fs::remove_file(POLKIT_RULE_PATH);
    }

    run_systemctl(&["daemon-reload"])?;
    Ok(())
}

/// Installs the binary, persistent root daemon (`rusty-vpnclient.service`), desktop UI launcher,
/// top-bar tray autostart entry, and starts/restarts the tray widget in the user's session.
pub fn install_all(
    target_bin: &Path,
    copy_binary: bool,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> Result<FullInstallReport> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient install` requires root privileges (use `sudo rusty-vpnclient install`)");
    }

    let home = user_home_for_uid(allowed_uid)
        .or_else(|| invoking_user_identity().2)
        .context("could not resolve target user's home directory")?;

    stop_user_tray_session(allowed_uid, allowed_gid, &home);
    let stopped_ui_count = stop_user_ui_sessions(allowed_uid);
    stop_running_daemon();

    install_daemon(
        target_bin,
        copy_binary,
        allowed_uid,
        allowed_gid,
        socket_path,
    )?;

    let (desktop_entry, icon_path) =
        install_desktop_entry_for(&home, allowed_uid, allowed_gid, target_bin)?;
    let tray_autostart = install_tray_autostart_for(&home, allowed_uid, allowed_gid, target_bin)?;
    let tray_started =
        restart_user_tray_session(target_bin, allowed_uid, allowed_gid, &home).unwrap_or(false);

    Ok(FullInstallReport {
        binary: target_bin.to_path_buf(),
        socket_path: socket_path.to_string(),
        allowed_uid,
        desktop_entry,
        icon_path,
        tray_autostart,
        tray_started,
        stopped_ui_count,
    })
}

/// Uninstalls the daemon, top-bar tray session/autostart, desktop UI launcher, and optional binary.
pub fn uninstall_all(
    target_bin: &Path,
    remove_binary: bool,
    allowed_uid: u32,
    allowed_gid: u32,
) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient uninstall` requires root privileges (use `sudo rusty-vpnclient uninstall`)");
    }

    let home = user_home_for_uid(allowed_uid).or_else(|| invoking_user_identity().2);
    if let Some(ref home) = home {
        stop_user_tray_session(allowed_uid, allowed_gid, home);
        stop_user_ui_sessions(allowed_uid);
    }

    uninstall_daemon()?;

    if let Some(ref home) = home {
        let _ = uninstall_tray_autostart_for(home);
        let _ = uninstall_desktop_entry_for(home);
    }

    if remove_binary && target_bin.exists() {
        fs::remove_file(target_bin).with_context(|| {
            format!("failed removing installed binary {}", target_bin.display())
        })?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_systemd_unit_and_hardening() {
        let unit = render_systemd_unit(
            Path::new("/usr/local/bin/rusty-vpnclient"),
            1000,
            1000,
            "/run/rusty-vpnclient/control.sock",
        )
        .unwrap();
        assert!(unit.contains("ExecStart=/usr/local/bin/rusty-vpnclient daemon --allowed-uid 1000 --allowed-gid 1000 --socket /run/rusty-vpnclient/control.sock"));
        assert!(unit.contains("KillMode=process"));
        assert!(unit.contains("LimitNOFILE=65536"));
        assert!(unit.contains("RuntimeDirectory=rusty-vpnclient"));
        assert!(unit.contains("RuntimeDirectoryPreserve=yes"));
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit
            .contains("CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER"));
        assert!(unit.contains("AmbientCapabilities=\n"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("ProtectHome=yes"));
        assert!(!unit.contains("ReadWritePaths="));
        assert!(unit.contains("PrivateTmp=yes"));
        assert!(unit.contains("ProtectKernelModules=yes"));
        assert!(unit.contains("ProtectKernelLogs=yes"));
        assert!(unit.contains("ProtectClock=yes"));
        assert!(unit.contains("DevicePolicy=closed"));
        assert!(unit.contains("DeviceAllow=/dev/net/tun rw"));
        assert!(unit.contains("LockPersonality=yes"));
        assert!(unit.contains("RestrictSUIDSGID=yes"));
        assert!(unit.contains("RestrictNamespaces=yes"));
        assert!(unit.contains("RestrictRealtime=yes"));
        assert!(unit.contains("MemoryDenyWriteExecute=yes"));
        assert!(unit.contains("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"));
        assert!(unit.contains("SystemCallArchitectures=native"));
        assert!(unit.contains("SystemCallFilter=@system-service"));
        assert!(unit.contains("LimitCORE=0"));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("After=network-online.target"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(!unit.contains('\\'));

        let custom_unit = render_systemd_unit(
            Path::new("/home/alice/.local/bin/rusty-vpnclient"),
            1000,
            1000,
            "/var/run/custom-vpn/control.sock",
        )
        .unwrap();
        assert!(custom_unit.contains("ProtectHome=read-only"));
        assert!(custom_unit.contains("ReadWritePaths=/var/run/custom-vpn\n"));

        let user_runtime_unit = render_systemd_unit(
            Path::new("/usr/local/bin/rusty-vpnclient"),
            1000,
            1000,
            "/run/user/1000/rusty-vpnclient/control.sock",
        )
        .unwrap();
        assert!(user_runtime_unit.contains("ProtectHome=read-only"));
        assert!(user_runtime_unit.contains("ReadWritePaths=/run/user/1000/rusty-vpnclient\n"));

        let user_home_sub_unit = render_systemd_unit(
            Path::new("/usr/local/bin/rusty-vpnclient"),
            1000,
            1000,
            "/home/alice/.local/run/rusty-vpnclient/control.sock",
        )
        .unwrap();
        assert!(
            user_home_sub_unit.contains("ReadWritePaths=/home/alice/.local/run/rusty-vpnclient\n")
        );
    }

    #[test]
    fn test_render_systemd_unit_rejects_injection_and_rw_widening() {
        for bad_bin in [
            "relative/bin",
            "/usr/bin/bad space",
            "/usr/bin/bad\nExecStartPost=/bin/sh",
            "/usr/bin/bad\rbin",
            "/usr/bin/bad\"quote",
            "/usr/bin/bad'quote",
            "/usr/bin/bad\\slash",
            "/usr/bin/bad%spec",
            "/usr/bin/$HOME/bin",
            "/usr/bin/./bin",
            "/.",
            "/usr/bin/../sbin/bin",
        ] {
            assert!(
                render_systemd_unit(
                    Path::new(bad_bin),
                    1000,
                    1000,
                    "/run/rusty-vpnclient/control.sock"
                )
                .is_err(),
                "expected error for bin_path {bad_bin:?}"
            );
        }

        for bad_sock in [
            "relative/control.sock",
            "/run/bad space/control.sock",
            "/run/bad\nReadWritePaths=/etc/control.sock",
            "/run/bad\r/control.sock",
            "/run/bad\"/control.sock",
            "/run/bad'/control.sock",
            "/run/bad\\/control.sock",
            "/run/bad%/control.sock",
            "/run/$X/control.sock",
            "/run/./rusty-vpnclient/control.sock",
            "/run/../etc/control.sock",
            "/etc/control.sock",
            "/etc/sub/control.sock",
            "/usr/local/control.sock",
            "/var/control.sock",
            "/var/log/control.sock",
            "/var/log/vpn/control.sock",
            "/var/lib/vpn/control.sock",
            "/var/cache/vpn/control.sock",
            "/var/spool/vpn/control.sock",
            "/run/control.sock",
            "/run/systemd/vpn/control.sock",
            "/run/dbus/vpn/control.sock",
            "/var/run/systemd/vpn/control.sock",
            "/var/run/dbus/vpn/control.sock",
            "/opt/control.sock",
            "/home/control.sock",
            "/home/alice/control.sock",
            "/run/user/1000/control.sock",
            "/var/run/user/1000/control.sock",
            "/tmp/control.sock",
        ] {
            assert!(
                render_systemd_unit(
                    Path::new("/usr/local/bin/rusty-vpnclient"),
                    1000,
                    1000,
                    bad_sock
                )
                .is_err(),
                "expected error for socket_path {bad_sock:?}"
            );
        }
    }

    #[test]
    fn test_file_backup_preserves_mode_and_dangling_symlink() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-backup-test-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Regular file: preserve custom mode (0o640) and contents on rollback.
        let file = dir.join("unit.service");
        fs::write(&file, b"original-unit").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        let mut bak = FileBackup::capture(&file, 0o644).unwrap();
        assert_eq!(bak.mode, 0o640);
        fs::write(&file, b"replaced-unit").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        bak.restore();
        assert_eq!(fs::read(&file).unwrap(), b"original-unit");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // Dangling symlink: preserve symlink and target on rollback instead of deleting.
        let dangling = dir.join("dangling.link");
        let missing_target = Path::new("/nonexistent/rusty-vpnclient-target");
        symlink(missing_target, &dangling).unwrap();
        let mut sym_bak = FileBackup::capture(&dangling, 0o644).unwrap();
        assert!(sym_bak.existed);
        fs::remove_file(&dangling).unwrap();
        fs::write(&dangling, b"overwritten").unwrap();
        sym_bak.restore();
        assert!(fs::symlink_metadata(&dangling)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&dangling).unwrap(), missing_target);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_resolve_systemctl_path_and_rollback_actions() {
        let p = resolve_systemctl_path();
        assert!(p.is_absolute());
        assert!(
            p == Path::new("/usr/bin/systemctl") || p == Path::new("/bin/systemctl"),
            "unexpected systemctl path: {}",
            p.display()
        );
        assert!(rollback_pre_restore_actions(false).is_empty());
        let expected: &[&[&str]] = &[
            &["stop", SYSTEMD_UNIT_NAME],
            &["disable", SYSTEMD_UNIT_NAME],
        ];
        assert_eq!(rollback_pre_restore_actions(true), expected);
    }

    #[test]
    fn test_render_polkit_rule_valid_and_rejects_injection() {
        let rule = render_polkit_rule("alice.dev_1-test").unwrap();
        assert!(rule.contains("org.freedesktop.systemd1.manage-units"));
        assert!(rule.contains("rusty-vpnclient.service"));
        assert!(rule.contains("subject.user == \"alice.dev_1-test\""));
        assert!(rule.contains("subject.local"));
        assert!(rule.contains("subject.active"));
        assert!(rule.contains("verb == \"start\""));
        assert!(rule.contains("verb == \"stop\""));
        assert!(rule.contains("verb == \"restart\""));
        assert!(rule.contains("return polkit.Result.YES;"));

        for bad in [
            "",
            "   ",
            "alice\" || true",
            "alice;rm",
            "alice smith",
            "alice\nbob",
        ] {
            assert!(
                render_polkit_rule(bad).is_err(),
                "expected polkit rule validation error for {bad:?}"
            );
        }
    }
}
