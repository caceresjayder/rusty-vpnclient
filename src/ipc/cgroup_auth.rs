use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::ipc::protocol::{IpcResponse, PeerCred};
use crate::net::cgroup::{
    add_pid, cgroup_inode, collect_process_tree, list_scope_pids, list_scope_pids_for_uid,
    parse_stat_start_ticks, pid_cgroup_path, pid_tgid, validate_relative_cgroup_path, PidUids,
};

struct VerifiedOwnedPid {
    tgid: u32,
    start_ticks: Option<u64>,
    pidfd: Option<OwnedFd>,
}

impl VerifiedOwnedPid {
    fn is_still_alive(&self) -> bool {
        match self.pidfd {
            Some(ref fd) => pidfd_is_alive(fd),
            None => match self.start_ticks {
                Some(exp) => read_pid_start_ticks(self.tgid).ok() == Some(exp),
                None => false,
            },
        }
    }
}

enum PidfdOpen {
    Opened(OwnedFd),
    Exited,
    Unsupported,
}

fn open_pidfd(pid: u32) -> PidfdOpen {
    if pid == 0 || pid > i32::MAX as u32 {
        return PidfdOpen::Exited;
    }
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
    if raw >= 0 {
        return PidfdOpen::Opened(unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) });
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(e) if e == libc::ESRCH => PidfdOpen::Exited,
        _ => PidfdOpen::Unsupported,
    }
}

fn pidfd_is_alive(fd: &OwnedFd) -> bool {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    rc == 0 || (rc > 0 && (pfd.revents & libc::POLLIN) == 0)
}

fn read_pid_start_ticks(pid: u32) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .with_context(|| format!("failed reading /proc/{pid}/stat"))?;
    parse_stat_start_ticks(&stat)
        .with_context(|| format!("failed parsing starttime from /proc/{pid}/stat"))
}

fn read_status_tgid_and_uids_once(pid: u32) -> Result<(u32, PidUids)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("process {pid} not found or unreadable"))?;
    let mut tgid = None;
    let mut uids = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            tgid = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            if let (Some(r), Some(e), Some(s), Some(f)) =
                (cols.next(), cols.next(), cols.next(), cols.next())
            {
                if let (Ok(ruid), Ok(euid), Ok(suid), Ok(fsuid)) = (
                    r.parse::<u32>(),
                    e.parse::<u32>(),
                    s.parse::<u32>(),
                    f.parse::<u32>(),
                ) {
                    uids = Some(PidUids {
                        ruid,
                        euid,
                        suid,
                        fsuid,
                    });
                }
            }
        }
        if tgid.is_some() && uids.is_some() {
            break;
        }
    }
    let tgid = tgid.with_context(|| format!("could not determine Tgid of PID {pid}"))?;
    let uids = uids.with_context(|| format!("could not determine UIDs of PID {pid}"))?;
    Ok((tgid, uids))
}

/// Verifies `pid` using `pidfd_open` + a single `/proc/<pid>/status` read (falling back to
/// `/proc/<pid>/stat` start-ticks verification if `pidfd_open` is unavailable).
fn verify_owned_pid(pid: u32, required_uid: u32) -> Result<Option<VerifiedOwnedPid>> {
    let pidfd = match open_pidfd(pid) {
        PidfdOpen::Opened(fd) => Some(fd),
        PidfdOpen::Exited => return Ok(None),
        PidfdOpen::Unsupported => None,
    };
    let start_before = if pidfd.is_none() {
        Some(read_pid_start_ticks(pid)?)
    } else {
        None
    };
    let (tgid, uids) = read_status_tgid_and_uids_once(pid)?;
    if !uids.is_strictly_owned_by(required_uid) {
        return Ok(None);
    }
    if let Some(ref fd) = pidfd {
        if !pidfd_is_alive(fd) {
            return Ok(None);
        }
    } else if let Some(exp) = start_before {
        if read_pid_start_ticks(tgid).ok() != Some(exp) {
            return Ok(None);
        }
    }
    Ok(Some(VerifiedOwnedPid {
        tgid,
        start_ticks: start_before,
        pidfd,
    }))
}

fn check_cgroup_inode(cgroup: &str, expected_ino: Option<u64>) -> Result<()> {
    if let Some(want_ino) = expected_ino {
        let actual = cgroup_inode(cgroup)?;
        if actual != want_ino {
            bail!(
                "VPN cgroup /sys/fs/cgroup/{cgroup} inode changed ({actual} != {want_ino}); reconnect VPN"
            );
        }
    }
    Ok(())
}

/// Returns `true` if `pid` is currently located inside `vpn_cgroup` (or a child sub-cgroup).
pub fn is_pid_in_vpn_cgroup(pid: u32, vpn_cgroup: &str) -> bool {
    let Some(cur) = pid_cgroup_path(pid) else {
        return false;
    };
    let cur_norm = cur.trim().trim_start_matches('/').trim_end_matches('/');
    let vpn_norm = vpn_cgroup
        .trim()
        .trim_start_matches('/')
        .trim_end_matches('/');
    !vpn_norm.is_empty()
        && (cur_norm == vpn_norm
            || cur_norm
                .strip_prefix(vpn_norm)
                .is_some_and(|rest| rest.starts_with('/')))
}

/// Shared `JoinCgroup` handler enforcing both `pidfd`-backed strict ownership and `cgroup_ino`.
pub fn join_cgroup_checked(
    cgroup: &str,
    expected_ino: Option<u64>,
    cred: PeerCred,
    allow_cgroup_ops: bool,
) -> IpcResponse {
    if !allow_cgroup_ops {
        return IpcResponse::Ok;
    }
    if let Err(e) = check_cgroup_inode(cgroup, expected_ino) {
        return IpcResponse::Error {
            message: format!("{e:#}"),
        };
    }
    let target_pid = if cred.uid != 0 {
        match verify_owned_pid(cred.pid, cred.uid) {
            Ok(Some(vp)) if vp.is_still_alive() => vp.tgid,
            Ok(Some(_)) => {
                return IpcResponse::Error {
                    message: format!("process {} exited during join", cred.pid),
                };
            }
            Ok(None) => {
                return IpcResponse::Error {
                    message: format!(
                        "permission denied: PID {} is not solely owned by UID {}",
                        cred.pid, cred.uid
                    ),
                };
            }
            Err(e) => {
                return IpcResponse::Error {
                    message: format!("{e:#}"),
                };
            }
        }
    } else {
        pid_tgid(cred.pid).unwrap_or(cred.pid)
    };
    match add_pid(cgroup, target_pid) {
        Ok(()) => IpcResponse::Ok,
        Err(e) => IpcResponse::Error {
            message: format!("{e:#}"),
        },
    }
}

pub fn attach_pid_checked(
    cgroup: &str,
    expected_ino: Option<u64>,
    cred: PeerCred,
    pid: u32,
    tree: bool,
    allow_cgroup_ops: bool,
) -> IpcResponse {
    if !allow_cgroup_ops {
        return IpcResponse::Ok;
    }
    if let Err(e) = check_cgroup_inode(cgroup, expected_ino) {
        return IpcResponse::Error {
            message: format!("{e:#}"),
        };
    }

    let root_pid = if cred.uid != 0 {
        match verify_owned_pid(pid, cred.uid) {
            Ok(Some(vp)) if vp.is_still_alive() => vp.tgid,
            Ok(Some(_)) | Ok(None) => {
                return IpcResponse::Error {
                    message: format!(
                        "permission denied: PID {pid} is not solely owned by UID {}",
                        cred.uid
                    ),
                };
            }
            Err(e) => {
                return IpcResponse::Error {
                    message: format!("{e:#}"),
                };
            }
        }
    } else {
        pid_tgid(pid).unwrap_or(pid)
    };

    let mut moved = 0usize;
    let mut last_err = None;
    let passes = if tree { 2 } else { 1 };
    for _ in 0..passes {
        let pids = if tree {
            collect_process_tree(root_pid)
        } else {
            vec![root_pid]
        };
        for p in pids {
            let target = if cred.uid != 0 {
                match verify_owned_pid(p, cred.uid) {
                    Ok(Some(vp)) if vp.is_still_alive() => vp,
                    _ => continue,
                }
            } else {
                VerifiedOwnedPid {
                    tgid: p,
                    start_ticks: None,
                    pidfd: None,
                }
            };
            let tgid = target.tgid;
            match add_pid(cgroup, tgid) {
                Ok(()) => {
                    if cred.uid == 0 || target.is_still_alive() {
                        moved += 1;
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
    }

    if moved == 0 {
        IpcResponse::Error {
            message: last_err
                .map(|e| format!("{e:#}"))
                .unwrap_or_else(|| format!("failed attaching PID {root_pid}")),
        }
    } else {
        IpcResponse::Ok
    }
}

/// Validates that `scope_cgroup` refers to a transient Snap, Flatpak, or desktop `app-*.scope`
/// unit owned by `uid` (when non-root).
pub fn validate_attachable_scope(scope_cgroup: &str, uid: u32) -> Result<String> {
    let raw = scope_cgroup.trim().trim_end_matches('/');
    if raw.is_empty() || raw.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        bail!("invalid scope cgroup path '{scope_cgroup}'");
    }
    let rel = validate_relative_cgroup_path(raw)
        .with_context(|| format!("invalid scope cgroup path '{scope_cgroup}'"))?;
    let clean = rel.to_string_lossy().into_owned();
    let basename = Path::new(&clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_transient_app = basename.ends_with(".scope")
        && (basename.starts_with("snap.") || basename.starts_with("app-"));
    if !is_transient_app {
        bail!("scope '{clean}' is not a Snap, Flatpak, or desktop app-*.scope transient unit");
    }
    if uid != 0 {
        let expected_prefix = format!("user.slice/user-{uid}.slice/");
        if !clean.starts_with(&expected_prefix) {
            bail!("permission denied: scope '{clean}' is outside user-{uid}.slice");
        }
    }
    Ok(clean)
}

pub fn attach_scope_checked(
    cgroup: &str,
    expected_ino: Option<u64>,
    cred: PeerCred,
    scope_cgroup: &str,
    allow_cgroup_ops: bool,
) -> IpcResponse {
    if !allow_cgroup_ops {
        return IpcResponse::Ok;
    }
    if let Err(e) = check_cgroup_inode(cgroup, expected_ino) {
        return IpcResponse::Error {
            message: format!("{e:#}"),
        };
    }
    let clean_scope = match validate_attachable_scope(scope_cgroup, cred.uid) {
        Ok(s) => s,
        Err(e) => {
            return IpcResponse::Error {
                message: format!("{e:#}"),
            };
        }
    };
    let pids = if cred.uid != 0 {
        list_scope_pids_for_uid(&clean_scope, cred.uid)
    } else {
        list_scope_pids(&clean_scope)
    };
    let pids = match pids {
        Ok(p) => p,
        Err(e) => {
            return IpcResponse::Error {
                message: format!("{e:#}"),
            };
        }
    };
    if pids.is_empty() {
        return IpcResponse::Ok;
    }

    let mut moved = 0usize;
    let mut live_owned = 0usize;
    let mut last_err = None;
    for p in pids {
        let target = if cred.uid != 0 {
            match verify_owned_pid(p, cred.uid) {
                Ok(Some(vp)) if vp.is_still_alive() => vp,
                _ => continue,
            }
        } else {
            VerifiedOwnedPid {
                tgid: p,
                start_ticks: None,
                pidfd: None,
            }
        };
        live_owned += 1;
        match add_pid(cgroup, target.tgid) {
            Ok(()) => moved += 1,
            Err(e) => last_err = Some(e),
        }
    }
    if live_owned > 0 && moved == 0 {
        if let Some(err) = last_err {
            return IpcResponse::Error {
                message: format!("{err:#}"),
            };
        }
    }
    IpcResponse::Ok
}

pub fn sanitize_detach_target_for_peer<'a>(
    target_cgroup: &'a str,
    vpn_cgroup: &str,
    peer_uid: u32,
) -> Option<&'a str> {
    let clean = target_cgroup
        .trim()
        .trim_start_matches('/')
        .trim_end_matches('/');
    if clean.is_empty() || clean.contains("..") {
        return None;
    }
    if validate_relative_cgroup_path(clean).is_err() {
        return None;
    }
    let vpn_clean = vpn_cgroup
        .trim()
        .trim_start_matches('/')
        .trim_end_matches('/');
    if clean == vpn_clean || clean.starts_with(&format!("{vpn_clean}/")) {
        return None;
    }
    if Path::new(clean).file_name().and_then(|s| s.to_str()) == Some("rusty-vpnclient-tray.service")
    {
        return None;
    }
    if peer_uid != 0 && !clean.starts_with(&format!("user.slice/user-{peer_uid}.slice/")) {
        return None;
    }
    Some(clean)
}

#[allow(clippy::too_many_arguments)]
pub fn detach_pid_checked(
    vpn_cgroup: &str,
    cred: PeerCred,
    pid: u32,
    tree: bool,
    target_cgroup: &str,
    fallback_cgroup: Option<&str>,
    allowed_uid: u32,
    allow_cgroup_ops: bool,
) -> IpcResponse {
    if !allow_cgroup_ops {
        return IpcResponse::Ok;
    }
    let root_pid = if cred.uid != 0 {
        match verify_owned_pid(pid, cred.uid) {
            Ok(Some(vp)) if vp.is_still_alive() => vp.tgid,
            Ok(Some(_)) | Ok(None) => {
                return IpcResponse::Error {
                    message: format!(
                        "permission denied: PID {pid} is not solely owned by UID {}",
                        cred.uid
                    ),
                };
            }
            Err(e) => {
                return IpcResponse::Error {
                    message: format!("{e:#}"),
                };
            }
        }
    } else {
        pid_tgid(pid).unwrap_or(pid)
    };

    if !is_pid_in_vpn_cgroup(root_pid, vpn_cgroup) {
        return IpcResponse::Error {
            message: format!(
                "permission denied: PID {root_pid} is not inside VPN cgroup '{vpn_cgroup}'"
            ),
        };
    }

    let raw_pids = if tree {
        collect_process_tree(root_pid)
    } else {
        vec![root_pid]
    };

    let pids: Vec<u32> = raw_pids
        .into_iter()
        .filter(|&p| {
            if !is_pid_in_vpn_cgroup(p, vpn_cgroup) {
                return false;
            }
            if cred.uid != 0 {
                matches!(verify_owned_pid(p, cred.uid), Ok(Some(vp)) if vp.is_still_alive())
            } else {
                true
            }
        })
        .collect();
    if pids.is_empty() {
        return IpcResponse::Ok;
    }

    let preferred =
        sanitize_detach_target_for_peer(target_cgroup, vpn_cgroup, cred.uid).or(fallback_cgroup);
    match crate::net::cgroup::detach_pids_from(&pids, Some(vpn_cgroup), preferred, allowed_uid) {
        Ok(_) => IpcResponse::Ok,
        Err(e) => IpcResponse::Error {
            message: format!("{e:#}"),
        },
    }
}
