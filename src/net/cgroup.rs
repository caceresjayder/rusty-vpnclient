use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::{validate_cgroup_name, write_private_atomic};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidUids {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
}

impl PidUids {
    pub fn is_strictly_owned_by(self, uid: u32) -> bool {
        self.ruid == uid && self.euid == uid && self.suid == uid && self.fsuid == uid
    }
}

struct VerifiedProc {
    tgid: u32,
    start_ticks: u64,
    pidfd: Option<OwnedFd>,
}

impl VerifiedProc {
    fn is_still_alive(&self) -> bool {
        match self.pidfd {
            Some(ref fd) => pidfd_is_alive(fd),
            None => pid_start_ticks(self.tgid).ok() == Some(self.start_ticks),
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
        // SAFETY: `SYS_pidfd_open` returned a fresh owned file descriptor.
        return PidfdOpen::Opened(unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) });
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(e) if e == libc::ESRCH => PidfdOpen::Exited,
        Some(e) if e == libc::ENOSYS || e == libc::EPERM || e == libc::EINVAL => {
            PidfdOpen::Unsupported
        }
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

fn parse_status_tgid_and_uids(status: &str) -> (Option<u32>, Option<PidUids>) {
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
    (tgid, uids)
}

fn read_proc_status_pair(pid: u32) -> Result<(u32, PidUids)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("process {pid} not found or unreadable"))?;
    let (tgid, uids) = parse_status_tgid_and_uids(&status);
    let tgid = tgid.with_context(|| format!("could not determine Tgid of PID {pid}"))?;
    let uids = uids.with_context(|| format!("could not determine UIDs of PID {pid}"))?;
    Ok((tgid, uids))
}

fn verify_live_proc(
    pid: u32,
    allowed_uid: u32,
    expected_start_ticks: Option<u64>,
) -> Option<VerifiedProc> {
    let pidfd = match open_pidfd(pid) {
        PidfdOpen::Opened(fd) => Some(fd),
        PidfdOpen::Exited => return None,
        PidfdOpen::Unsupported => None,
    };
    let (tgid, uids) = read_proc_status_pair(pid).ok()?;
    if !uids.is_strictly_owned_by(allowed_uid) {
        return None;
    }
    let start_ticks = pid_start_ticks(pid).ok()?;
    if let Some(exp) = expected_start_ticks {
        if start_ticks != exp {
            return None;
        }
    }
    if let Some(ref fd) = pidfd {
        if !pidfd_is_alive(fd) {
            return None;
        }
    }
    Some(VerifiedProc {
        tgid,
        start_ticks,
        pidfd,
    })
}

/// Validates a relative cgroup v2 path using `Component::Normal` only (rejecting `..`, `.`,
/// absolute roots, prefixes, empty strings, and NUL bytes).
pub fn validate_relative_cgroup_path(rel_cgroup: &str) -> Result<PathBuf> {
    if rel_cgroup.bytes().any(|b| b == 0) {
        bail!("invalid relative cgroup path '{rel_cgroup}': contains NUL byte");
    }
    let clean = rel_cgroup.trim().trim_start_matches('/');
    if clean.is_empty() {
        bail!("invalid relative cgroup path '{rel_cgroup}': cannot be empty");
    }
    let path = Path::new(clean);
    let mut out = PathBuf::new();
    let mut count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                out.push(part);
                count += 1;
            }
            _ => bail!("invalid relative cgroup path '{rel_cgroup}': must contain only normal path components"),
        }
    }
    if count == 0 {
        bail!("invalid relative cgroup path '{rel_cgroup}'");
    }
    Ok(out)
}

fn cgroup_path_matches_uid_scope(rel_path: &Path, allowed_uid: u32) -> bool {
    let mut comps = rel_path.components();
    let expected_user_slice = format!("user-{allowed_uid}.slice");
    matches!(
        (comps.next(), comps.next()),
        (
            Some(Component::Normal(first)),
            Some(Component::Normal(second)),
        ) if first == "user.slice" && second == expected_user_slice.as_str()
    )
}

pub fn cgroup_dir(name: &str) -> Result<PathBuf> {
    validate_cgroup_name(name)?;
    Ok(Path::new(CGROUP_ROOT).join(name))
}

pub fn ensure_cgroup(name: &str) -> Result<PathBuf> {
    let dir = cgroup_dir(name)?;
    if !dir.exists() {
        fs::create_dir(&dir)
            .with_context(|| format!("failed creating cgroup directory {}", dir.display()))?;
    }
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
    Ok(dir)
}

pub fn add_pid(name: &str, pid: u32) -> Result<()> {
    let procs_path = cgroup_dir(name)?.join("cgroup.procs");
    fs::write(&procs_path, format!("{pid}\n"))
        .with_context(|| format!("failed adding PID {pid} to {}", procs_path.display()))?;
    Ok(())
}

pub fn cgroup_inode(name: &str) -> Result<u64> {
    let dir = cgroup_dir(name)?;
    let meta = fs::metadata(&dir)
        .with_context(|| format!("failed reading cgroup metadata {}", dir.display()))?;
    Ok(meta.ino())
}

fn collect_dir_pids_recursive(
    dir: &Path,
    seen: &mut HashSet<u32>,
    out: &mut Vec<u32>,
) -> Result<()> {
    let procs_path = dir.join("cgroup.procs");
    match fs::read_to_string(&procs_path) {
        Ok(content) => {
            for line in content.lines() {
                if let Ok(pid) = line.trim().parse::<u32>() {
                    if seen.insert(pid) {
                        out.push(pid);
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| format!("failed reading {}", procs_path.display()));
        }
    }
    match fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    collect_dir_pids_recursive(&p, seen, out)?;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {}
    }
    Ok(())
}

pub fn list_pids(name: &str) -> Result<Vec<u32>> {
    let dir = cgroup_dir(name)?;
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut pids = Vec::new();
    collect_dir_pids_recursive(&dir, &mut seen, &mut pids)?;
    Ok(pids)
}

/// Recursively lists unique PIDs inside a validated relative cgroup v2 directory path.
pub fn list_scope_pids(rel_cgroup: &str) -> Result<Vec<u32>> {
    let rel = validate_relative_cgroup_path(rel_cgroup)?;
    let dir = Path::new(CGROUP_ROOT).join(rel);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut pids = Vec::new();
    collect_dir_pids_recursive(&dir, &mut seen, &mut pids)?;
    Ok(pids)
}

/// Recursively lists unique PIDs strictly owned by `allowed_uid` inside a validated
/// relative cgroup v2 directory path scoped to `allowed_uid`.
pub fn list_scope_pids_for_uid(rel_cgroup: &str, allowed_uid: u32) -> Result<Vec<u32>> {
    let rel = validate_relative_cgroup_path(rel_cgroup)?;
    if !cgroup_path_matches_uid_scope(&rel, allowed_uid) {
        bail!("relative cgroup path '{rel_cgroup}' is outside user-{allowed_uid}.slice");
    }
    let dir = Path::new(CGROUP_ROOT).join(rel);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut pids = Vec::new();
    collect_dir_pids_recursive(&dir, &mut seen, &mut pids)?;
    pids.retain(|&pid| pid_is_strictly_owned_by(pid, allowed_uid).unwrap_or(false));
    Ok(pids)
}

pub fn list_procs(name: &str) -> Result<Vec<ProcInfo>> {
    let pids = list_pids(name)?;
    let mut out = Vec::with_capacity(pids.len());
    for pid in pids {
        let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "<exited>".to_string());
        let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
            .map(|bytes| {
                let parts: Vec<String> = bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect();
                parts.join(" ")
            })
            .unwrap_or_default();
        out.push(ProcInfo { pid, comm, cmdline });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrackedProc {
    pub pid: u32,
    pub start_ticks: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrackedProcStore {
    #[serde(default)]
    pub by_cgroup: HashMap<String, Vec<TrackedProc>>,
}

/// Parses field 22 (`starttime`) from a `/proc/<pid>/stat` line, safely skipping
/// `(comm)` even if `comm` contains spaces or parentheses.
pub fn parse_stat_start_ticks(stat_content: &str) -> Option<u64> {
    let rparen = stat_content.rfind(')')?;
    let after = stat_content.get(rparen + 1..)?.trim_start();
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

pub fn pid_start_ticks(pid: u32) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .with_context(|| format!("failed reading /proc/{pid}/stat"))?;
    parse_stat_start_ticks(&stat)
        .with_context(|| format!("failed parsing starttime from /proc/{pid}/stat"))
}

pub fn tracked_procs_path_for_socket(socket_path: &Path) -> PathBuf {
    socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/run/rusty-vpnclient"))
        .join("tracked-procs.json")
}

const MAX_TRACKED_PROCS_BYTES: usize = 1024 * 1024;

fn read_tracked_procs_file(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_TRACKED_PROCS_BYTES as u64 {
        return None;
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_TRACKED_PROCS_BYTES));
    file.take((MAX_TRACKED_PROCS_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_TRACKED_PROCS_BYTES {
        return None;
    }
    Some(buf)
}

pub fn load_tracked_procs(path: &Path) -> TrackedProcStore {
    read_tracked_procs_file(path)
        .and_then(|bytes| serde_json::from_slice::<TrackedProcStore>(&bytes).ok())
        .unwrap_or_default()
}

pub fn save_tracked_procs(path: &Path, store: &TrackedProcStore) -> Result<()> {
    let json =
        serde_json::to_string_pretty(store).context("failed serializing tracked process store")?;
    write_private_atomic(path, json.as_bytes(), None)
}

/// Captures `(pid, start_ticks)` for every strictly `allowed_uid`-owned process in `cgroup`,
/// pinning each PID with `pidfd_open` where supported.
pub fn snapshot_cgroup_tracked_procs(cgroup: &str, allowed_uid: u32) -> Vec<TrackedProc> {
    let Ok(pids) = list_pids(cgroup) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for pid in pids {
        if let Some(vp) = verify_live_proc(pid, allowed_uid, None) {
            if vp.is_still_alive() {
                let entry = TrackedProc {
                    pid,
                    start_ticks: vp.start_ticks,
                };
                if seen.insert(entry.clone()) {
                    out.push(entry);
                }
            }
        }
    }
    out
}

fn filter_surviving_verified_procs(
    tracked: &[TrackedProc],
    allowed_uid: u32,
) -> Vec<(TrackedProc, VerifiedProc)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tp in tracked {
        if let Some(vp) = verify_live_proc(tp.pid, allowed_uid, Some(tp.start_ticks)) {
            if vp.is_still_alive() && seen.insert(tp.clone()) {
                out.push((tp.clone(), vp));
            }
        }
    }
    out
}

/// Keeps only remembered `(pid, start_ticks)` entries whose live process still exists,
/// matches the recorded start time (preventing PID reuse collisions), and is strictly
/// owned by `allowed_uid`.
pub fn filter_surviving_tracked_procs(
    tracked: &[TrackedProc],
    allowed_uid: u32,
) -> Vec<TrackedProc> {
    filter_surviving_verified_procs(tracked, allowed_uid)
        .into_iter()
        .map(|(tp, _)| tp)
        .collect()
}

fn collect_verified_root_tree<F>(
    root: &TrackedProc,
    root_vp: &VerifiedProc,
    walked_pids: &mut HashSet<u32>,
    cached_ppid_children: &mut Option<HashMap<u32, Vec<u32>>>,
    collect_fn: F,
) -> Option<Vec<u32>>
where
    F: FnOnce(u32, &mut HashSet<u32>, &mut Vec<u32>, &mut Option<HashMap<u32, Vec<u32>>>),
{
    if !root_vp.is_still_alive() {
        return None;
    }
    let mut tree = Vec::new();
    collect_fn(root.pid, walked_pids, &mut tree, cached_ppid_children);
    // Reject the entire subtree if the pinned root exited during traversal, preventing
    // PID reuse from pulling an unrelated process tree into the VPN cgroup.
    if !root_vp.is_still_alive() {
        for p in &tree {
            walked_pids.remove(p);
        }
        return None;
    }
    Some(tree)
}

fn reattach_tracked_procs_with<F, A>(
    allowed_uid: u32,
    mut already_in: HashSet<u32>,
    tracked: &[TrackedProc],
    mut collect_fn: F,
    mut attach_fn: A,
) -> (usize, Vec<TrackedProc>)
where
    F: FnMut(u32, &mut HashSet<u32>, &mut Vec<u32>, &mut Option<HashMap<u32, Vec<u32>>>),
    A: FnMut(u32) -> Result<()>,
{
    let mut surviving_seen = HashSet::new();
    let mut surviving = Vec::new();
    let mut reattached = 0usize;

    for &pid in &already_in {
        if let Some(vp) = verify_live_proc(pid, allowed_uid, None) {
            if vp.is_still_alive() {
                let entry = TrackedProc {
                    pid,
                    start_ticks: vp.start_ticks,
                };
                if surviving_seen.insert(entry.clone()) {
                    surviving.push(entry);
                }
            }
        }
    }

    let mut walked_pids = HashSet::new();
    let mut tgid_seen = HashSet::new();
    let mut cached_ppid_children: Option<HashMap<u32, Vec<u32>>> = None;

    for (root, root_vp) in filter_surviving_verified_procs(tracked, allowed_uid) {
        let Some(tree) = collect_verified_root_tree(
            &root,
            &root_vp,
            &mut walked_pids,
            &mut cached_ppid_children,
            &mut collect_fn,
        ) else {
            continue;
        };
        for p in tree {
            let owned_vp;
            let vp = if p == root.pid {
                if !root_vp.is_still_alive() {
                    break;
                }
                &root_vp
            } else {
                let Some(v) = verify_live_proc(p, allowed_uid, None) else {
                    continue;
                };
                owned_vp = v;
                &owned_vp
            };
            let tgid = vp.tgid;
            if !tgid_seen.insert(tgid) {
                continue;
            }
            if already_in.contains(&tgid) {
                if vp.is_still_alive() {
                    let entry = TrackedProc {
                        pid: tgid,
                        start_ticks: vp.start_ticks,
                    };
                    if surviving_seen.insert(entry.clone()) {
                        surviving.push(entry);
                    }
                }
                continue;
            }
            if !vp.is_still_alive() {
                continue;
            }
            if attach_fn(tgid).is_ok() && vp.is_still_alive() {
                if already_in.insert(tgid) {
                    reattached += 1;
                }
                let entry = TrackedProc {
                    pid: tgid,
                    start_ticks: vp.start_ticks,
                };
                if surviving_seen.insert(entry.clone()) {
                    surviving.push(entry);
                }
            }
        }
    }

    (reattached, surviving)
}

/// Re-attaches surviving remembered processes (and their live child trees) into `cgroup`,
/// deduplicating overlapping subtrees and verifying PID identity via `pidfd_open` + single
/// `/proc` reads. Returns `(newly_reattached_count, surviving_entries)`.
pub fn reattach_tracked_procs(
    cgroup: &str,
    allowed_uid: u32,
    tracked: &[TrackedProc],
) -> (usize, Vec<TrackedProc>) {
    let already_in: HashSet<u32> = list_pids(cgroup).unwrap_or_default().into_iter().collect();
    reattach_tracked_procs_with(
        allowed_uid,
        already_in,
        tracked,
        collect_process_tree_into,
        |tgid| add_pid(cgroup, tgid),
    )
}

pub fn pid_uids(pid: u32) -> Result<PidUids> {
    let (_, uids) = read_proc_status_pair(pid)?;
    Ok(uids)
}

pub fn pid_owner_uid(pid: u32) -> Result<u32> {
    Ok(pid_uids(pid)?.ruid)
}

/// Returns true only when RUID, EUID, SUID, and FSUID all equal `uid` (rejects setuid-root processes).
pub fn pid_is_strictly_owned_by(pid: u32, uid: u32) -> Result<bool> {
    Ok(pid_uids(pid)?.is_strictly_owned_by(uid))
}

/// Returns the thread-group leader PID (`Tgid`) for `pid` from `/proc/<pid>/status`.
pub fn pid_tgid(pid: u32) -> Result<u32> {
    let (tgid, _) = read_proc_status_pair(pid)?;
    Ok(tgid)
}

/// Reads `/proc/<pid>/cgroup` and returns the relative cgroup v2 path (without leading `/`).
pub fn pid_cgroup_path(pid: u32) -> Option<String> {
    let content = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in content.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let trimmed = rel.trim().trim_start_matches('/');
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Collects `root_pid` and all descendant PIDs via `/proc/<pid>/task/*/children`,
/// falling back to an `O(total_pids)` `/proc/*/stat` PPID adjacency map if `children` is unavailable.
pub fn collect_process_tree(root_pid: u32) -> Vec<u32> {
    let mut visited = HashSet::new();
    let mut order = Vec::new();
    let mut cached_map = None;
    collect_process_tree_into(root_pid, &mut visited, &mut order, &mut cached_map);
    order
}

fn collect_process_tree_into(
    root_pid: u32,
    visited: &mut HashSet<u32>,
    order: &mut Vec<u32>,
    cached_ppid_map: &mut Option<HashMap<u32, Vec<u32>>>,
) {
    if !visited.insert(root_pid) {
        return;
    }
    let start_idx = order.len();
    let mut queue = VecDeque::new();
    queue.push_back(root_pid);

    let mut used_fallback = false;
    while let Some(pid) = queue.pop_front() {
        order.push(pid);
        match read_direct_children_procfs(pid) {
            ChildrenRead::Ok(children) => {
                for child in children {
                    if visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
            ChildrenRead::Exited => {}
            ChildrenRead::Unsupported => {
                used_fallback = true;
            }
        }
    }

    if used_fallback {
        let children_map = cached_ppid_map.get_or_insert_with(scan_proc_ppid_children);
        let mut idx = start_idx;
        while idx < order.len() {
            let parent = order[idx];
            if let Some(children) = children_map.get(&parent) {
                for &child in children {
                    if visited.insert(child) {
                        order.push(child);
                    }
                }
            }
            idx += 1;
        }
    }
}

enum ChildrenRead {
    Ok(Vec<u32>),
    Exited,
    Unsupported,
}

fn read_direct_children_procfs(pid: u32) -> ChildrenRead {
    let task_dir = format!("/proc/{pid}/task");
    let entries = match fs::read_dir(&task_dir) {
        Ok(e) => e,
        Err(_) => return ChildrenRead::Exited,
    };
    let mut children = Vec::new();
    let mut any_children_file = false;
    let mut any_task_entry = false;
    for entry in entries.flatten() {
        any_task_entry = true;
        let p = entry.path().join("children");
        if let Ok(content) = fs::read_to_string(&p) {
            any_children_file = true;
            for tok in content.split_whitespace() {
                if let Ok(cpid) = tok.parse::<u32>() {
                    children.push(cpid);
                }
            }
        }
    }
    if any_children_file {
        ChildrenRead::Ok(children)
    } else if !any_task_entry {
        ChildrenRead::Exited
    } else {
        ChildrenRead::Unsupported
    }
}

fn scan_proc_ppid_children() -> HashMap<u32, Vec<u32>> {
    let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if let Ok(stat) = fs::read_to_string(entry.path().join("stat")) {
            if let Some(rparen) = stat.rfind(')') {
                let after = stat[rparen + 1..].trim_start();
                let mut fields = after.split_whitespace();
                let _state = fields.next();
                if let Some(ppid_str) = fields.next() {
                    if let Ok(ppid) = ppid_str.parse::<u32>() {
                        map.entry(ppid).or_default().push(pid);
                    }
                }
            }
        }
    }
    map
}

/// Checks whether `dir` is a valid cgroup v2 leaf (or root) destination for detaching processes.
pub fn is_valid_detach_dir(dir: &Path, exclude_vpn_cgroup: Option<&str>) -> bool {
    is_valid_detach_dir_under(Path::new(CGROUP_ROOT), dir, exclude_vpn_cgroup)
}

fn is_valid_detach_dir_under(root: &Path, dir: &Path, exclude_vpn_cgroup: Option<&str>) -> bool {
    if let Some(vpn) = exclude_vpn_cgroup.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(rel_vpn) = validate_relative_cgroup_path(vpn) {
            let vpn_dir = root.join(rel_vpn);
            if dir == vpn_dir || dir.starts_with(&vpn_dir) {
                return false;
            }
        }
    }
    if dir.file_name().and_then(|s| s.to_str()) == Some("rusty-vpnclient-tray.service") {
        return false;
    }
    if !dir.join("cgroup.procs").exists() {
        return false;
    }
    if dir == root {
        return true;
    }
    if let Ok(ctrl) = fs::read_to_string(dir.join("cgroup.subtree_control")) {
        if !ctrl.trim().is_empty() {
            return false;
        }
    }
    if let Ok(cg_type) = fs::read_to_string(dir.join("cgroup.type")) {
        let t = cg_type.trim();
        if t == "threaded" || t == "domain invalid" {
            return false;
        }
    }
    if let Ok(freeze) = fs::read_to_string(dir.join("cgroup.freeze")) {
        if freeze.trim() == "1" {
            return false;
        }
    }
    true
}

fn session_scope_id(path: &Path) -> u64 {
    path.parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .and_then(|s| s.strip_prefix("session-"))
        .and_then(|s| s.strip_suffix(".scope"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Returns ordered candidate `cgroup.procs` destinations for detaching PIDs out of the VPN cgroup:
/// 1. `preferred_rel` (if valid and scoped to `fallback_uid`)
/// 2. `user@{fallback_uid}.service/init.scope` (avoids SIGKILL on unrelated session logout)
/// 3. Active `session-*.scope` (newest numeric ID first)
/// 4. Empty `session-*.scope` (newest numeric ID first)
/// 5. Root cgroup (`/sys/fs/cgroup/cgroup.procs`) as last resort so detached PIDs aren't stranded
pub fn resolve_detach_candidates(
    preferred_rel: Option<&str>,
    exclude_vpn_cgroup: Option<&str>,
    fallback_uid: u32,
) -> Vec<PathBuf> {
    resolve_detach_candidates_under(
        Path::new(CGROUP_ROOT),
        preferred_rel,
        exclude_vpn_cgroup,
        fallback_uid,
    )
}

fn resolve_detach_candidates_under(
    root: &Path,
    preferred_rel: Option<&str>,
    exclude_vpn_cgroup: Option<&str>,
    fallback_uid: u32,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };

    if let Some(rel_raw) = preferred_rel {
        if let Ok(rel) = validate_relative_cgroup_path(rel_raw) {
            if cgroup_path_matches_uid_scope(&rel, fallback_uid) {
                let dir = root.join(rel);
                if is_valid_detach_dir_under(root, &dir, exclude_vpn_cgroup) {
                    push_unique(dir.join("cgroup.procs"));
                }
            }
        }
    }

    let user_slice_dir = root
        .join("user.slice")
        .join(format!("user-{fallback_uid}.slice"));
    // Prefer the persistent user manager scope over an arbitrary unrelated login session.
    let init_scope = user_slice_dir
        .join(format!("user@{fallback_uid}.service"))
        .join("init.scope");
    if is_valid_detach_dir_under(root, &init_scope, exclude_vpn_cgroup) {
        push_unique(init_scope.join("cgroup.procs"));
    }

    if let Ok(entries) = fs::read_dir(&user_slice_dir) {
        let mut active_sessions = Vec::new();
        let mut empty_sessions = Vec::new();
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if !(name.starts_with("session-") && name.ends_with(".scope")) {
                continue;
            }
            let dir = entry.path();
            if !is_valid_detach_dir_under(root, &dir, exclude_vpn_cgroup) {
                continue;
            }
            let procs = dir.join("cgroup.procs");
            let has_procs = fs::read_to_string(&procs)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if has_procs {
                active_sessions.push(procs);
            } else {
                empty_sessions.push(procs);
            }
        }
        active_sessions.sort_by(|a, b| session_scope_id(b).cmp(&session_scope_id(a)).then(a.cmp(b)));
        empty_sessions.sort_by(|a, b| session_scope_id(b).cmp(&session_scope_id(a)).then(a.cmp(b)));
        for p in active_sessions.into_iter().chain(empty_sessions) {
            push_unique(p);
        }
    }

    push_unique(root.join("cgroup.procs"));
    out
}

/// Resolves the highest-priority valid `cgroup.procs` target for detaching PIDs out of the VPN cgroup.
pub fn resolve_detach_target_procs(preferred_rel: Option<&str>, fallback_uid: u32) -> PathBuf {
    resolve_detach_candidates(preferred_rel, None, fallback_uid)
        .into_iter()
        .next()
        .unwrap_or_else(|| Path::new(CGROUP_ROOT).join("cgroup.procs"))
}

pub fn detach_pids_from(
    pids: &[u32],
    vpn_cgroup: Option<&str>,
    preferred_rel: Option<&str>,
    fallback_uid: u32,
) -> Result<usize> {
    let candidates = resolve_detach_candidates(preferred_rel, vpn_cgroup, fallback_uid);
    let mut moved = 0usize;
    let mut failures = Vec::new();

    for &pid in pids {
        let mut last_err: Option<std::io::Error> = None;
        let mut handled = false;
        for target in &candidates {
            match fs::write(target, format!("{pid}\n")) {
                Ok(()) => {
                    moved += 1;
                    handled = true;
                    break;
                }
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                    handled = true;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        if !handled {
            if let Some(err) = last_err {
                failures.push(format!("PID {pid}: {err}"));
            }
        }
    }

    if !failures.is_empty() {
        bail!("failed detaching process(es): {}", failures.join("; "));
    }
    Ok(moved)
}

pub fn detach_pids(pids: &[u32], preferred_rel: Option<&str>, fallback_uid: u32) -> Result<()> {
    let _ = detach_pids_from(pids, None, preferred_rel, fallback_uid)?;
    Ok(())
}

fn remove_cgroup_subdirs_post_order(dir: &Path) -> std::io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            remove_cgroup_subdirs_post_order(&p)?;
            match fs::remove_dir(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

pub fn remove_cgroup(name: &str, fallback_rel: Option<&str>, fallback_uid: u32) -> Result<()> {
    let dir = cgroup_dir(name)?;
    if !dir.exists() {
        return Ok(());
    }

    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..15 {
        let mut detach_err: Option<anyhow::Error> = None;
        if let Ok(pids) = list_pids(name) {
            if !pids.is_empty() {
                if let Err(e) = detach_pids_from(&pids, Some(name), fallback_rel, fallback_uid) {
                    detach_err = Some(e);
                }
            }
        }

        let _ = remove_cgroup_subdirs_post_order(&dir);
        match fs::remove_dir(&dir) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                last_err = Some(detach_err.unwrap_or_else(|| {
                    anyhow::anyhow!("failed removing cgroup {}: {e}", dir.display())
                }));
            }
        }

        if attempt + 1 < 15 {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }

    match last_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pid_uids_and_strict_ownership_self() {
        let me = std::process::id();
        let my_uid = unsafe { libc::getuid() };
        let uids = pid_uids(me).unwrap();
        assert_eq!(uids.ruid, my_uid);
        assert_eq!(pid_owner_uid(me).unwrap(), my_uid);
        assert!(pid_is_strictly_owned_by(me, my_uid).unwrap());
        assert_eq!(pid_tgid(me).unwrap(), me);

        let vp = verify_live_proc(me, my_uid, None).unwrap();
        assert_eq!(vp.tgid, me);
        assert!(vp.is_still_alive());
    }

    #[test]
    fn test_validate_relative_cgroup_path_and_uid_scope() {
        assert!(validate_relative_cgroup_path("user.slice/user-1000.slice/app.scope").is_ok());
        assert!(validate_relative_cgroup_path("/user.slice/user-1000.slice/app.scope").is_ok());
        assert!(validate_relative_cgroup_path("foo/../bar").is_err());
        assert!(validate_relative_cgroup_path("./app.scope").is_err());
        assert!(validate_relative_cgroup_path("").is_err());
        assert!(validate_relative_cgroup_path("bad\0path").is_err());

        let other = Path::new("user.slice/user-2000.slice/session-1.scope");
        let own = Path::new("user.slice/user-1000.slice/session-1.scope");
        let own_app =
            Path::new("user.slice/user-1000.slice/user@1000.service/app.slice/snap.foo.scope");
        assert!(!cgroup_path_matches_uid_scope(other, 1000));
        assert!(cgroup_path_matches_uid_scope(own, 1000));
        assert!(cgroup_path_matches_uid_scope(own_app, 1000));

        // Fail closed outside user.slice/user-<uid>.slice.
        for outside in [
            "user.slice",
            "system.slice/sshd.service",
            "machine.slice/vm.scope",
            "init.scope",
            "rusty-vpnclient-other",
            "",
        ] {
            assert!(
                !cgroup_path_matches_uid_scope(Path::new(outside), 1000),
                "expected '{outside}' to be rejected"
            );
        }
    }

    #[test]
    fn test_resolve_detach_candidates_skips_non_leaf_and_unsafe_dirs() {
        let root = std::env::temp_dir().join(format!(
            "rusty-vpnclient-cgroup-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("cgroup.procs"), "").unwrap();
        fs::write(root.join("cgroup.subtree_control"), "cpu memory pids\n").unwrap();

        let vpn = root.join("rusty-vpnclient");
        fs::create_dir_all(&vpn).unwrap();
        fs::write(vpn.join("cgroup.procs"), "1234\n").unwrap();

        let user_slice = root.join("user.slice/user-1000.slice");
        fs::create_dir_all(&user_slice).unwrap();
        fs::write(user_slice.join("cgroup.procs"), "").unwrap();
        fs::write(
            user_slice.join("cgroup.subtree_control"),
            "cpu memory pids\n",
        )
        .unwrap();

        let other_sess = root.join("user.slice/user-2000.slice/session-9.scope");
        fs::create_dir_all(&other_sess).unwrap();
        fs::write(other_sess.join("cgroup.procs"), "").unwrap();

        let tray = user_slice.join("user@1000.service/app.slice/rusty-vpnclient-tray.service");
        fs::create_dir_all(&tray).unwrap();
        fs::write(tray.join("cgroup.procs"), "555\n").unwrap();
        fs::write(tray.join("cgroup.subtree_control"), "").unwrap();

        let threaded = user_slice.join("threaded.scope");
        fs::create_dir_all(&threaded).unwrap();
        fs::write(threaded.join("cgroup.procs"), "").unwrap();
        fs::write(threaded.join("cgroup.type"), "threaded\n").unwrap();

        let sess1 = user_slice.join("session-1.scope");
        fs::create_dir_all(&sess1).unwrap();
        fs::write(sess1.join("cgroup.procs"), "").unwrap();
        fs::write(sess1.join("cgroup.subtree_control"), "").unwrap();

        let sess3 = user_slice.join("session-3.scope");
        fs::create_dir_all(&sess3).unwrap();
        fs::write(sess3.join("cgroup.procs"), "999\n").unwrap();
        fs::write(sess3.join("cgroup.subtree_control"), "").unwrap();

        let cands = resolve_detach_candidates_under(
            &root,
            Some("user.slice/user-1000.slice"),
            Some("rusty-vpnclient"),
            1000,
        );
        assert_eq!(
            cands,
            vec![
                sess3.join("cgroup.procs"),
                sess1.join("cgroup.procs"),
                root.join("cgroup.procs"),
            ]
        );

        // Preferred path from another UID slice must be ignored.
        let cross_uid = resolve_detach_candidates_under(
            &root,
            Some("user.slice/user-2000.slice/session-9.scope"),
            Some("rusty-vpnclient"),
            1000,
        );
        assert!(!cross_uid.contains(&other_sess.join("cgroup.procs")));

        // When user@1000.service/init.scope exists, it is preferred ahead of unrelated session scopes.
        let init_scope = user_slice.join("user@1000.service/init.scope");
        fs::create_dir_all(&init_scope).unwrap();
        fs::write(init_scope.join("cgroup.procs"), "101\n").unwrap();
        let with_init = resolve_detach_candidates_under(
            &root,
            None,
            Some("rusty-vpnclient"),
            1000,
        );
        assert_eq!(with_init[0], init_scope.join("cgroup.procs"));

        assert!(!is_valid_detach_dir_under(
            &root,
            &tray,
            Some("rusty-vpnclient")
        ));
        assert!(!is_valid_detach_dir_under(
            &root,
            &vpn,
            Some("rusty-vpnclient")
        ));
        assert!(!is_valid_detach_dir_under(
            &root,
            &threaded,
            Some("rusty-vpnclient")
        ));

        let vpn_sub = vpn.join("sub");
        fs::create_dir_all(&vpn_sub).unwrap();
        fs::write(vpn_sub.join("cgroup.procs"), "1234\n5678\n").unwrap();
        let mut seen = HashSet::new();
        let mut collected = Vec::new();
        collect_dir_pids_recursive(&vpn, &mut seen, &mut collected).unwrap();
        assert_eq!(collected, vec![1234, 5678]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_tracked_procs_stat_parsing_filtering_and_store_roundtrip() {
        let normal = "101 (bash) S 100 101 101 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 1 0";
        assert_eq!(parse_stat_start_ticks(normal), Some(987654));

        let tricky = "202 (Web Content (1)) S 100 202 202 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 123456789 1 1 0";
        assert_eq!(parse_stat_start_ticks(tricky), Some(123456789));
        assert_eq!(parse_stat_start_ticks("broken line"), None);

        let me = std::process::id();
        let my_uid = unsafe { libc::getuid() };
        let st1 = pid_start_ticks(me).unwrap();
        let st2 = pid_start_ticks(me).unwrap();
        assert_eq!(st1, st2);

        let entries = vec![
            TrackedProc {
                pid: me,
                start_ticks: st1,
            },
            TrackedProc {
                pid: me,
                start_ticks: st1.wrapping_add(1),
            },
            TrackedProc {
                pid: u32::MAX,
                start_ticks: 1,
            },
        ];
        assert_eq!(
            filter_surviving_tracked_procs(&entries, my_uid),
            vec![TrackedProc {
                pid: me,
                start_ticks: st1,
            }]
        );
        assert!(filter_surviving_tracked_procs(&entries, my_uid.saturating_add(1)).is_empty());

        let dir = std::env::temp_dir().join(format!("rvpn-tracked-store-test-{}", me));
        let _ = fs::remove_dir_all(&dir);
        let sock = dir.join("control.sock");
        let path = tracked_procs_path_for_socket(&sock);
        let mut store = TrackedProcStore::default();
        store.by_cgroup.insert(
            "rusty-vpnclient".into(),
            vec![TrackedProc {
                pid: me,
                start_ticks: st1,
            }],
        );
        save_tracked_procs(&path, &store).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = load_tracked_procs(&path);
        assert_eq!(
            loaded.by_cgroup.get("rusty-vpnclient").unwrap(),
            &vec![TrackedProc {
                pid: me,
                start_ticks: st1,
            }]
        );

        // Symlinks and oversized files must be rejected cleanly.
        let link_path = dir.join("tracked-link.json");
        std::os::unix::fs::symlink(&path, &link_path).unwrap();
        assert!(load_tracked_procs(&link_path).by_cgroup.is_empty());

        let big_path = dir.join("tracked-big.json");
        fs::write(&big_path, vec![b' '; MAX_TRACKED_PROCS_BYTES + 1]).unwrap();
        assert!(load_tracked_procs(&big_path).by_cgroup.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_reattach_tracked_procs_retains_root_pin_and_dedups() {
        let me = std::process::id();
        let my_uid = unsafe { libc::getuid() };
        let my_start = pid_start_ticks(me).unwrap();

        // 1. Wrong root start_ticks must skip collection and attachment entirely.
        let mut collected = false;
        let mut attached = Vec::new();
        let (re, surv) = reattach_tracked_procs_with(
            my_uid,
            HashSet::new(),
            &[TrackedProc {
                pid: me,
                start_ticks: my_start.wrapping_add(1),
            }],
            |_, _, _, _| collected = true,
            |pid| {
                attached.push(pid);
                Ok(())
            },
        );
        assert_eq!(re, 0);
        assert!(surv.is_empty());
        assert!(!collected);
        assert!(attached.is_empty());

        // 2. If the pinned root exits during tree collection, the entire subtree is rejected
        //    and walked_pids is rolled back.
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let child_pid = child.id();
        let child_start = pid_start_ticks(child_pid).unwrap();
        let child_vp = verify_live_proc(child_pid, my_uid, Some(child_start)).unwrap();
        let mut walked = HashSet::new();
        let mut cache = None;
        let tree_res = collect_verified_root_tree(
            &TrackedProc {
                pid: child_pid,
                start_ticks: child_start,
            },
            &child_vp,
            &mut walked,
            &mut cache,
            |root_pid, visited, order, _| {
                visited.insert(root_pid);
                order.push(root_pid);
                let _ = child.kill();
                let _ = child.wait();
            },
        );
        assert!(tree_res.is_none());
        assert!(walked.is_empty());

        // 3. Valid live root is reattached once even when listed multiple times / overlapping.
        let mut attached_live = Vec::new();
        let (re_live, surv_live) = reattach_tracked_procs_with(
            my_uid,
            HashSet::new(),
            &[
                TrackedProc {
                    pid: me,
                    start_ticks: my_start,
                },
                TrackedProc {
                    pid: me,
                    start_ticks: my_start,
                },
            ],
            |root_pid, visited, order, _| {
                if visited.insert(root_pid) {
                    order.push(root_pid);
                }
            },
            |pid| {
                attached_live.push(pid);
                Ok(())
            },
        );
        assert_eq!(re_live, 1);
        assert_eq!(attached_live, vec![me]);
        assert_eq!(
            surv_live,
            vec![TrackedProc {
                pid: me,
                start_ticks: my_start,
            }]
        );
    }
}
