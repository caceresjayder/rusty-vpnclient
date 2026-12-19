use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::validate_cgroup_name;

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
    if procs_path.exists() {
        let content = fs::read_to_string(&procs_path)
            .with_context(|| format!("failed reading {}", procs_path.display()))?;
        for line in content.lines() {
            if let Ok(pid) = line.trim().parse::<u32>() {
                if seen.insert(pid) {
                    out.push(pid);
                }
            }
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_dir_pids_recursive(&p, seen, out)?;
            }
        }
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

/// Recursively lists unique PIDs inside a relative cgroup v2 directory path (e.g. a Snap or Flatpak `.scope`).
pub fn list_scope_pids(rel_cgroup: &str) -> Result<Vec<u32>> {
    let clean = rel_cgroup.trim().trim_start_matches('/');
    if clean.is_empty() || clean.contains("..") {
        bail!("invalid relative cgroup path '{rel_cgroup}'");
    }
    let dir = Path::new(CGROUP_ROOT).join(clean);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut pids = Vec::new();
    collect_dir_pids_recursive(&dir, &mut seen, &mut pids)?;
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

pub fn load_tracked_procs(path: &Path) -> TrackedProcStore {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<TrackedProcStore>(&s).ok())
        .unwrap_or_default()
}

pub fn save_tracked_procs(path: &Path, store: &TrackedProcStore) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }
    let json =
        serde_json::to_string_pretty(store).context("failed serializing tracked process store")?;
    let tmp = path.with_file_name(format!(".tracked-procs.tmp.{}", std::process::id()));
    fs::write(&tmp, json).with_context(|| format!("failed writing {}", tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed setting 0600 permissions on {}", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("failed renaming {} to {}", tmp.display(), path.display()))?;
    Ok(())
}

/// Captures `(pid, start_ticks)` for every strictly `allowed_uid`-owned process in `cgroup`.
pub fn snapshot_cgroup_tracked_procs(cgroup: &str, allowed_uid: u32) -> Vec<TrackedProc> {
    let Ok(pids) = list_pids(cgroup) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for pid in pids {
        if !pid_is_strictly_owned_by(pid, allowed_uid).unwrap_or(false) {
            continue;
        }
        if let Ok(start_ticks) = pid_start_ticks(pid) {
            let entry = TrackedProc { pid, start_ticks };
            if seen.insert(entry.clone()) {
                out.push(entry);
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
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tp in tracked {
        if !pid_is_strictly_owned_by(tp.pid, allowed_uid).unwrap_or(false) {
            continue;
        }
        if pid_start_ticks(tp.pid).ok() == Some(tp.start_ticks) && seen.insert(tp.clone()) {
            out.push(tp.clone());
        }
    }
    out
}

/// Re-attaches surviving remembered processes (and their live child trees) into `cgroup`,
/// returning `(newly_reattached_count, surviving_entries)`.
pub fn reattach_tracked_procs(
    cgroup: &str,
    allowed_uid: u32,
    tracked: &[TrackedProc],
) -> (usize, Vec<TrackedProc>) {
    let mut already_in: HashSet<u32> = list_pids(cgroup).unwrap_or_default().into_iter().collect();
    let mut surviving_seen = HashSet::new();
    let mut surviving = Vec::new();
    let mut reattached = 0usize;

    let mut push_surviving = |pid: u32| {
        if let Ok(start_ticks) = pid_start_ticks(pid) {
            let entry = TrackedProc { pid, start_ticks };
            if surviving_seen.insert(entry.clone()) {
                surviving.push(entry);
            }
        }
    };

    for &pid in &already_in {
        if pid_is_strictly_owned_by(pid, allowed_uid).unwrap_or(false) {
            push_surviving(pid);
        }
    }

    for root in filter_surviving_tracked_procs(tracked, allowed_uid) {
        let mut tree_seen = HashSet::new();
        for p in collect_process_tree(root.pid) {
            let tgid = pid_tgid(p).unwrap_or(p);
            if !tree_seen.insert(tgid) {
                continue;
            }
            if !pid_is_strictly_owned_by(tgid, allowed_uid).unwrap_or(false) {
                continue;
            }
            if already_in.contains(&tgid) || add_pid(cgroup, tgid).is_ok() {
                if already_in.insert(tgid) {
                    reattached += 1;
                }
                push_surviving(tgid);
            }
        }
    }

    (reattached, surviving)
}

pub fn pid_uids(pid: u32) -> Result<PidUids> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("process {pid} not found or unreadable"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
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
                    return Ok(PidUids {
                        ruid,
                        euid,
                        suid,
                        fsuid,
                    });
                }
            }
        }
    }
    bail!("could not determine UIDs of PID {pid}");
}

pub fn pid_owner_uid(pid: u32) -> Result<u32> {
    Ok(pid_uids(pid)?.ruid)
}

/// Returns true only when RUID, EUID, SUID, and FSUID all equal `uid` (rejects setuid-root processes).
pub fn pid_is_strictly_owned_by(pid: u32, uid: u32) -> Result<bool> {
    let u = pid_uids(pid)?;
    Ok(u.ruid == uid && u.euid == uid && u.suid == uid && u.fsuid == uid)
}

/// Returns the thread-group leader PID (`Tgid`) for `pid` from `/proc/<pid>/status`.
pub fn pid_tgid(pid: u32) -> Result<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("process {pid} not found or unreadable"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            if let Ok(tgid) = rest.trim().parse::<u32>() {
                return Ok(tgid);
            }
        }
    }
    bail!("could not determine Tgid of PID {pid}");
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
/// falling back to scanning `/proc/*/stat` PPID if `children` is unavailable.
pub fn collect_process_tree(root_pid: u32) -> Vec<u32> {
    let mut visited = HashSet::new();
    let mut order = Vec::new();
    let mut queue = VecDeque::new();
    visited.insert(root_pid);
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
        let ppid_map = scan_proc_ppids();
        let mut idx = 0;
        while idx < order.len() {
            let parent = order[idx];
            for &(child, ppid) in &ppid_map {
                if ppid == parent && visited.insert(child) {
                    order.push(child);
                }
            }
            idx += 1;
        }
    }

    order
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

fn scan_proc_ppids() -> Vec<(u32, u32)> {
    let mut pairs = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pairs;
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
                        pairs.push((pid, ppid));
                    }
                }
            }
        }
    }
    pairs
}

/// Checks whether `dir` is a valid cgroup v2 leaf (or root) destination for detaching processes.
/// Rejects non-root domain parents with active `cgroup.subtree_control` (kernel `EBUSY`),
/// `threaded`/`domain invalid` cgroups (`EOPNOTSUPP`), frozen cgroups, the VPN cgroup itself,
/// and `rusty-vpnclient-tray.service` (which can be stopped during tray restarts/upgrades).
pub fn is_valid_detach_dir(dir: &Path, exclude_vpn_cgroup: Option<&str>) -> bool {
    is_valid_detach_dir_under(Path::new(CGROUP_ROOT), dir, exclude_vpn_cgroup)
}

fn is_valid_detach_dir_under(root: &Path, dir: &Path, exclude_vpn_cgroup: Option<&str>) -> bool {
    if let Some(vpn) = exclude_vpn_cgroup.map(str::trim).filter(|s| !s.is_empty()) {
        let vpn_dir = root.join(vpn.trim_start_matches('/'));
        if dir == vpn_dir || dir.starts_with(&vpn_dir) {
            return false;
        }
    }
    if dir.file_name().and_then(|s| s.to_str()) == Some("rusty-vpnclient-tray.service") {
        return false;
    }
    if !dir.join("cgroup.procs").exists() {
        return false;
    }
    if dir == root {
        // Root cgroup is exempt from cgroup v2's no-internal-processes constraint.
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

/// Returns ordered candidate `cgroup.procs` destinations for detaching PIDs out of the VPN cgroup,
/// guaranteed to end with the root cgroup (`/sys/fs/cgroup/cgroup.procs`).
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

    if let Some(rel) = preferred_rel {
        let clean = rel.trim().trim_start_matches('/');
        if !clean.is_empty() && !clean.contains("..") {
            let dir = root.join(clean);
            if is_valid_detach_dir_under(root, &dir, exclude_vpn_cgroup) {
                push_unique(dir.join("cgroup.procs"));
            }
        }
    }

    let user_slice_dir = root
        .join("user.slice")
        .join(format!("user-{fallback_uid}.slice"));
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
        active_sessions.sort();
        empty_sessions.sort();
        for p in active_sessions.into_iter().chain(empty_sessions) {
            push_unique(p);
        }
    }

    let init_scope = user_slice_dir
        .join(format!("user@{fallback_uid}.service"))
        .join("init.scope");
    if is_valid_detach_dir_under(root, &init_scope, exclude_vpn_cgroup) {
        push_unique(init_scope.join("cgroup.procs"));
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
                    // Process exited before migration.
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
    for entry in fs::read_dir(dir)?.flatten() {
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

        // VPN cgroup (must be excluded)
        let vpn = root.join("rusty-vpnclient");
        fs::create_dir_all(&vpn).unwrap();
        fs::write(vpn.join("cgroup.procs"), "1234\n").unwrap();

        // Non-leaf user slice (subtree_control non-empty -> must be skipped!)
        let user_slice = root.join("user.slice/user-1000.slice");
        fs::create_dir_all(&user_slice).unwrap();
        fs::write(user_slice.join("cgroup.procs"), "").unwrap();
        fs::write(
            user_slice.join("cgroup.subtree_control"),
            "cpu memory pids\n",
        )
        .unwrap();

        // Tray service unit (must be excluded)
        let tray = user_slice.join("user@1000.service/app.slice/rusty-vpnclient-tray.service");
        fs::create_dir_all(&tray).unwrap();
        fs::write(tray.join("cgroup.procs"), "555\n").unwrap();
        fs::write(tray.join("cgroup.subtree_control"), "").unwrap();

        // Threaded cgroup (must be rejected)
        let threaded = user_slice.join("threaded.scope");
        fs::create_dir_all(&threaded).unwrap();
        fs::write(threaded.join("cgroup.procs"), "").unwrap();
        fs::write(threaded.join("cgroup.type"), "threaded\n").unwrap();

        // Valid empty session-1.scope and active session-3.scope
        let sess1 = user_slice.join("session-1.scope");
        fs::create_dir_all(&sess1).unwrap();
        fs::write(sess1.join("cgroup.procs"), "").unwrap();
        fs::write(sess1.join("cgroup.subtree_control"), "").unwrap();

        let sess3 = user_slice.join("session-3.scope");
        fs::create_dir_all(&sess3).unwrap();
        fs::write(sess3.join("cgroup.procs"), "999\n").unwrap();
        fs::write(sess3.join("cgroup.subtree_control"), "").unwrap();

        // Preferred non-leaf `user-1000.slice` -> skipped, active session-3 picked first, then session-1, then root!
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

        // Preferred `rusty-vpnclient-tray.service` -> also skipped!
        assert!(!is_valid_detach_dir_under(
            &root,
            &tray,
            Some("rusty-vpnclient")
        ));
        // Preferred `rusty-vpnclient` -> skipped!
        assert!(!is_valid_detach_dir_under(
            &root,
            &vpn,
            Some("rusty-vpnclient")
        ));
        // Threaded -> skipped!
        assert!(!is_valid_detach_dir_under(
            &root,
            &threaded,
            Some("rusty-vpnclient")
        ));

        // Recursive PID collection across subdirs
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
        let _ = fs::remove_dir_all(&dir);
    }
}
