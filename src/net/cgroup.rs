#[cfg(target_os = "linux")]
use std::collections::{HashSet, VecDeque};
#[cfg(target_os = "linux")]
use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
}

#[cfg(target_os = "linux")]
mod linux_cgroup {
    use std::path::Path;

    use anyhow::{bail, Context};

    use super::*;
    use crate::config::validate_cgroup_name;

    const CGROUP_ROOT: &str = "/sys/fs/cgroup";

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
        Ok(dir)
    }

    pub fn add_pid(name: &str, pid: u32) -> Result<()> {
        let procs_path = cgroup_dir(name)?.join("cgroup.procs");
        fs::write(&procs_path, format!("{pid}\n"))
            .with_context(|| format!("failed adding PID {pid} to {}", procs_path.display()))?;
        Ok(())
    }

    pub fn list_pids(name: &str) -> Result<Vec<u32>> {
        let procs_path = cgroup_dir(name)?.join("cgroup.procs");
        if !procs_path.exists() {
            return Ok(Vec::new());
        }
        let content = fs::read_to_string(&procs_path)
            .with_context(|| format!("failed reading {}", procs_path.display()))?;
        let mut pids = Vec::new();
        for line in content.lines() {
            if let Ok(pid) = line.trim().parse::<u32>() {
                pids.push(pid);
            }
        }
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

    pub fn pid_owner_uid(pid: u32) -> Result<u32> {
        let status = fs::read_to_string(format!("/proc/{pid}/status"))
            .with_context(|| format!("process {pid} not found or unreadable"))?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(real_uid_str) = rest.split_whitespace().next() {
                    if let Ok(uid) = real_uid_str.parse::<u32>() {
                        return Ok(uid);
                    }
                }
            }
        }
        bail!("could not determine owner UID of PID {pid}");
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
                Some(children) => {
                    for child in children {
                        if visited.insert(child) {
                            queue.push_back(child);
                        }
                    }
                }
                None => {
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

    fn read_direct_children_procfs(pid: u32) -> Option<Vec<u32>> {
        let task_dir = format!("/proc/{pid}/task");
        let entries = fs::read_dir(&task_dir).ok()?;
        let mut children = Vec::new();
        let mut any_children_file = false;
        for entry in entries.flatten() {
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
            Some(children)
        } else {
            None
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

    /// Resolves a safe target `cgroup.procs` file for detaching PIDs out of the VPN cgroup.
    pub fn resolve_detach_target_procs(preferred_rel: Option<&str>, fallback_uid: u32) -> PathBuf {
        if let Some(rel) = preferred_rel {
            let clean = rel.trim().trim_start_matches('/');
            if !clean.is_empty() && !clean.contains("..") {
                let p = Path::new(CGROUP_ROOT).join(clean).join("cgroup.procs");
                if p.exists() {
                    return p;
                }
            }
        }

        let user_slice = Path::new(CGROUP_ROOT)
            .join("user.slice")
            .join(format!("user-{fallback_uid}.slice"))
            .join("cgroup.procs");
        if user_slice.exists() {
            return user_slice;
        }

        let root_user_slice = Path::new(CGROUP_ROOT)
            .join("user.slice")
            .join("cgroup.procs");
        if root_user_slice.exists() {
            return root_user_slice;
        }

        Path::new(CGROUP_ROOT).join("cgroup.procs")
    }

    pub fn detach_pids(pids: &[u32], preferred_rel: Option<&str>, fallback_uid: u32) -> Result<()> {
        let target = resolve_detach_target_procs(preferred_rel, fallback_uid);
        for &pid in pids {
            // Best-effort write; process may have exited already
            let _ = fs::write(&target, format!("{pid}\n"));
        }
        Ok(())
    }

    pub fn remove_cgroup(name: &str, fallback_rel: Option<&str>, fallback_uid: u32) -> Result<()> {
        let dir = cgroup_dir(name)?;
        if !dir.exists() {
            return Ok(());
        }

        if let Ok(pids) = list_pids(name) {
            if !pids.is_empty() {
                let _ = detach_pids(&pids, fallback_rel, fallback_uid);
            }
        }

        match fs::remove_dir(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                // One retry after detaching any newly-spawned child PIDs
                if let Ok(pids) = list_pids(name) {
                    if !pids.is_empty() {
                        let _ = detach_pids(&pids, fallback_rel, fallback_uid);
                    }
                }
                fs::remove_dir(&dir)
                    .with_context(|| format!("failed removing cgroup {}: {e}", dir.display()))
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_cgroup::{
    add_pid, cgroup_dir, collect_process_tree, detach_pids, ensure_cgroup, list_pids, list_procs,
    pid_cgroup_path, pid_owner_uid, remove_cgroup, resolve_detach_target_procs,
};

#[cfg(not(target_os = "linux"))]
mod non_linux_cgroup {
    use anyhow::bail;

    use super::*;

    pub fn cgroup_dir(name: &str) -> Result<PathBuf> {
        Ok(PathBuf::from(name))
    }

    pub fn ensure_cgroup(_name: &str) -> Result<PathBuf> {
        bail!("per-app cgroup v2 isolation is only supported on Linux")
    }

    pub fn add_pid(_name: &str, _pid: u32) -> Result<()> {
        bail!("per-app cgroup v2 isolation is only supported on Linux")
    }

    pub fn list_pids(_name: &str) -> Result<Vec<u32>> {
        Ok(Vec::new())
    }

    pub fn list_procs(_name: &str) -> Result<Vec<ProcInfo>> {
        Ok(Vec::new())
    }

    pub fn pid_owner_uid(_pid: u32) -> Result<u32> {
        bail!("PID ownership inspection via /proc is only supported on Linux")
    }

    pub fn pid_cgroup_path(_pid: u32) -> Option<String> {
        None
    }

    pub fn collect_process_tree(root_pid: u32) -> Vec<u32> {
        vec![root_pid]
    }

    pub fn detach_pids(
        _pids: &[u32],
        _preferred_rel: Option<&str>,
        _fallback_uid: u32,
    ) -> Result<()> {
        Ok(())
    }

    pub fn remove_cgroup(
        _name: &str,
        _fallback_rel: Option<&str>,
        _fallback_uid: u32,
    ) -> Result<()> {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub use non_linux_cgroup::{
    add_pid, cgroup_dir, collect_process_tree, detach_pids, ensure_cgroup, list_pids, list_procs,
    pid_cgroup_path, pid_owner_uid, remove_cgroup,
};
