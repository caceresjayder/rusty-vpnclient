use std::ffi::{CStr, CString};
use std::mem::MaybeUninit;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};

const DEFAULT_PW_BUF_SIZE: usize = 16 * 1024;
const MAX_PW_BUF_SIZE: usize = 1024 * 1024;

struct PasswdEntry {
    uid: u32,
    gid: u32,
    name: Option<String>,
    home: Option<PathBuf>,
}

fn initial_pw_buf_size() -> usize {
    let sys = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    if sys > 0 {
        (sys as usize).clamp(1024, MAX_PW_BUF_SIZE)
    } else {
        DEFAULT_PW_BUF_SIZE
    }
}

fn passwd_entry_from_raw(pw: &libc::passwd) -> PasswdEntry {
    let name = if pw.pw_name.is_null() {
        None
    } else {
        unsafe { CStr::from_ptr(pw.pw_name) }
            .to_str()
            .ok()
            .map(str::to_string)
    };
    let home = if pw.pw_dir.is_null() {
        None
    } else {
        unsafe { CStr::from_ptr(pw.pw_dir) }
            .to_str()
            .ok()
            .map(PathBuf::from)
    };
    PasswdEntry {
        uid: pw.pw_uid,
        gid: pw.pw_gid,
        name,
        home,
    }
}

fn passwd_by_uid(uid: u32) -> Option<PasswdEntry> {
    let mut buf_len = initial_pw_buf_size();
    loop {
        let mut buf: Vec<libc::c_char> = vec![0; buf_len];
        let mut pwd = MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < MAX_PW_BUF_SIZE {
            buf_len = (buf_len * 2).min(MAX_PW_BUF_SIZE);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let pw = unsafe { pwd.assume_init_ref() };
        return Some(passwd_entry_from_raw(pw));
    }
}

fn passwd_by_name(username: &str) -> Result<PasswdEntry> {
    let c_user = CString::new(username).context("username contains invalid NUL byte")?;
    let mut buf_len = initial_pw_buf_size();
    loop {
        let mut buf: Vec<libc::c_char> = vec![0; buf_len];
        let mut pwd = MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(
                c_user.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < MAX_PW_BUF_SIZE {
            buf_len = (buf_len * 2).min(MAX_PW_BUF_SIZE);
            continue;
        }
        if rc != 0 {
            bail!(
                "failed looking up user '{username}': {}",
                std::io::Error::from_raw_os_error(rc)
            );
        }
        if result.is_null() {
            bail!("user '{username}' not found");
        }
        let pw = unsafe { pwd.assume_init_ref() };
        return Ok(passwd_entry_from_raw(pw));
    }
}

fn resolve_invoking_identity<F>(
    euid: u32,
    sudo_uid: Option<&str>,
    pkexec_uid: Option<&str>,
    real_uid: u32,
    real_gid: u32,
    env_home: Option<PathBuf>,
    lookup_uid: F,
) -> (u32, u32, Option<PathBuf>)
where
    F: Fn(u32) -> Option<(u32, Option<PathBuf>)>,
{
    // Only honor SUDO_UID / PKEXEC_UID when executing with effective UID 0.
    let env_uid = if euid == 0 {
        sudo_uid
            .and_then(|s| s.parse::<u32>().ok())
            .or_else(|| pkexec_uid.and_then(|s| s.parse::<u32>().ok()))
    } else {
        None
    };

    if let Some(target_uid) = env_uid {
        if let Some((pw_gid, pw_home)) = lookup_uid(target_uid) {
            // Always derive GID and home from passwd for the resolved UID.
            return (target_uid, pw_gid, pw_home);
        }
        // Unknown SUDO_UID/PKEXEC_UID must never be paired with real_gid (0 as root) or attacker $HOME.
        let real_home = lookup_uid(real_uid).and_then(|(_, h)| h);
        return (real_uid, real_gid, real_home);
    }

    let (gid_from_pw, home_from_pw) = lookup_uid(real_uid)
        .map(|(g, h)| (Some(g), h))
        .unwrap_or((None, None));
    let gid = gid_from_pw.unwrap_or(real_gid);
    let home = home_from_pw.or(env_home);
    (real_uid, gid, home)
}

/// Resolves the invoking user's (UID, GID, home directory), inspecting `SUDO_UID` then `PKEXEC_UID`
/// only when running with `geteuid() == 0`. GID is always derived from the system `passwd` entry
/// for that UID (never trusting `SUDO_GID` independently or pairing an unknown UID with `real_gid`).
pub fn invoking_user_identity() -> (u32, u32, Option<PathBuf>) {
    let euid = unsafe { libc::geteuid() };
    let sudo_uid = std::env::var("SUDO_UID").ok();
    let pkexec_uid = std::env::var("PKEXEC_UID").ok();
    let real_uid = unsafe { libc::getuid() };
    let real_gid = unsafe { libc::getgid() };
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    resolve_invoking_identity(
        euid,
        sudo_uid.as_deref(),
        pkexec_uid.as_deref(),
        real_uid,
        real_gid,
        env_home,
        passwd_info_for_uid,
    )
}

pub fn uid_gid_for_username(username: &str) -> Result<(u32, u32)> {
    let pw = passwd_by_name(username)?;
    Ok((pw.uid, pw.gid))
}

pub fn user_home_for_uid(uid: u32) -> Option<PathBuf> {
    passwd_info_for_uid(uid).and_then(|(_, home)| home)
}

pub fn username_for_uid(uid: u32) -> Option<String> {
    passwd_by_uid(uid).and_then(|pw| pw.name)
}

pub fn passwd_info_for_uid(uid: u32) -> Option<(u32, Option<PathBuf>)> {
    passwd_by_uid(uid).map(|pw| (pw.gid, pw.home))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_passwd_wrappers_roundtrip_and_errors() {
        let cur_uid = unsafe { libc::getuid() };
        let cur_user = username_for_uid(cur_uid).expect("current uid must exist in passwd");
        assert!(!cur_user.is_empty());

        let (uid, _gid) = uid_gid_for_username(&cur_user).expect("current user lookup");
        assert_eq!(uid, cur_uid);

        assert!(uid_gid_for_username("bad\0user").is_err());
        assert!(uid_gid_for_username("definitely-nonexistent-user-xyz-99999").is_err());
    }

    #[test]
    fn test_resolve_invoking_identity_derives_gid_from_passwd() {
        let (uid, gid, home) = resolve_invoking_identity(
            0,
            Some("1000"),
            Some("2000"),
            0,
            0,
            Some(PathBuf::from("/root")),
            |u| {
                assert_eq!(u, 1000);
                Some((1005, Some(PathBuf::from("/home/alice"))))
            },
        );
        assert_eq!((uid, gid), (1000, 1005));
        assert_eq!(home, Some(PathBuf::from("/home/alice")));

        let (uid, gid, home) = resolve_invoking_identity(
            0,
            None,
            Some("2000"),
            0,
            0,
            Some(PathBuf::from("/root")),
            |u| {
                assert_eq!(u, 2000);
                Some((2001, Some(PathBuf::from("/home/bob"))))
            },
        );
        assert_eq!((uid, gid), (2000, 2001));
        assert_eq!(home, Some(PathBuf::from("/home/bob")));

        // Stale SUDO_UID/PKEXEC_UID must be ignored when euid != 0.
        let (uid, gid, home) = resolve_invoking_identity(
            1000,
            Some("2000"),
            Some("3000"),
            1000,
            1005,
            Some(PathBuf::from("/home/alice")),
            |u| {
                assert_eq!(u, 1000);
                Some((1005, Some(PathBuf::from("/home/alice"))))
            },
        );
        assert_eq!((uid, gid), (1000, 1005));
        assert_eq!(home, Some(PathBuf::from("/home/alice")));

        // Unknown SUDO_UID when root must NOT pair bogus uid with gid 0 or attacker $HOME.
        let (uid, gid, home) = resolve_invoking_identity(
            0,
            Some("99999"),
            None,
            0,
            0,
            Some(PathBuf::from("/tmp/attacker-home")),
            |u| match u {
                0 => Some((0, Some(PathBuf::from("/root")))),
                _ => None,
            },
        );
        assert_eq!((uid, gid), (0, 0));
        assert_eq!(home, Some(PathBuf::from("/root")));
    }
}
