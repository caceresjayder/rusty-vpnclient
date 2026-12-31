use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::config::invoking_user_identity;
use crate::ui::common::{
    ensure_dir_chain_nofollow, fstat_fd, open_dir_nofollow, validate_bare_filename,
};

const LOCK_FILENAME: &str = "rusty-vpnclient-tray.lock";

fn resolve_lock_dir() -> Result<OwnedFd> {
    let euid = unsafe { libc::geteuid() };

    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        let rt_path = PathBuf::from(runtime_dir);
        if let Ok(fd) = open_dir_nofollow(&rt_path) {
            if let Ok(st) = fstat_fd(&fd) {
                if st.st_uid == euid && (st.st_mode & 0o077) == 0 {
                    return Ok(fd);
                }
            }
        }
    }

    let (_, _, user_home) = invoking_user_identity();
    let home = user_home.context(
        "XDG_RUNTIME_DIR is unavailable/unsafe and could not resolve user home directory for tray lock",
    )?;
    let dirfd = ensure_dir_chain_nofollow(
        &home,
        Path::new(".local/state/rusty-vpnclient"),
        0o700,
        None,
    )
    .context("failed creating private tray lock directory")?;
    let st = fstat_fd(&dirfd)?;
    if st.st_uid != euid {
        bail!("tray lock directory is not owned by the current user");
    }
    if (st.st_mode & 0o077) != 0 && unsafe { libc::fchmod(dirfd.as_raw_fd(), 0o700) } != 0 {
        return Err(io::Error::last_os_error())
            .context("failed securing tray lock directory mode to 0700");
    }
    Ok(dirfd)
}

/// Acquires an exclusive `flock` on `filename` inside a verified private `dirfd` using
/// `O_NOFOLLOW`, `0o600`, and `fstat` ownership/regular-file verification.
pub fn acquire_single_instance_lock_in(dirfd: &OwnedFd, filename: &str) -> Result<Option<File>> {
    let euid = unsafe { libc::geteuid() };
    let dir_st = fstat_fd(dirfd).context("failed stating tray lock directory")?;
    if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        bail!("tray lock location is not a directory");
    }
    if dir_st.st_uid != euid {
        bail!("tray lock directory owner UID does not match current user");
    }
    if (dir_st.st_mode & 0o077) != 0 {
        bail!("tray lock directory permissions are too permissive (expected 0700)");
    }

    let c_name = validate_bare_filename(filename)?;
    let fd = unsafe {
        libc::openat(
            dirfd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("failed opening tray lock file '{filename}' (O_NOFOLLOW)"));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = fstat_fd(&owned).context("failed stating tray lock file")?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        bail!("tray lock file '{filename}' is not a regular file");
    }
    if st.st_uid != euid {
        bail!("tray lock file '{filename}' owner UID does not match current user");
    }
    if (st.st_mode & 0o077) != 0 && unsafe { libc::fchmod(owned.as_raw_fd(), 0o600) } != 0 {
        return Err(io::Error::last_os_error())
            .context("failed securing tray lock file mode to 0600");
    }

    let rc = unsafe { libc::flock(owned.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.kind() == io::ErrorKind::WouldBlock
        {
            return Ok(None);
        }
        return Err(err).context("failed locking rusty-vpnclient tray instance");
    }
    Ok(Some(File::from(owned)))
}

pub fn acquire_single_instance_lock() -> Result<Option<File>> {
    let dirfd = resolve_lock_dir()?;
    acquire_single_instance_lock_in(&dirfd, LOCK_FILENAME)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use crate::ui::common::tests::TestTempDir;

    #[test]
    fn test_tray_lock_enforces_0600_nofollow_and_exclusivity() {
        let tmp = TestTempDir::new("tray-lock");
        let safe_dir = tmp.0.join("rt");
        fs::create_dir(&safe_dir).unwrap();
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let dirfd = open_dir_nofollow(&safe_dir).unwrap();
        let first = acquire_single_instance_lock_in(&dirfd, LOCK_FILENAME)
            .unwrap()
            .expect("first lock should succeed");
        let mode = fs::metadata(safe_dir.join(LOCK_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let second = acquire_single_instance_lock_in(&dirfd, LOCK_FILENAME).unwrap();
        assert!(second.is_none());
        drop(first);

        let third = acquire_single_instance_lock_in(&dirfd, LOCK_FILENAME).unwrap();
        assert!(third.is_some());
        drop(third);

        // Symlink lock file must be rejected
        let victim = tmp.0.join("victim");
        fs::write(&victim, "orig").unwrap();
        let link_name = "link.lock";
        std::os::unix::fs::symlink(&victim, safe_dir.join(link_name)).unwrap();
        assert!(acquire_single_instance_lock_in(&dirfd, link_name).is_err());

        // Group/world-accessible dir must be rejected
        let loose_dir = tmp.0.join("loose");
        fs::create_dir(&loose_dir).unwrap();
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let loose_fd = open_dir_nofollow(&loose_dir).unwrap();
        assert!(acquire_single_instance_lock_in(&loose_fd, LOCK_FILENAME).is_err());
    }
}
