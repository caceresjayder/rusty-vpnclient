use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use rand::RngCore;
use tracing::warn;
use zeroize::Zeroize;

use super::user::invoking_user_identity;
use super::validation::validate_profile_name;
use super::{AppConfig, ProfileConfig, CURRENT_CONFIG_VERSION};

fn privileged_invoking_owner() -> Option<(u32, u32)> {
    let (uid, gid, _) = invoking_user_identity();
    (unsafe { libc::geteuid() } == 0 && uid != 0).then_some((uid, gid))
}

fn should_prefer_project_dirs(resolved_uid: u32) -> bool {
    let has_xdg = std::env::var_os("XDG_CONFIG_HOME").is_some_and(|v| !v.is_empty());
    resolved_uid == unsafe { libc::geteuid() } || has_xdg
}

/// Finds the configuration file path, checking explicit path, `$XDG_CONFIG_HOME` (`ProjectDirs`),
/// invoking user's `~/.config/rusty-vpnclient/config.toml`, and `/etc/rusty-vpnclient/config.toml`.
pub fn resolve_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }

    let (uid, _, user_home) = invoking_user_identity();
    if should_prefer_project_dirs(uid) {
        if let Some(dirs) = directories::ProjectDirs::from("", "", "rusty-vpnclient") {
            let proj_cfg = dirs.config_dir().join("config.toml");
            if proj_cfg.exists() {
                return Some(proj_cfg);
            }
        }
    }

    if let Some(home) = user_home {
        let user_cfg = home.join(".config/rusty-vpnclient/config.toml");
        if user_cfg.exists() {
            return Some(user_cfg);
        }
    }

    if !should_prefer_project_dirs(uid) {
        if let Some(dirs) = directories::ProjectDirs::from("", "", "rusty-vpnclient") {
            let proj_cfg = dirs.config_dir().join("config.toml");
            if proj_cfg.exists() {
                return Some(proj_cfg);
            }
        }
    }

    let etc_cfg = PathBuf::from("/etc/rusty-vpnclient/config.toml");
    if etc_cfg.exists() {
        return Some(etc_cfg);
    }

    None
}

pub fn default_user_config_path() -> Result<PathBuf> {
    let (uid, _, user_home) = invoking_user_identity();
    if should_prefer_project_dirs(uid) {
        if let Some(dirs) = directories::ProjectDirs::from("", "", "rusty-vpnclient") {
            return Ok(dirs.config_dir().join("config.toml"));
        }
    }
    if let Some(home) = user_home {
        return Ok(home.join(".config/rusty-vpnclient/config.toml"));
    }
    if let Some(dirs) = directories::ProjectDirs::from("", "", "rusty-vpnclient") {
        return Ok(dirs.config_dir().join("config.toml"));
    }
    bail!("could not determine user home directory for config file")
}

fn parent_dir_for_atomic(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn open_parent_dir_nofollow(parent: &Path) -> Result<File> {
    if parent != Path::new("/") && parent.to_string_lossy().ends_with('/') {
        bail!(
            "refusing parent directory path '{}' with trailing slash",
            parent.display()
        );
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .with_context(|| {
            format!(
                "failed opening parent directory {} without following symlinks",
                parent.display()
            )
        })?;
    Ok(dir)
}

/// Atomically writes `bytes` to `path` with `0600` permissions using an `O_DIRECTORY|O_NOFOLLOW`
/// pinned parent fd, `openat(..., O_CREAT|O_EXCL|O_NOFOLLOW)`, a CSPRNG temporary filename suffix,
/// checked `fchown` on the open fd, `sync_all()` on both file and parent directory, `renameat`,
/// and automatic cleanup via `unlinkat` on failure. Supports bare filenames (`parent == ""`).
pub fn write_private_atomic(path: &Path, bytes: &[u8], owner: Option<(u32, u32)>) -> Result<()> {
    let parent = parent_dir_for_atomic(path);
    if parent != Path::new(".") && parent.symlink_metadata().is_err() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating directory {}", parent.display()))?;
    }
    let parent_dir = open_parent_dir_nofollow(parent)?;
    let dir_fd = parent_dir.as_raw_fd();

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("config path has no valid file name")?;
    let c_target_name = CString::new(file_name).context("config file name contains NUL byte")?;

    let (tmp_name, c_tmp_name, mut file) = {
        let mut created = None;
        for _ in 0..16 {
            let mut rnd = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut rnd);
            let candidate_name = format!(".{file_name}.tmp.{}", hex::encode(rnd));
            let c_name =
                CString::new(candidate_name.as_str()).context("temp file name contains NUL")?;
            let fd = unsafe {
                libc::openat(
                    dir_fd,
                    c_name.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if fd >= 0 {
                let f = unsafe { File::from_raw_fd(fd) };
                created = Some((candidate_name, c_name, f));
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                continue;
            }
            return Err(err).with_context(|| {
                format!(
                    "failed creating private temp file {}/{candidate_name}",
                    parent.display()
                )
            });
        }
        created.context("failed allocating unique temporary file name after 16 attempts")?
    };

    struct DirTempGuard<'a> {
        dir_fd: libc::c_int,
        name: Option<&'a CString>,
    }
    impl Drop for DirTempGuard<'_> {
        fn drop(&mut self) {
            if let Some(c_name) = self.name.take() {
                unsafe {
                    libc::unlinkat(self.dir_fd, c_name.as_ptr(), 0);
                }
            }
        }
    }
    let mut guard = DirTempGuard {
        dir_fd,
        name: Some(&c_tmp_name),
    };
    let tmp_display = parent.join(&tmp_name);

    file.set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| {
            format!(
                "failed enforcing 0600 permissions on {}",
                tmp_display.display()
            )
        })?;

    file.write_all(bytes)
        .with_context(|| format!("failed writing temp file {}", tmp_display.display()))?;

    if let Some((uid, gid)) = owner {
        let rc = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed setting ownership {uid}:{gid} on {}",
                    tmp_display.display()
                )
            });
        }
    }

    file.sync_all()
        .with_context(|| format!("failed syncing temp file {}", tmp_display.display()))?;
    drop(file);

    let rc = unsafe { libc::renameat(dir_fd, c_tmp_name.as_ptr(), dir_fd, c_target_name.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed atomically replacing {}", path.display()));
    }
    guard.name = None;

    parent_dir
        .sync_all()
        .with_context(|| format!("failed syncing parent directory {}", parent.display()))?;
    Ok(())
}

pub fn load_config(path: &Path) -> Result<AppConfig> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed reading config file {}", path.display()))?;
    let cfg: AppConfig = toml::from_str(&content)
        .with_context(|| format!("failed parsing TOML config {}", path.display()))?;
    if cfg.config_version > CURRENT_CONFIG_VERSION {
        warn!(
            "Config {} uses newer config_version {} (supported: {}); attempting best-effort load",
            path.display(),
            cfg.config_version,
            CURRENT_CONFIG_VERSION
        );
    }
    for (name, prof) in &cfg.profiles {
        validate_profile_name(name)
            .with_context(|| format!("invalid profile name in {}", path.display()))?;
        prof.validate()
            .with_context(|| format!("invalid profile '{name}' in {}", path.display()))?;
    }
    if let Some(ref def) = cfg.default_profile {
        if !cfg.profiles.is_empty() && !cfg.profiles.contains_key(def) {
            warn!(
                "default_profile '{def}' in {} does not match any configured profile",
                path.display()
            );
        }
    }
    Ok(cfg)
}

/// Atomically saves `AppConfig` to `path` with `0600` permissions, validating profiles and stripping all secrets.
pub fn save_config(path: &Path, cfg: &AppConfig) -> Result<()> {
    let mut sanitized = cfg.clone();
    for (name, prof) in sanitized.profiles.iter_mut() {
        validate_profile_name(name)?;
        prof.validate()
            .with_context(|| format!("invalid profile '{name}'"))?;
        prof.zeroize();
        prof.password = None;
        prof.wireguard.private_key = None;
        prof.wireguard.preshared_key = None;
    }

    let serialized =
        toml::to_string_pretty(&sanitized).context("failed serializing config to TOML")?;
    let content = format!(
        "# Managed by rusty-vpnclient (secrets are stored in the system keyring, never here)\n{serialized}"
    );
    write_private_atomic(path, content.as_bytes(), privileged_invoking_owner())
}

pub fn select_profile(cfg: &AppConfig, requested: Option<&str>) -> Result<ProfileConfig> {
    let name = requested.or(cfg.default_profile.as_deref());
    match name {
        Some(n) => cfg
            .profiles
            .get(n)
            .cloned()
            .with_context(|| format!("profile '{n}' not found in config")),
        None => Ok(ProfileConfig::default()),
    }
}

pub fn init_config_file(path: &Path, force: bool) -> Result<()> {
    if !force && path.symlink_metadata().is_ok() {
        bail!(
            "config file {} already exists (use --force to overwrite)",
            path.display()
        );
    }

    let template = r#"# Rusty VPNClient configuration
# Supported providers: "fortinet" | "wireguard" | "anyconnect" | "globalprotect" | "f5"
# Permissions remain 0600; secrets are stored securely in the System Keyring (never in this file).
default_profile = "work"

[profiles.work]
provider = "fortinet"
host = "vpn.example.com"
port = 443
username = "your-username"
# realm = "optional-realm-or-group"
# trusted_cert = "sha256-hex-fingerprint-of-gateway-cert"
insecure = false

# Per-app isolation networking (leave defaults unless you need multiple instances)
iface = "rvpn0"
cgroup = "rusty-vpnclient"
table = 220
fwmark = 22096          # 0x5650
rule_prio = 100
dns_capture = "resolv"  # "resolv" | "all" | "none"
dns_fallback_on_nxdomain = false # opt-in: retry NXDOMAIN via 1.1.1.1 / 8.8.8.8 (can leak un-listed internal domains)
bypass_tailscale = true
route_all_host = false  # false = selected apps + mapped_cidrs; true = entire PC via VPN
split_tunnel = false    # false = full tunnel for selected apps, true = VPN subnets only
extra_routes = []
mapped_cidrs = []       # IPv4 subnets/IPs routed via VPN for ALL host apps (e.g. ["10.10.0.0/16"])
allow_ipv6 = false
mtu = 1354
socket_path = "/run/rusty-vpnclient/control.sock"
auto_reconnect = true

# Example WireGuard profile (ProtonVPN / Mullvad / Surfshark / custom .conf):
# [profiles.mullvad]
# provider = "wireguard"
# host = "198.51.100.10"
# port = 51820
# mtu = 1420
# [profiles.mullvad.wireguard]
# address = "10.66.0.2/32"
# peer_public_key = "Base64ServerPublicKeyHere="
# dns_servers = ["10.64.0.1"]
# allowed_ips = ["0.0.0.0/0"]
# persistent_keepalive = 25
"#;

    write_private_atomic(path, template.as_bytes(), privileged_invoking_owner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-persist-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_write_private_atomic_mode_and_overwrite() {
        let dir = unique_temp_dir("atomic");
        let target = dir.join("config.toml");

        write_private_atomic(&target, b"first", None).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        write_private_atomic(&target, b"second", None).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "second");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let entries: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert_eq!(entries.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_write_private_atomic_bare_filename_parent_and_failure_cleanup() {
        assert_eq!(
            parent_dir_for_atomic(Path::new("config.toml")),
            Path::new(".")
        );
        assert_eq!(parent_dir_for_atomic(Path::new("")), Path::new("."));
        assert_eq!(
            parent_dir_for_atomic(Path::new("/etc/rusty-vpnclient/config.toml")),
            Path::new("/etc/rusty-vpnclient")
        );

        let dir = unique_temp_dir("cleanup");
        let dir_target = dir.join("is-a-dir");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(write_private_atomic(&dir_target, b"cannot-replace-dir", None).is_err());

        // Temp file must have been cleaned up on rename failure.
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["is-a-dir"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_init_config_file_template_and_load_validation() {
        let dir = unique_temp_dir("init");
        let target = dir.join("config.toml");
        init_config_file(&target, false).unwrap();
        assert!(init_config_file(&target, false).is_err());

        let text = fs::read_to_string(&target).unwrap();
        assert!(!text.contains("password ="));
        assert!(text.contains("dns_fallback_on_nxdomain = false"));
        assert!(text.contains("bypass_tailscale = true"));
        assert!(text.contains("auto_reconnect = true"));
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let cfg = load_config(&target).unwrap();
        assert!(!cfg.profiles["work"].dns_fallback_on_nxdomain);
        assert!(cfg.profiles["work"].bypass_tailscale);
        assert!(cfg.profiles["work"].auto_reconnect);

        let bad_cfg = AppConfig {
            profiles: HashMap::from([(
                "bad".to_string(),
                ProfileConfig {
                    port: 0,
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        assert!(save_config(&dir.join("bad.toml"), &bad_cfg).is_err());

        let bad_load = dir.join("bad-load.toml");
        fs::write(
            &bad_load,
            "[profiles.bad]\nsocket_path = \"relative.sock\"\n",
        )
        .unwrap();
        assert!(load_config(&bad_load).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_write_private_atomic_rejects_symlinked_parent() {
        let dir = unique_temp_dir("symlink-parent");
        let real_dir = dir.join("real");
        let link_dir = dir.join("link");
        fs::create_dir_all(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let err = write_private_atomic(&link_dir.join("config.toml"), b"secret", None).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("without following symlinks") || msg.contains("ELOOP") || msg.contains("Too many levels"),
            "unexpected error: {msg}"
        );
        assert!(!real_dir.join("config.toml").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
