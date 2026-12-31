use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rand::RngCore;
use tracing::warn;

use crate::config::{invoking_user_identity, user_home_for_uid, DEFAULT_SOCKET_PATH};
use crate::systemd::{stop_running_daemon, SYSTEMD_UNIT_NAME, SYSTEMD_UNIT_PATH};
use crate::ui::desktop::{
    install_desktop_entry_for, install_tray_autostart_for, restart_user_tray_session,
    stop_user_tray_session, stop_user_ui_sessions,
};
use crate::updater::http::{MAX_API_BYTES, MAX_DOWNLOAD_BYTES};
use crate::updater::manifest::{
    decode_ed25519_pubkey, parse_sha256sums, validate_expected_sha256, verify_ed25519_signature,
    verify_with_gh_attestation, GhVerifyOutcome, RELEASE_PUBKEY_ENV,
};
use crate::updater::semver::{ensure_not_downgrade, validate_tag_name, SemVer};
use crate::updater::{
    ApplyReport, ArchTarget, ElevationMethod, InstallMethod, StagedUpdate, CURRENT_VERSION,
    GITHUB_REPO, MAX_SIG_BYTES,
};

pub const DPKG_QUERY_BIN: &str = "/usr/bin/dpkg-query";
pub const DPKG_DEB_BIN: &str = "/usr/bin/dpkg-deb";
pub const APT_GET_BIN: &str = "/usr/bin/apt-get";
pub const DPKG_BIN: &str = "/usr/bin/dpkg";
pub const SYSTEMCTL_BIN: &str = "/usr/bin/systemctl";
pub const SUDO_BIN: &str = "/usr/bin/sudo";
pub const PKEXEC_BIN: &str = "/usr/bin/pkexec";

const UPDATED_BY_UPDATER_ENV: &str = "RUSTY_VPNCLIENT_UPDATED_BY_UPDATER";
const COPY_BUF_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Default)]
pub struct ApplyOptions {
    pub allow_downgrade: bool,
    pub allow_unsigned: bool,
    pub release_tag: Option<String>,
    pub asset_name: Option<String>,
    pub checksums_path: Option<PathBuf>,
    pub signature_path: Option<PathBuf>,
    pub attestation_bundle_path: Option<PathBuf>,
    pub ed25519_pubkey: Option<String>,
}

fn read_staged_file_capped(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let (file, _) = open_staged_regular_file(path, max_bytes as u64)
        .with_context(|| format!("failed opening {label} {}", path.display()))?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading {label} {}", path.display()))?;
    if buf.len() > max_bytes {
        bail!(
            "{label} {} exceeded maximum allowed size ({max_bytes} bytes)",
            path.display()
        );
    }
    Ok(buf)
}

fn validate_asset_basename(name: &str) -> Result<&str> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        bail!("invalid release asset name '{name}'");
    }
    Ok(trimmed)
}

/// Cryptographically re-verifies a root-owned copy of a staged update so privileged installs
/// do not blindly trust an unprivileged caller's `--expected-sha256`.
pub(crate) fn verify_root_staged_integrity(
    root_copy_path: &Path,
    actual_sha256: &str,
    options: &ApplyOptions,
) -> Result<()> {
    let actual_norm = validate_expected_sha256(actual_sha256)?;
    let configured_pubkey = match options.ed25519_pubkey.as_deref().or(RELEASE_PUBKEY_ENV) {
        Some(raw) if !raw.trim().is_empty() => Some(decode_ed25519_pubkey(raw)?),
        _ => None,
    };

    if let Some(ref pubkey) = configured_pubkey {
        let checksums_path = options.checksums_path.as_deref().context(
            "refusing privileged update: Ed25519 release public key is configured, but --checksums-file is missing",
        )?;
        let signature_path = options.signature_path.as_deref().context(
            "refusing privileged update: Ed25519 release public key is configured, but --signature-file is missing",
        )?;
        let asset_name = options
            .asset_name
            .as_deref()
            .context(
                "refusing privileged update: Ed25519 release public key is configured, but --asset-name is missing",
            )
            .and_then(validate_asset_basename)?;

        let sums_bytes = read_staged_file_capped(checksums_path, MAX_API_BYTES, "SHA256SUMS.txt")?;
        let sig_bytes =
            read_staged_file_capped(signature_path, MAX_SIG_BYTES, "SHA256SUMS.txt.sig")?;
        verify_ed25519_signature(&sums_bytes, &sig_bytes, pubkey)?;

        let sums_text =
            String::from_utf8(sums_bytes).context("SHA256SUMS.txt is not valid UTF-8")?;
        let signed_digest = parse_sha256sums(&sums_text, asset_name)?.with_context(|| {
            format!("checksum for '{asset_name}' was not found in signed SHA256SUMS.txt")
        })?;
        if signed_digest != actual_norm {
            bail!(
                "refusing privileged update: signed SHA256SUMS.txt digest for '{asset_name}' ({signed_digest}) does not match staged artifact ({actual_norm})"
            );
        }
        return Ok(());
    }

    if let Some(raw_tag) = options.release_tag.as_deref() {
        let should_verify_bundle = options.attestation_bundle_path.is_some();
        if should_verify_bundle || !options.allow_unsigned {
            let tag = validate_tag_name(raw_tag)?;
            let bundle_json = match options.attestation_bundle_path.as_deref() {
                Some(bundle_path) => {
                    let bundle_bytes =
                        read_staged_file_capped(bundle_path, MAX_API_BYTES, "attestation bundle")?;
                    Some(
                        String::from_utf8(bundle_bytes)
                            .context("attestation bundle JSON is not valid UTF-8")?,
                    )
                }
                None => None,
            };
            let att_stage = TempDirGuard::create_private("rusty-vpnclient-root-att")?;
            let source_ref = format!("refs/tags/{tag}");
            match verify_with_gh_attestation(
                root_copy_path,
                bundle_json.as_deref(),
                GITHUB_REPO,
                &source_ref,
                &att_stage.path,
            ) {
                GhVerifyOutcome::Verified => return Ok(()),
                GhVerifyOutcome::Unsupported => {
                    bail!("refusing privileged update: trusted gh CLI lacks 'attestation verify' subcommand")
                }
                GhVerifyOutcome::NotFound => {
                    bail!("refusing privileged update: trusted gh binary (/usr/bin/gh or /usr/local/bin/gh) not found")
                }
                GhVerifyOutcome::Failed(reason) => {
                    bail!("refusing privileged update: gh attestation verify failed: {reason}")
                }
            }
        }
    }

    if options.allow_unsigned {
        warn!(
            "proceeding with UNSIGNED privileged update of {} (sha256: {}) due to explicit --allow-unsigned",
            root_copy_path.display(),
            actual_norm
        );
        return Ok(());
    }

    bail!(
        "refusing privileged update without cryptographic verification material (expected Ed25519 signature over SHA256SUMS.txt or verified Sigstore attestation bundle with --release-tag; pass --allow-unsigned only to explicitly opt out)"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DebControlInfo {
    pub package: Option<String>,
    pub architecture: Option<String>,
    pub version: Option<String>,
}

/// Parses `ExecStart=<bin> ...` from a systemd unit file to recover the managed binary path.
pub fn parse_systemd_exec_binary(unit_text: &str) -> Option<PathBuf> {
    for raw_line in unit_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("ExecStart=") {
            let trimmed = rest.trim_start();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(after_quote) = trimmed.strip_prefix('"') {
                if let Some((quoted, _)) = after_quote.split_once('"') {
                    if !quoted.is_empty() {
                        return Some(PathBuf::from(quoted));
                    }
                }
            } else if let Some(first_tok) = trimmed.split_whitespace().next() {
                // Ignore systemd prefix characters like '-' or '@' if present
                let clean = first_tok.trim_start_matches(['-', '@', '+', '!']);
                if !clean.is_empty() {
                    return Some(PathBuf::from(clean));
                }
            }
        }
    }
    None
}

pub(crate) fn canonicalize_exe_path(raw: PathBuf) -> PathBuf {
    let raw_str = raw.to_string_lossy();
    if let Some(stripped) = raw_str.strip_suffix(" (deleted)") {
        let p = PathBuf::from(stripped);
        if p.exists() {
            return fs::canonicalize(&p).unwrap_or(p);
        }
        return p;
    }
    fs::canonicalize(&raw).unwrap_or(raw)
}

fn is_dir_writable_by_current_user(dir: &Path) -> bool {
    let Ok(c_path) = CString::new(dir.to_string_lossy().as_bytes()) else {
        return false;
    };
    unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::W_OK,
            libc::AT_EACCESS,
        ) == 0
    }
}

fn is_dpkg_package_installed(pkg: &str) -> bool {
    let out = Command::new(DPKG_QUERY_BIN)
        .args(["-W", "-f=${Status}", pkg])
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => {
            String::from_utf8_lossy(&o.stdout).trim() == "install ok installed"
        }
        _ => false,
    }
}

pub fn detect_install_method() -> Result<InstallMethod> {
    let current =
        std::env::current_exe().context("failed locating current rusty-vpnclient executable")?;
    let exe = canonicalize_exe_path(current);

    let deb_paths = [
        Path::new("/usr/bin/rusty-vpnclient"),
        Path::new("/bin/rusty-vpnclient"),
    ];
    if deb_paths.iter().any(|p| p == &exe.as_path()) && is_dpkg_package_installed("rusty-vpnclient")
    {
        return Ok(InstallMethod::DebianPackage { binary_path: exe });
    }

    if let Ok(unit_text) = fs::read_to_string(SYSTEMD_UNIT_PATH) {
        if let Some(unit_bin) = parse_systemd_exec_binary(&unit_text) {
            let unit_canon = fs::canonicalize(&unit_bin).unwrap_or(unit_bin);
            if unit_canon == exe {
                return Ok(InstallMethod::SystemInstall {
                    binary_path: exe,
                    daemon_installed: true,
                });
            }
        }
    }

    let parent = exe.parent().unwrap_or_else(|| Path::new("/"));
    if (unsafe { libc::geteuid() } != 0 && !is_dir_writable_by_current_user(parent))
        || exe.starts_with("/usr/")
    {
        Ok(InstallMethod::SystemInstall {
            binary_path: exe,
            daemon_installed: false,
        })
    } else {
        Ok(InstallMethod::UserBinary { binary_path: exe })
    }
}

/// Returns the parent directory for private staging directories. When running as root,
/// `TMPDIR` is ignored so an attacker cannot redirect root staging to a controlled location.
pub(crate) fn private_temp_base_dir(is_root: bool) -> PathBuf {
    if is_root {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    }
}

#[derive(Debug)]
pub(crate) struct TempDirGuard {
    pub(crate) path: PathBuf,
}

impl TempDirGuard {
    pub(crate) fn create_private(prefix: &str) -> Result<Self> {
        let is_root = unsafe { libc::geteuid() } == 0;
        let base = private_temp_base_dir(is_root);
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        for _ in 0..16 {
            let mut rand_bytes = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut rand_bytes);
            let dir = base.join(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                hex::encode(rand_bytes)
            ));
            match builder.create(&dir) {
                Ok(()) => {
                    // Enforce exact 0700 regardless of umask
                    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).with_context(
                        || format!("failed setting 0700 permissions on {}", dir.display()),
                    )?;
                    return Ok(Self { path: dir });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("failed creating temp dir {}", dir.display()));
                }
            }
        }
        bail!("failed creating unique staging directory after 16 attempts")
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn check_magic_bytes(magic: &[u8], install_method: &InstallMethod, label: &Path) -> Result<()> {
    match install_method {
        InstallMethod::DebianPackage { .. } => {
            if magic.len() < 8 || &magic[..8] != b"!<arch>\n" {
                bail!(
                    "staged Debian package {} does not have valid ar/deb magic header",
                    label.display()
                );
            }
        }
        InstallMethod::SystemInstall { .. } | InstallMethod::UserBinary { .. } => {
            if magic.len() < 4 || &magic[..4] != b"\x7fELF" {
                bail!(
                    "staged binary {} is not a valid Linux ELF executable",
                    label.display()
                );
            }
        }
    }
    Ok(())
}

/// Checks only the leading 8-byte magic header (ELF or ar/deb) without re-reading the file.
pub(crate) fn verify_file_magic(path: &Path, install_method: &InstallMethod) -> Result<()> {
    let mut file = open_staged_regular_file(path, MAX_DOWNLOAD_BYTES as u64)?.0;
    let mut magic = [0u8; 8];
    let n = file
        .read(&mut magic)
        .with_context(|| format!("failed reading header from {}", path.display()))?;
    check_magic_bytes(&magic[..n], install_method, path)
}

/// Opens a staged artifact safely without following symlinks or blocking on FIFOs,
/// verifying it is a regular file within `max_bytes`.
pub(crate) fn open_staged_regular_file(path: &Path, max_bytes: u64) -> Result<(File, u64)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| {
            format!(
                "failed opening {} without following symlinks",
                path.display()
            )
        })?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed inspecting metadata of {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("staged artifact {} is not a regular file", path.display());
    }
    let len = meta.len();
    if len > max_bytes {
        bail!(
            "staged artifact {} ({len} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        );
    }
    Ok((file, len))
}

fn copy_and_hash_from_fd(
    src: &mut File,
    src_path: &Path,
    dest: Option<&mut File>,
    max_bytes: usize,
    install_method: &InstallMethod,
) -> Result<String> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_BUF_BYTES];
    let mut magic = [0u8; 8];
    let mut magic_len = 0usize;
    let mut total = 0usize;
    let mut dest = dest;

    loop {
        let n = src
            .read(&mut buf)
            .with_context(|| format!("failed reading staged file {}", src_path.display()))?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n)
            .filter(|&t| t <= max_bytes)
            .with_context(|| {
                format!(
                    "staged artifact {} exceeded maximum allowed size ({max_bytes} bytes)",
                    src_path.display()
                )
            })?;
        if magic_len < magic.len() {
            let take = (magic.len() - magic_len).min(n);
            magic[magic_len..magic_len + take].copy_from_slice(&buf[..take]);
            magic_len += take;
        }
        hasher.update(&buf[..n]);
        if let Some(ref mut out) = dest {
            out.write_all(&buf[..n])
                .context("failed writing staged artifact copy")?;
        }
    }

    check_magic_bytes(&magic[..magic_len], install_method, src_path)?;
    if let Some(out) = dest {
        out.sync_all()
            .context("failed fsyncing staged artifact copy")?;
    }
    Ok(hex::encode(hasher.finalize()))
}

fn fsync_dir(dir: &Path) {
    if let Ok(d) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
    {
        let _ = d.sync_all();
    }
}

fn create_unique_sibling_file(dest: &Path, tag: &str, mode: u32) -> Result<(PathBuf, File)> {
    let parent = dest
        .parent()
        .with_context(|| format!("binary path {} has no parent directory", dest.display()))?;
    for _ in 0..16 {
        let mut rand_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut rand_bytes);
        let candidate = parent.join(format!(
            ".rusty-vpnclient.{tag}.{}",
            hex::encode(rand_bytes)
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&candidate)
        {
            Ok(file) => {
                if let Err(e) = file.set_permissions(fs::Permissions::from_mode(mode)) {
                    let _ = fs::remove_file(&candidate);
                    return Err(e).with_context(|| {
                        format!("failed setting mode {mode:o} on {}", candidate.display())
                    });
                }
                return Ok((candidate, file));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed creating temp file {}", candidate.display()));
            }
        }
    }
    bail!(
        "failed creating unique sibling file for {} after 16 attempts",
        dest.display()
    )
}

fn copy_fd_and_atomic_replace_binary(src: &mut File, dest: &Path) -> Result<()> {
    let parent = dest
        .parent()
        .with_context(|| format!("binary path {} has no parent directory", dest.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("failed creating {}", parent.display()))?;
    src.seek(SeekFrom::Start(0))
        .context("failed rewinding staged binary file descriptor")?;

    let (tmp_dest, mut tmp_file) = create_unique_sibling_file(dest, "new", 0o755)?;
    let write_res = (|| -> Result<()> {
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            tmp_file.write_all(&buf[..n])?;
        }
        tmp_file.sync_all()?;
        tmp_file.set_permissions(fs::Permissions::from_mode(0o755))?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_dest);
        return Err(e).with_context(|| format!("failed writing {}", tmp_dest.display()));
    }
    if let Err(e) = fs::rename(&tmp_dest, dest) {
        let _ = fs::remove_file(&tmp_dest);
        return Err(e).with_context(|| format!("failed replacing binary {}", dest.display()));
    }
    fsync_dir(parent);
    Ok(())
}

fn backup_existing_binary(binary_path: &Path) -> Result<Option<PathBuf>> {
    let mut src = match open_staged_regular_file(binary_path, MAX_DOWNLOAD_BYTES as u64) {
        Ok((file, _)) => file,
        Err(e) => {
            if matches!(binary_path.symlink_metadata(), Err(ref meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound)
            {
                return Ok(None);
            }
            return Err(e).with_context(|| {
                format!(
                    "failed opening existing target binary {} for backup",
                    binary_path.display()
                )
            });
        }
    };

    let (backup_path, mut backup_file) = create_unique_sibling_file(binary_path, "bak", 0o755)?;
    let copy_res = (|| -> Result<()> {
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            backup_file.write_all(&buf[..n])?;
        }
        backup_file.sync_all()?;
        Ok(())
    })();
    drop(backup_file);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&backup_path);
        return Err(e)
            .with_context(|| format!("failed backing up existing {}", binary_path.display()));
    }
    Ok(Some(backup_path))
}

/// Ensures privileged `--target-bin` matches either the running executable or the systemd
/// unit's `ExecStart` binary path.
pub(crate) fn verify_pinned_target_bin(
    target_bin: &Path,
    current_exe: &Path,
    unit_text: Option<&str>,
) -> Result<()> {
    let target_canon = fs::canonicalize(target_bin).unwrap_or_else(|_| target_bin.to_path_buf());
    let exe_canon = canonicalize_exe_path(current_exe.to_path_buf());
    if target_canon == exe_canon {
        return Ok(());
    }
    if let Some(text) = unit_text {
        if let Some(unit_bin) = parse_systemd_exec_binary(text) {
            let unit_canon = fs::canonicalize(&unit_bin).unwrap_or(unit_bin);
            if target_canon == unit_canon {
                return Ok(());
            }
        }
    }
    bail!(
        "refusing unpinned --target-bin '{}' (must match running binary '{}' or systemd ExecStart)",
        target_bin.display(),
        exe_canon.display()
    );
}

pub(crate) fn parse_deb_control_fields(output: &str) -> DebControlInfo {
    let mut package = None;
    let mut architecture = None;
    let mut version = None;
    for line in output.lines() {
        if let Some(v) = line.strip_prefix("Package:") {
            package = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Architecture:") {
            architecture = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Version:") {
            version = Some(v.trim().to_string());
        }
    }
    DebControlInfo {
        package,
        architecture,
        version,
    }
}

pub(crate) fn validate_deb_control_info(
    info: &DebControlInfo,
    expected_arch: &str,
    current_version: &SemVer,
    allow_downgrade: bool,
) -> Result<()> {
    match info.package.as_deref() {
        Some("rusty-vpnclient") => {}
        other => bail!(
            "refusing .deb package {:?} (expected 'rusty-vpnclient')",
            other
        ),
    }
    match info.architecture.as_deref() {
        Some(arch) if arch == expected_arch => {}
        other => bail!(
            "refusing .deb architecture {:?} (expected '{expected_arch}')",
            other
        ),
    }
    let ver_str = info
        .version
        .as_deref()
        .context(".deb control metadata missing Version field")?;
    let target_sv = SemVer::parse(ver_str)
        .with_context(|| format!("invalid SemVer version '{ver_str}' in .deb metadata"))?;
    ensure_not_downgrade(&target_sv, current_version, allow_downgrade)?;
    Ok(())
}

fn validate_deb_file(deb_path: &Path, allow_downgrade: bool) -> Result<()> {
    let out = Command::new(DPKG_DEB_BIN)
        .args(["-f"])
        .arg(deb_path)
        .args(["Package", "Architecture", "Version"])
        .stdin(Stdio::null())
        .output()
        .context("failed executing `/usr/bin/dpkg-deb -f` to inspect .deb package")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`/usr/bin/dpkg-deb -f` failed ({}): {}",
            out.status,
            stderr.trim()
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let info = parse_deb_control_fields(&stdout);
    let arch = ArchTarget::current()?;
    let current_sv = SemVer::parse(CURRENT_VERSION)?;
    validate_deb_control_info(&info, arch.deb_arch(), &current_sv, allow_downgrade)
}

fn wait_for_daemon_socket(socket_path: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if socket_path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn parse_systemd_socket_path(unit_text: &str) -> Option<PathBuf> {
    for raw_line in unit_text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("ExecStart=") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            for (idx, tok) in tokens.iter().enumerate() {
                if let Some(val) = tok.strip_prefix("--socket=") {
                    let clean = val.trim_matches('"');
                    if !clean.is_empty() {
                        return Some(PathBuf::from(clean));
                    }
                } else if *tok == "--socket" {
                    if let Some(next) = tokens.get(idx + 1) {
                        let clean = next.trim_matches('"');
                        if !clean.is_empty() {
                            return Some(PathBuf::from(clean));
                        }
                    }
                }
            }
        }
    }
    None
}

fn configured_daemon_socket_path() -> PathBuf {
    fs::read_to_string(SYSTEMD_UNIT_PATH)
        .ok()
        .and_then(|txt| parse_systemd_socket_path(&txt))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH))
}

fn restart_daemon_best_effort(socket_path: &Path) -> bool {
    if !Path::new(SYSTEMD_UNIT_PATH).exists() {
        return false;
    }
    let reload_ok = Command::new(SYSTEMCTL_BIN)
        .arg("daemon-reload")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !reload_ok {
        return false;
    }
    if let Ok(o) = Command::new(SYSTEMCTL_BIN)
        .args(["restart", SYSTEMD_UNIT_NAME])
        .output()
    {
        if o.status.success() {
            return wait_for_daemon_socket(socket_path);
        }
    }
    false
}

fn rollback_binary(backup_path: Option<&Path>, binary_path: &Path) -> Result<()> {
    let Some(bp) = backup_path else {
        return Ok(());
    };
    fs::rename(bp, binary_path).with_context(|| {
        format!(
            "failed rolling back {} from backup {}",
            binary_path.display(),
            bp.display()
        )
    })?;
    if let Some(parent) = binary_path.parent() {
        fsync_dir(parent);
    }
    Ok(())
}

fn build_deb_install_command(
    apt_available: bool,
    deb_path: &Path,
    allow_downgrade: bool,
) -> Command {
    let mut cmd = if apt_available {
        let mut c = Command::new(APT_GET_BIN);
        c.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .env(UPDATED_BY_UPDATER_ENV, "1")
            .env("LC_ALL", "C.UTF-8")
            .args(["install", "-y"]);
        if allow_downgrade {
            c.arg("--allow-downgrades");
        }
        c.arg("--").arg(deb_path);
        c
    } else {
        let mut c = Command::new(DPKG_BIN);
        c.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env(UPDATED_BY_UPDATER_ENV, "1")
            .env("LC_ALL", "C.UTF-8")
            .arg("-i")
            .arg(deb_path);
        c
    };
    cmd.stdin(Stdio::null());
    cmd
}

fn restart_tray_best_effort(binary_path: &Path, target_uid: u32, target_gid: u32) -> bool {
    user_home_for_uid(target_uid)
        .map(|home| {
            restart_user_tray_session(binary_path, target_uid, target_gid, &home).unwrap_or(false)
        })
        .unwrap_or(false)
}

fn refresh_user_launchers_if_present(
    bin_path: &Path,
    target_uid: u32,
    target_gid: u32,
    home: &Path,
) -> bool {
    let desktop_entry = home.join(".local/share/applications/rusty-vpnclient.desktop");
    if desktop_entry.exists() {
        let _ = install_desktop_entry_for(home, target_uid, target_gid, bin_path);
    }
    let autostart_entry = home.join(".config/autostart/rusty-vpnclient-tray.desktop");
    if autostart_entry.exists() {
        let _ = install_tray_autostart_for(home, target_uid, target_gid, bin_path);
    }
    restart_user_tray_session(bin_path, target_uid, target_gid, home).unwrap_or(false)
}

pub fn apply_staged_update(
    staged_path: &Path,
    expected_sha256: &str,
    install_method: &InstallMethod,
    target_uid: u32,
    target_gid: u32,
) -> Result<ApplyReport> {
    apply_staged_update_with_options(
        staged_path,
        expected_sha256,
        install_method,
        target_uid,
        target_gid,
        &ApplyOptions::default(),
    )
}

pub fn apply_staged_update_with_options(
    staged_path: &Path,
    expected_sha256: &str,
    install_method: &InstallMethod,
    target_uid: u32,
    target_gid: u32,
    options: &ApplyOptions,
) -> Result<ApplyReport> {
    let expected = validate_expected_sha256(expected_sha256)?;
    let bin_path = install_method.binary_path();
    if !bin_path.is_absolute() {
        bail!("target binary path {} must be absolute", bin_path.display());
    }

    match install_method {
        InstallMethod::UserBinary { binary_path } => {
            let (mut staged_fd, _) =
                open_staged_regular_file(staged_path, MAX_DOWNLOAD_BYTES as u64)?;
            let actual = copy_and_hash_from_fd(
                &mut staged_fd,
                staged_path,
                None,
                MAX_DOWNLOAD_BYTES,
                install_method,
            )?;
            if actual != expected {
                bail!(
                    "SHA-256 verification failed for {} (expected {expected}, got {actual})",
                    staged_path.display()
                );
            }
            if let Some(home) = user_home_for_uid(target_uid) {
                stop_user_tray_session(target_uid, target_gid, &home);
                stop_user_ui_sessions(target_uid);
            }
            if let Err(e) = copy_fd_and_atomic_replace_binary(&mut staged_fd, binary_path) {
                let _ = restart_tray_best_effort(binary_path, target_uid, target_gid);
                return Err(e);
            }
            let restarted_tray = user_home_for_uid(target_uid)
                .map(|home| {
                    refresh_user_launchers_if_present(binary_path, target_uid, target_gid, &home)
                })
                .unwrap_or(false);
            Ok(ApplyReport {
                restarted_daemon: false,
                restarted_tray,
            })
        }
        InstallMethod::SystemInstall {
            binary_path,
            daemon_installed,
        } => {
            if unsafe { libc::geteuid() } != 0 {
                bail!("system self-update requires root privileges");
            }
            let current_exe = std::env::current_exe()
                .context("failed locating current rusty-vpnclient executable")?;
            let unit_text = fs::read_to_string(SYSTEMD_UNIT_PATH).ok();
            verify_pinned_target_bin(binary_path, &current_exe, unit_text.as_deref())?;

            // Open staged artifact with O_NOFOLLOW|O_NONBLOCK, verify regular file + cap, and copy+hash from fd
            let (mut staged_fd, _) =
                open_staged_regular_file(staged_path, MAX_DOWNLOAD_BYTES as u64)?;
            let root_stage = TempDirGuard::create_private("rusty-vpnclient-root-stage")?;
            let root_bin_copy = root_stage.path.join("rusty-vpnclient");
            let mut copy_file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&root_bin_copy)
                .with_context(|| {
                    format!(
                        "failed creating root stage copy {}",
                        root_bin_copy.display()
                    )
                })?;

            let actual = copy_and_hash_from_fd(
                &mut staged_fd,
                staged_path,
                Some(&mut copy_file),
                MAX_DOWNLOAD_BYTES,
                install_method,
            )?;
            drop(staged_fd);
            if actual != expected {
                bail!(
                    "SHA-256 verification failed for {} (expected {expected}, got {actual})",
                    staged_path.display()
                );
            }
            verify_root_staged_integrity(&root_bin_copy, &actual, options)?;

            let backup_path = backup_existing_binary(binary_path)?;

            if let Some(home) = user_home_for_uid(target_uid) {
                stop_user_tray_session(target_uid, target_gid, &home);
                stop_user_ui_sessions(target_uid);
            }
            if *daemon_installed {
                stop_running_daemon();
            }

            let daemon_socket = configured_daemon_socket_path();
            if let Err(e) = copy_fd_and_atomic_replace_binary(&mut copy_file, binary_path) {
                if let Some(ref bp) = backup_path {
                    let _ = fs::remove_file(bp);
                }
                if *daemon_installed {
                    let _ = restart_daemon_best_effort(&daemon_socket);
                }
                let _ = restart_tray_best_effort(binary_path, target_uid, target_gid);
                return Err(e);
            }
            drop(copy_file);

            if *daemon_installed {
                // Invoke newly placed binary from its final filesystem path (never from /tmp which may be noexec)
                let out = Command::new(binary_path)
                    .args(["install", "--binary"])
                    .arg(binary_path)
                    .arg("--no-copy-binary")
                    .arg("--user")
                    .arg(target_uid.to_string())
                    .output()
                    .with_context(|| {
                        format!("failed running updated `{}` install", binary_path.display())
                    });

                match out {
                    Ok(o) if o.status.success() => {
                        if let Some(ref bp) = backup_path {
                            let _ = fs::remove_file(bp);
                            if let Some(parent) = binary_path.parent() {
                                fsync_dir(parent);
                            }
                        }
                        let tray_running =
                            String::from_utf8_lossy(&o.stdout).contains("Top-bar tray   : running");
                        Ok(ApplyReport {
                            restarted_daemon: true,
                            restarted_tray: tray_running,
                        })
                    }
                    Ok(o) => {
                        let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        let rollback_msg =
                            match rollback_binary(backup_path.as_deref(), binary_path) {
                                Ok(()) => "rolled back previous binary".to_string(),
                                Err(rb_err) => {
                                    format!("FAILED to roll back previous binary ({rb_err:#})")
                                }
                            };
                        let daemon_restored = restart_daemon_best_effort(&daemon_socket);
                        let tray_restored =
                            restart_tray_best_effort(binary_path, target_uid, target_gid);
                        bail!(
                            "new binary install failed ({}); {rollback_msg} (daemon restored: {daemon_restored}, tray restored: {tray_restored}): {stderr}",
                            o.status
                        );
                    }
                    Err(e) => {
                        let rollback_msg =
                            match rollback_binary(backup_path.as_deref(), binary_path) {
                                Ok(()) => "rolled back previous binary".to_string(),
                                Err(rb_err) => {
                                    format!("FAILED to roll back previous binary ({rb_err:#})")
                                }
                            };
                        let daemon_restored = restart_daemon_best_effort(&daemon_socket);
                        let tray_restored =
                            restart_tray_best_effort(binary_path, target_uid, target_gid);
                        Err(e).with_context(|| {
                            format!(
                                "{rollback_msg} after execution failure (daemon restored: {daemon_restored}, tray restored: {tray_restored})"
                            )
                        })
                    }
                }
            } else {
                if let Some(ref bp) = backup_path {
                    let _ = fs::remove_file(bp);
                }
                let restarted_tray = user_home_for_uid(target_uid)
                    .map(|home| {
                        refresh_user_launchers_if_present(
                            binary_path,
                            target_uid,
                            target_gid,
                            &home,
                        )
                    })
                    .unwrap_or(false);
                Ok(ApplyReport {
                    restarted_daemon: false,
                    restarted_tray,
                })
            }
        }
        InstallMethod::DebianPackage { binary_path } => {
            if unsafe { libc::geteuid() } != 0 {
                bail!("Debian package self-update requires root privileges");
            }
            let current_exe = std::env::current_exe()
                .context("failed locating current rusty-vpnclient executable")?;
            let unit_text = fs::read_to_string(SYSTEMD_UNIT_PATH).ok();
            verify_pinned_target_bin(binary_path, &current_exe, unit_text.as_deref())?;
            if binary_path != Path::new("/usr/bin/rusty-vpnclient")
                && binary_path != Path::new("/bin/rusty-vpnclient")
            {
                bail!(
                    "refusing Debian package update targeting unexpected path '{}'",
                    binary_path.display()
                );
            }

            let (mut staged_fd, _) =
                open_staged_regular_file(staged_path, MAX_DOWNLOAD_BYTES as u64)?;
            let root_stage = TempDirGuard::create_private("rusty-vpnclient-deb-stage")?;
            let deb_filename = staged_path
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| n.ends_with(".deb") && !n.contains('/'))
                .unwrap_or("rusty-vpnclient.deb");
            let root_deb_copy = root_stage.path.join(deb_filename);
            let mut copy_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&root_deb_copy)
                .with_context(|| {
                    format!(
                        "failed creating root stage copy {}",
                        root_deb_copy.display()
                    )
                })?;

            let actual = copy_and_hash_from_fd(
                &mut staged_fd,
                staged_path,
                Some(&mut copy_file),
                MAX_DOWNLOAD_BYTES,
                install_method,
            )?;
            drop(staged_fd);
            drop(copy_file);
            if actual != expected {
                bail!(
                    "SHA-256 verification failed for {} (expected {expected}, got {actual})",
                    staged_path.display()
                );
            }
            verify_root_staged_integrity(&root_deb_copy, &actual, options)?;

            // Validate .deb metadata while still in private 0700/0600 root stage
            validate_deb_file(&root_deb_copy, options.allow_downgrade)?;

            // Make root-owned stage readable by unprivileged `_apt` user without granting write access
            fs::set_permissions(&root_stage.path, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&root_deb_copy, fs::Permissions::from_mode(0o644))?;

            if let Some(home) = user_home_for_uid(target_uid) {
                stop_user_tray_session(target_uid, target_gid, &home);
                stop_user_ui_sessions(target_uid);
            }
            stop_running_daemon();

            let daemon_socket = configured_daemon_socket_path();
            let apt_available = Path::new(APT_GET_BIN).is_file()
                && Command::new(APT_GET_BIN)
                    .env_clear()
                    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                    .arg("--version")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);

            let install_res =
                build_deb_install_command(apt_available, &root_deb_copy, options.allow_downgrade)
                    .output()
                    .with_context(|| {
                        if apt_available {
                            "failed executing `/usr/bin/apt-get install` for .deb update"
                        } else {
                            "failed executing `/usr/bin/dpkg -i` for .deb update"
                        }
                    });

            let install_out = match install_res {
                Ok(out) => out,
                Err(e) => {
                    let _ = restart_daemon_best_effort(&daemon_socket);
                    let _ = restart_tray_best_effort(binary_path, target_uid, target_gid);
                    return Err(e);
                }
            };

            if !install_out.status.success() {
                let stderr = String::from_utf8_lossy(&install_out.stderr);
                let stdout = String::from_utf8_lossy(&install_out.stdout);
                let daemon_restored = restart_daemon_best_effort(&daemon_socket);
                let tray_restored = restart_tray_best_effort(binary_path, target_uid, target_gid);
                bail!(
                    ".deb installation failed ({}; daemon restored: {daemon_restored}, tray restored: {tray_restored}): {} {}",
                    install_out.status,
                    stderr.trim(),
                    stdout.trim()
                );
            }

            let restarted_daemon = restart_daemon_best_effort(&daemon_socket);
            let restarted_tray = restart_tray_best_effort(binary_path, target_uid, target_gid);

            Ok(ApplyReport {
                restarted_daemon,
                restarted_tray,
            })
        }
    }
}

/// Parses actual `restarted_daemon` and `restarted_tray` values from helper stdout
/// (`Applied update to ... (daemon restarted: <bool>, tray restarted: <bool>).`).
pub(crate) fn parse_apply_report_output(stdout: &str) -> ApplyReport {
    let parse_bool_after = |needle: &str| -> Option<bool> {
        let idx = stdout.find(needle)?;
        let rest = &stdout[idx + needle.len()..];
        if rest.starts_with("true") {
            Some(true)
        } else if rest.starts_with("false") {
            Some(false)
        } else {
            None
        }
    };
    let restarted_daemon = parse_bool_after("daemon restarted: ").unwrap_or(false);
    let restarted_tray = parse_bool_after("tray restarted: ").unwrap_or(false);
    ApplyReport {
        restarted_daemon,
        restarted_tray,
    }
}

pub fn apply_staged_with_privilege(
    staged: &StagedUpdate,
    elevation: ElevationMethod,
    target_uid: u32,
    target_gid: u32,
) -> Result<ApplyReport> {
    let opts = ApplyOptions {
        allow_unsigned: staged.allow_unsigned,
        release_tag: Some(staged.tag.clone()),
        asset_name: Some(staged.asset_name.clone()),
        checksums_path: Some(staged.checksums_path.clone()),
        signature_path: staged.signature_path.clone(),
        attestation_bundle_path: staged.attestation_bundle_path.clone(),
        ..Default::default()
    };
    apply_staged_with_privilege_options(staged, elevation, target_uid, target_gid, &opts)
}

fn effective_apply_options(staged: &StagedUpdate, options: &ApplyOptions) -> ApplyOptions {
    ApplyOptions {
        allow_downgrade: options.allow_downgrade,
        allow_unsigned: options.allow_unsigned,
        release_tag: options
            .release_tag
            .clone()
            .or_else(|| Some(staged.tag.clone())),
        asset_name: options
            .asset_name
            .clone()
            .or_else(|| Some(staged.asset_name.clone())),
        checksums_path: options
            .checksums_path
            .clone()
            .or_else(|| Some(staged.checksums_path.clone())),
        signature_path: options
            .signature_path
            .clone()
            .or_else(|| staged.signature_path.clone()),
        attestation_bundle_path: options
            .attestation_bundle_path
            .clone()
            .or_else(|| staged.attestation_bundle_path.clone()),
        ed25519_pubkey: options.ed25519_pubkey.clone(),
    }
}

pub fn apply_staged_with_privilege_options(
    staged: &StagedUpdate,
    elevation: ElevationMethod,
    target_uid: u32,
    target_gid: u32,
    options: &ApplyOptions,
) -> Result<ApplyReport> {
    let effective_opts = effective_apply_options(staged, options);
    let euid = unsafe { libc::geteuid() };
    if !staged.install_method.needs_root() || euid == 0 || elevation == ElevationMethod::Direct {
        return apply_staged_update_with_options(
            &staged.staged_path,
            &staged.sha256,
            &staged.install_method,
            target_uid,
            target_gid,
            &effective_opts,
        );
    }

    let current_exe =
        std::env::current_exe().context("failed locating current rusty-vpnclient binary")?;
    let current_exe = canonicalize_exe_path(current_exe);
    let slug = staged.install_method.cli_slug();
    let target_bin = staged.install_method.binary_path().to_string_lossy();
    let uid_str = target_uid.to_string();

    let mut helper_args = vec![
        "self-update".to_string(),
        "--apply-staged".to_string(),
        staged.staged_path.to_string_lossy().into_owned(),
        "--expected-sha256".to_string(),
        staged.sha256.clone(),
        "--install-method".to_string(),
        slug.to_string(),
        "--target-bin".to_string(),
        target_bin.into_owned(),
        "--user".to_string(),
        uid_str,
    ];
    if let Some(ref tag) = effective_opts.release_tag {
        helper_args.push("--release-tag".to_string());
        helper_args.push(tag.clone());
    }
    if let Some(ref asset) = effective_opts.asset_name {
        helper_args.push("--asset-name".to_string());
        helper_args.push(asset.clone());
    }
    if let Some(ref sums) = effective_opts.checksums_path {
        helper_args.push("--checksums-file".to_string());
        helper_args.push(sums.to_string_lossy().into_owned());
    }
    if let Some(ref sig) = effective_opts.signature_path {
        helper_args.push("--signature-file".to_string());
        helper_args.push(sig.to_string_lossy().into_owned());
    }
    if let Some(ref bundle) = effective_opts.attestation_bundle_path {
        helper_args.push("--attestation-bundle".to_string());
        helper_args.push(bundle.to_string_lossy().into_owned());
    }
    if effective_opts.allow_unsigned {
        helper_args.push("--allow-unsigned".to_string());
    }
    if effective_opts.allow_downgrade {
        helper_args.push("--allow-downgrade".to_string());
    }

    match elevation {
        ElevationMethod::Sudo => {
            // Preserve inherited stdin/stderr for sudo password prompts while capturing stdout
            let child = Command::new(SUDO_BIN)
                .arg(&current_exe)
                .args(&helper_args)
                .stdin(Stdio::inherit())
                .stderr(Stdio::inherit())
                .stdout(Stdio::piped())
                .spawn()
                .context(
                    "failed running `/usr/bin/sudo rusty-vpnclient self-update --apply-staged`",
                )?;
            let out = child.wait_with_output().context(
                "failed waiting for `/usr/bin/sudo rusty-vpnclient self-update --apply-staged`",
            )?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            if !stdout.is_empty() {
                print!("{stdout}");
            }
            if !out.status.success() {
                bail!("privileged self-update via sudo failed ({})", out.status);
            }
            if !stdout.contains("daemon restarted:") {
                warn!("privileged sudo helper output did not report restart status");
            }
            Ok(parse_apply_report_output(&stdout))
        }
        ElevationMethod::Pkexec => {
            let out = Command::new(PKEXEC_BIN)
                .arg(&current_exe)
                .args(&helper_args)
                .output()
                .context(
                    "failed running `/usr/bin/pkexec rusty-vpnclient self-update --apply-staged`",
                )?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() {
                let code = out.status.code();
                if code == Some(126) || code == Some(127) {
                    bail!("Administrator authentication was cancelled or denied.");
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "privileged self-update via pkexec failed ({}): {}",
                    out.status,
                    stderr.trim()
                );
            }
            Ok(parse_apply_report_output(&stdout))
        }
        ElevationMethod::Direct => unreachable!(),
    }
}

pub fn default_target_user_ids() -> (u32, u32) {
    let (uid, gid, _) = invoking_user_identity();
    (uid, gid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deb_install_command_env_and_allow_downgrades() {
        let deb = Path::new("/tmp/rusty-vpnclient.deb");
        let cmd_no = build_deb_install_command(true, deb, false);
        let args_no: Vec<_> = cmd_no.get_args().collect();
        assert!(!args_no.iter().any(|a| *a == "--allow-downgrades"));
        let envs_no: std::collections::HashMap<_, _> = cmd_no.get_envs().collect();
        assert_eq!(
            envs_no.get(std::ffi::OsStr::new("PATH")).copied().flatten(),
            Some(std::ffi::OsStr::new("/usr/sbin:/usr/bin:/sbin:/bin"))
        );
        assert!(!envs_no.contains_key(std::ffi::OsStr::new("APT_CONFIG")));

        let cmd_yes = build_deb_install_command(true, deb, true);
        let args_yes: Vec<_> = cmd_yes.get_args().collect();
        assert!(args_yes.iter().any(|a| *a == "--allow-downgrades"));
    }

    #[test]
    fn test_parse_systemd_socket_path() {
        let u1 = "ExecStart=/usr/bin/rusty-vpnclient daemon --socket /run/custom/a.sock\n";
        assert_eq!(
            parse_systemd_socket_path(u1),
            Some(PathBuf::from("/run/custom/a.sock"))
        );
        let u2 = "ExecStart=/usr/bin/rusty-vpnclient daemon --socket=/run/custom/b.sock\n";
        assert_eq!(
            parse_systemd_socket_path(u2),
            Some(PathBuf::from("/run/custom/b.sock"))
        );
        assert_eq!(parse_systemd_socket_path("ExecStart=/usr/bin/x\n"), None);
    }

    #[test]
    fn test_backup_existing_binary_reports_real_errors() {
        let td = TempDirGuard::create_private("rusty-vpnclient-bak-test").unwrap();
        let missing = td.path.join("does-not-exist");
        assert_eq!(backup_existing_binary(&missing).unwrap(), None);

        let target = td.path.join("real");
        let link = td.path.join("link");
        fs::write(&target, b"\x7fELF").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = backup_existing_binary(&link).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            !msg.contains("is not a regular file")
                && msg.contains("failed opening existing target binary"),
            "unexpected error: {msg}"
        );

        let ok = backup_existing_binary(&target).unwrap().unwrap();
        assert_eq!(fs::read(&ok).unwrap(), b"\x7fELF");
    }

    #[test]
    fn test_rollback_binary_error_reporting() {
        let td = TempDirGuard::create_private("rusty-vpnclient-rb-test").unwrap();
        let missing_bak = td.path.join("missing.bak");
        let dest = td.path.join("bin");
        let err = rollback_binary(Some(&missing_bak), &dest).unwrap_err();
        assert!(format!("{err:#}").contains("failed rolling back"));
    }

    #[test]
    fn test_verify_root_staged_integrity_cases() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use sha2::{Digest, Sha256};

        let td = TempDirGuard::create_private("rusty-vpnclient-root-verify").unwrap();
        let artifact_path = td.path.join("rusty-vpnclient");
        let artifact_bytes = b"\x7fELF-signed-payload";
        fs::write(&artifact_path, artifact_bytes).unwrap();
        let real_digest = hex::encode(Sha256::digest(artifact_bytes));
        let forged_digest = "ab".repeat(32);
        let asset_name = "rusty-vpnclient-x86_64-unknown-linux-gnu";

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pubkey_hex = hex::encode(kp.public_key().as_ref());

        let sums_body = format!("{real_digest}  {asset_name}\n");
        let sig = kp.sign(sums_body.as_bytes());
        let sums_path = td.path.join("SHA256SUMS.txt");
        let sig_path = td.path.join("SHA256SUMS.txt.sig");
        fs::write(&sums_path, sums_body.as_bytes()).unwrap();
        fs::write(&sig_path, sig.as_ref()).unwrap();

        // (a) Forged --expected-sha256 with valid signed SHA256SUMS.txt is rejected.
        let forged_opts = ApplyOptions {
            release_tag: Some("v9.9.9".to_string()),
            asset_name: Some(asset_name.to_string()),
            checksums_path: Some(sums_path.clone()),
            signature_path: Some(sig_path.clone()),
            ed25519_pubkey: Some(pubkey_hex.clone()),
            ..Default::default()
        };
        let err_forged =
            verify_root_staged_integrity(&artifact_path, &forged_digest, &forged_opts).unwrap_err();
        assert!(
            format!("{err_forged:#}").contains("does not match staged artifact"),
            "unexpected error: {err_forged:#}"
        );

        // (b) Valid signed SHA256SUMS.txt + .sig passes.
        verify_root_staged_integrity(&artifact_path, &real_digest, &forged_opts).unwrap();

        // (c) Missing verification material fails closed when allow_unsigned == false.
        let err_missing =
            verify_root_staged_integrity(&artifact_path, &real_digest, &ApplyOptions::default())
                .unwrap_err();
        assert!(
            format!("{err_missing:#}").contains("without cryptographic verification material"),
            "unexpected error: {err_missing:#}"
        );

        // (d) Explicit allow_unsigned == true succeeds when no pubkey/bundle is present.
        let unsigned_opts = ApplyOptions {
            allow_unsigned: true,
            ..Default::default()
        };
        verify_root_staged_integrity(&artifact_path, &real_digest, &unsigned_opts).unwrap();

        // (e) Missing .sig when pubkey is configured fails closed even if allow_unsigned == true.
        let missing_sig_opts = ApplyOptions {
            allow_unsigned: true,
            release_tag: Some("v9.9.9".to_string()),
            asset_name: Some(asset_name.to_string()),
            checksums_path: Some(sums_path),
            signature_path: None,
            ed25519_pubkey: Some(pubkey_hex),
            ..Default::default()
        };
        let err_missing_sig =
            verify_root_staged_integrity(&artifact_path, &real_digest, &missing_sig_opts)
                .unwrap_err();
        assert!(
            format!("{err_missing_sig:#}").contains("--signature-file is missing"),
            "unexpected error: {err_missing_sig:#}"
        );

        // (f) Explicit allow_unsigned == true with release_tag and no bundle skips online gh.
        let unsigned_with_tag = ApplyOptions {
            allow_unsigned: true,
            release_tag: Some("v9.9.9".to_string()),
            attestation_bundle_path: None,
            ..Default::default()
        };
        verify_root_staged_integrity(&artifact_path, &real_digest, &unsigned_with_tag).unwrap();

        // (g) Online fallback path validates release_tag strictly before invoking gh.
        let bad_tag_opts = ApplyOptions {
            allow_unsigned: false,
            release_tag: Some("../evil".to_string()),
            attestation_bundle_path: None,
            ..Default::default()
        };
        assert!(verify_root_staged_integrity(&artifact_path, &real_digest, &bad_tag_opts).is_err());
    }

    #[test]
    fn test_effective_apply_options_does_not_or_staged_allow_unsigned() {
        let td = TempDirGuard::create_private("rusty-vpnclient-eff-opts").unwrap();
        let staged_path = td.path.join("rusty-vpnclient");
        let sums_path = td.path.join("SHA256SUMS.txt");
        let staged = StagedUpdate {
            _temp_dir: td,
            staged_path,
            sha256: "00".repeat(32),
            tag: "v9.9.9".to_string(),
            version: "9.9.9".to_string(),
            asset_name: "rusty-vpnclient-x86_64-unknown-linux-gnu".to_string(),
            checksums_path: sums_path.clone(),
            signature_path: None,
            attestation_bundle_path: None,
            allow_unsigned: true,
            install_method: InstallMethod::SystemInstall {
                binary_path: PathBuf::from("/usr/local/bin/rusty-vpnclient"),
                daemon_installed: false,
            },
            verification: crate::updater::ReleaseVerification::UnsignedAllowed,
        };

        let eff_deny = effective_apply_options(
            &staged,
            &ApplyOptions {
                allow_unsigned: false,
                ..Default::default()
            },
        );
        assert!(!eff_deny.allow_unsigned);
        assert_eq!(eff_deny.release_tag.as_deref(), Some("v9.9.9"));
        assert_eq!(
            eff_deny.checksums_path.as_deref(),
            Some(sums_path.as_path())
        );

        let eff_allow = effective_apply_options(
            &staged,
            &ApplyOptions {
                allow_unsigned: true,
                ..Default::default()
            },
        );
        assert!(eff_allow.allow_unsigned);
    }
}
