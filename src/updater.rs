use std::cmp::Ordering;
#[cfg(unix)]
use std::ffi::CString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::process::Stdio;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

#[cfg(unix)]
use crate::config::DEFAULT_SOCKET_PATH;
use crate::config::{invoking_user_identity, user_home_for_uid};
use crate::platform::is_elevated;
use crate::providers::tls::{connect_tls_addr, TlsVerifyMode};
#[cfg(unix)]
use crate::systemd::{SYSTEMD_UNIT_NAME, SYSTEMD_UNIT_PATH};
use crate::ui::desktop::{
    install_desktop_entry_for, install_tray_autostart_for, restart_user_tray_session,
};

pub const GITHUB_REPO: &str = "caceresjayder/rusty-vpnclient";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GITHUB_API_BASE: &str = "https://api.github.com";
pub const GITHUB_WEB_BASE: &str = "https://github.com";

const MAX_API_BYTES: usize = 2 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
const MAX_REDIRECTS: usize = 8;
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const TOTAL_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const RELEASE_NOTES_MAX_CHARS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        // Strip optional build metadata (+...)
        let no_build = stripped.split('+').next().unwrap_or(stripped);
        let (core, pre) = match no_build.split_once('-') {
            Some((c, p)) => {
                if p.is_empty() {
                    bail!("empty pre-release identifier in version '{raw}'");
                }
                (c, Some(p.to_string()))
            }
            None => (no_build, None),
        };
        let mut parts = core.split('.');
        let major_s = parts
            .next()
            .filter(|s| !s.is_empty())
            .with_context(|| format!("missing major version in '{raw}'"))?;
        let minor_s = parts
            .next()
            .filter(|s| !s.is_empty())
            .with_context(|| format!("missing minor version in '{raw}'"))?;
        let patch_s = parts
            .next()
            .filter(|s| !s.is_empty())
            .with_context(|| format!("missing patch version in '{raw}'"))?;
        if parts.next().is_some() {
            bail!("unexpected extra version components in '{raw}'");
        }
        let major = major_s
            .parse::<u64>()
            .with_context(|| format!("invalid major version '{major_s}' in '{raw}'"))?;
        let minor = minor_s
            .parse::<u64>()
            .with_context(|| format!("invalid minor version '{minor_s}' in '{raw}'"))?;
        let patch = patch_s
            .parse::<u64>()
            .with_context(|| format!("invalid patch version '{patch_s}' in '{raw}'"))?;

        if let Some(ref p) = pre {
            for ident in p.split('.') {
                if ident.is_empty()
                    || !ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    bail!("invalid pre-release identifier '{ident}' in '{raw}'");
                }
            }
        }

        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(ref pre) = self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        match self
            .major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
        {
            Ordering::Equal => compare_prerelease(self.pre.as_deref(), other.pre.as_deref()),
            ord => ord,
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(xa), Some(xb)) => {
                        let na = xa.parse::<u64>();
                        let nb = xb.parse::<u64>();
                        let ord = match (na, nb) {
                            (Ok(va), Ok(vb)) => va.cmp(&vb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => xa.cmp(xb),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchTarget {
    X86_64,
    Aarch64,
}

impl ArchTarget {
    pub fn current() -> Result<Self> {
        match std::env::consts::ARCH {
            "x86_64" => Ok(Self::X86_64),
            "aarch64" => Ok(Self::Aarch64),
            other => bail!("unsupported CPU architecture '{other}' (supported: x86_64, aarch64)"),
        }
    }

    pub fn rust_triple(self) -> &'static str {
        #[cfg(windows)]
        {
            match self {
                Self::X86_64 => "x86_64-pc-windows-msvc",
                Self::Aarch64 => "aarch64-pc-windows-msvc",
            }
        }
        #[cfg(not(windows))]
        {
            match self {
                Self::X86_64 => "x86_64-unknown-linux-gnu",
                Self::Aarch64 => "aarch64-unknown-linux-gnu",
            }
        }
    }

    pub fn deb_arch(self) -> &'static str {
        match self {
            Self::X86_64 => "amd64",
            Self::Aarch64 => "arm64",
        }
    }

    pub fn binary_asset_name(self) -> String {
        if cfg!(windows) {
            format!("rusty-vpnclient-{}.exe", self.rust_triple())
        } else {
            format!("rusty-vpnclient-{}", self.rust_triple())
        }
    }

    pub fn deb_asset_name(self, version_no_v: &str) -> String {
        format!("rusty-vpnclient_{}_{}.deb", version_no_v, self.deb_arch())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallMethod {
    DebianPackage {
        binary_path: PathBuf,
    },
    SystemInstall {
        binary_path: PathBuf,
        daemon_installed: bool,
    },
    UserBinary {
        binary_path: PathBuf,
    },
}

impl InstallMethod {
    pub fn display_label(&self) -> &'static str {
        match self {
            Self::DebianPackage { .. } => "Debian/Ubuntu package (.deb)",
            Self::SystemInstall {
                daemon_installed: true,
                ..
            } => {
                if cfg!(windows) {
                    "System install (binary + Windows service)"
                } else {
                    "System install (binary + systemd daemon)"
                }
            }
            Self::SystemInstall {
                daemon_installed: false,
                ..
            } => "System binary",
            Self::UserBinary { .. } => "User binary",
        }
    }

    pub fn needs_root(&self) -> bool {
        !matches!(self, Self::UserBinary { .. })
    }

    pub fn binary_path(&self) -> &Path {
        match self {
            Self::DebianPackage { binary_path }
            | Self::SystemInstall { binary_path, .. }
            | Self::UserBinary { binary_path } => binary_path.as_path(),
        }
    }

    pub fn cli_slug(&self) -> &'static str {
        match self {
            Self::DebianPackage { .. } => "deb",
            Self::SystemInstall {
                daemon_installed: true,
                ..
            } => "system-full",
            Self::SystemInstall {
                daemon_installed: false,
                ..
            } => "system-bin",
            Self::UserBinary { .. } => "user-bin",
        }
    }

    pub fn from_cli_slug(slug: &str, binary_path: PathBuf) -> Result<Self> {
        match slug {
            "deb" => Ok(Self::DebianPackage { binary_path }),
            "system-full" => Ok(Self::SystemInstall {
                binary_path,
                daemon_installed: true,
            }),
            "system-bin" => Ok(Self::SystemInstall {
                binary_path,
                daemon_installed: false,
            }),
            "user-bin" => Ok(Self::UserBinary { binary_path }),
            other => bail!("unknown install method slug '{other}'"),
        }
    }

    pub fn asset_name(&self, arch: ArchTarget, version_no_v: &str) -> String {
        match self {
            Self::DebianPackage { .. } => arch.deb_asset_name(version_no_v),
            Self::SystemInstall { .. } | Self::UserBinary { .. } => arch.binary_asset_name(),
        }
    }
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

fn canonicalize_exe_path(raw: PathBuf) -> PathBuf {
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

#[cfg(unix)]
fn is_dir_writable_by_current_user(dir: &Path) -> bool {
    let Ok(c_path) = CString::new(dir.to_string_lossy().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(unix)]
fn is_dpkg_package_installed(pkg: &str) -> bool {
    let out = Command::new("dpkg-query")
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

#[cfg(unix)]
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
    if (!is_elevated() && !is_dir_writable_by_current_user(parent)) || exe.starts_with("/usr/") {
        Ok(InstallMethod::SystemInstall {
            binary_path: exe,
            daemon_installed: false,
        })
    } else {
        Ok(InstallMethod::UserBinary { binary_path: exe })
    }
}

#[cfg(windows)]
pub fn detect_install_method() -> Result<InstallMethod> {
    let current = std::env::current_exe().context("failed locating current rusty-vpnclient.exe")?;
    let exe = canonicalize_exe_path(current);

    if crate::systemd::is_windows_service_installed() {
        let exe_lower = exe.to_string_lossy().to_ascii_lowercase();
        let default_lower = crate::systemd::DEFAULT_INSTALL_BIN.to_ascii_lowercase();
        if exe_lower == default_lower || exe_lower.contains(r"\program files\") {
            return Ok(InstallMethod::SystemInstall {
                binary_path: exe,
                daemon_installed: true,
            });
        }
    }

    let exe_lower = exe.to_string_lossy().to_ascii_lowercase();
    let in_program_files =
        exe_lower.contains(r"\program files\") || exe_lower.contains(r"\program files (x86)\");
    if in_program_files {
        Ok(InstallMethod::SystemInstall {
            binary_path: exe,
            daemon_installed: false,
        })
    } else {
        Ok(InstallMethod::UserBinary { binary_path: exe })
    }
}

#[derive(Debug, Clone)]
pub struct UpdaterEndpoints {
    pub api_base: String,
    pub web_base: String,
    pub repo: String,
    pub tls_mode: TlsVerifyMode,
}

impl UpdaterEndpoints {
    pub fn github_default() -> Self {
        Self {
            api_base: GITHUB_API_BASE.to_string(),
            web_base: GITHUB_WEB_BASE.to_string(),
            repo: GITHUB_REPO.to_string(),
            tls_mode: TlsVerifyMode::SystemRoots,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub release_url: String,
    pub published_at: Option<String>,
    pub release_notes: Option<String>,
    pub install_method_label: String,
    #[serde(skip)]
    pub install_method: Option<InstallMethod>,
    pub binary_path: String,
    pub arch: String,
    pub asset_name: String,
}

#[derive(Debug)]
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create_private(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..16 {
            let rand_id: u64 = rand::random();
            let dir = base.join(format!("{prefix}-{}-{rand_id:016x}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => {
                    #[cfg(unix)]
                    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).with_context(
                        || format!("failed setting 0700 permissions on {}", dir.display()),
                    )?;
                    return Ok(Self { path: dir });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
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

#[derive(Debug)]
pub struct StagedUpdate {
    _temp_dir: TempDirGuard,
    pub staged_path: PathBuf,
    pub sha256: String,
    pub tag: String,
    pub version: String,
    pub install_method: InstallMethod,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub restarted_daemon: bool,
    pub restarted_tray: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateOutcome {
    pub from_version: String,
    pub to_version: String,
    pub to_tag: String,
    pub sha256: String,
    pub install_method_label: String,
    pub binary_path: PathBuf,
    pub restarted_daemon: bool,
    pub restarted_tray: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElevationMethod {
    Direct,
    Sudo,
    Pkexec,
    Uac,
}

/// Validates and normalizes a release tag name (e.g. `"0.1.2"` -> `"v0.1.2"`, `"v0.1.2"` -> `"v0.1.2"`).
pub fn validate_tag_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        bail!("release tag '{raw}' must be 1..=64 characters");
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('?')
        || trimmed.contains('#')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        bail!("release tag '{raw}' contains disallowed characters");
    }
    let _parsed = SemVer::parse(trimmed)?;
    if trimmed.starts_with('v') || trimmed.starts_with('V') {
        Ok(format!("v{}", &trimmed[1..]))
    } else {
        Ok(format!("v{trimmed}"))
    }
}

/// Parses a `SHA256SUMS.txt` manifest line for `asset_name` (supports `<hex>  <name>`,
/// `<hex> *<name>`, and optional `./` prefix).
pub fn parse_sha256sums(contents: &str, asset_name: &str) -> Option<String> {
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let hex_part = parts.next()?.trim();
        let file_part = parts
            .next()?
            .trim()
            .trim_start_matches('*')
            .trim_start_matches("./");
        if file_part == asset_name
            && hex_part.len() == 64
            && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hex_part.to_ascii_lowercase());
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpsUrl {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedHttpsUrl {
    fn origin(&self) -> String {
        let host_disp = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            format!("https://{host_disp}")
        } else {
            format!("https://{host_disp}:{}", self.port)
        }
    }

    fn host_header(&self) -> String {
        let host_disp = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host_disp
        } else {
            format!("{host_disp}:{}", self.port)
        }
    }
}

pub fn parse_https_url(url: &str) -> Result<ParsedHttpsUrl> {
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("URL contains control characters");
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow::anyhow!("refusing non-HTTPS URL '{url}'"))?;
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (a, tail) = rest.split_at(idx);
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (a, pq)
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        bail!("invalid HTTPS authority in URL '{url}'");
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip6, tail) = after_bracket
            .split_once(']')
            .with_context(|| format!("unclosed IPv6 host in URL '{url}'"))?;
        if ip6.is_empty() {
            bail!("empty IPv6 host in URL '{url}'");
        }
        let port = if let Some(port_s) = tail.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .with_context(|| format!("invalid port '{port_s}' in URL '{url}'"))?
        } else if tail.is_empty() {
            443
        } else {
            bail!("unexpected suffix '{tail}' after IPv6 host in URL '{url}'");
        };
        (ip6.to_string(), port)
    } else if let Some((h, port_s)) = authority.rsplit_once(':') {
        let port = port_s
            .parse::<u16>()
            .with_context(|| format!("invalid port '{port_s}' in URL '{url}'"))?;
        if h.is_empty() {
            bail!("empty host in URL '{url}'");
        }
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };

    if port == 0 {
        bail!("invalid TCP port 0 in URL '{url}'");
    }

    Ok(ParsedHttpsUrl {
        host,
        port,
        path_and_query,
    })
}

pub fn resolve_redirect_url(base: &ParsedHttpsUrl, location: &str) -> Result<String> {
    let loc = location.trim();
    if loc.is_empty() {
        bail!("empty HTTP redirect Location header");
    }
    if loc.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("redirect Location contains control characters");
    }
    if loc.starts_with("http://") {
        bail!("refusing insecure HTTP downgrade redirect to '{loc}'");
    }
    if loc.starts_with("https://") {
        let _ = parse_https_url(loc)?;
        return Ok(loc.to_string());
    }
    if loc.starts_with("//") {
        let full = format!("https:{loc}");
        let _ = parse_https_url(&full)?;
        return Ok(full);
    }
    if loc.starts_with('/') {
        return Ok(format!("{}{loc}", base.origin()));
    }
    let base_dir = base
        .path_and_query
        .split('?')
        .next()
        .unwrap_or("/")
        .rsplit_once('/')
        .map(|(d, _)| d)
        .unwrap_or("");
    Ok(format!("{}{base_dir}/{loc}", base.origin()))
}

async fn connect_https(
    host: &str,
    port: u16,
    tls_mode: &TlsVerifyMode,
) -> Result<TlsStream<TcpStream>> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .with_context(|| format!("DNS lookup for {host}:{port} timed out"))?
    .with_context(|| format!("DNS lookup for {host}:{port} failed"))?
    .collect();

    if addrs.is_empty() {
        bail!("DNS lookup for {host}:{port} returned no addresses");
    }

    let mut ordered: Vec<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
    ordered.extend(addrs.into_iter().filter(|a| a.is_ipv6()));

    let mut last_err = None;
    for addr in ordered.into_iter().take(4) {
        match connect_tls_addr(addr, host, tls_mode).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed connecting to {host}:{port}")))
}

#[derive(Debug)]
struct HttpsRawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn send_https_once(
    parsed: &ParsedHttpsUrl,
    tls_mode: &TlsVerifyMode,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, Vec<(String, String)>, TlsStream<TcpStream>, Vec<u8>)> {
    let mut stream = connect_https(&parsed.host, parsed.port, tls_mode).await?;
    let ua = format!("rusty-vpnclient/{CURRENT_VERSION}");

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {ua}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        parsed.path_and_query,
        parsed.host_header()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .with_context(|| format!("failed writing HTTPS GET to {}", parsed.host))?;
    stream.flush().await.ok();

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
            .await
            .context("timed out reading HTTPS response headers")?
            .context("error reading HTTPS response headers")?;
        if n == 0 {
            bail!("unexpected EOF before HTTPS response headers completed");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            bail!("HTTPS response headers exceeded 64 KiB");
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().context("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("malformed HTTP status line '{status_line}'"))?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let initial_body = buf[header_end + 4..].to_vec();
    Ok((status, headers, stream, initial_body))
}

fn header_value<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

fn is_chunked_encoding(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    })
}

fn parse_content_length(headers: &[(String, String)]) -> Result<Option<usize>> {
    let mut found: Option<usize> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            let n = v
                .trim()
                .parse::<usize>()
                .with_context(|| format!("invalid Content-Length header '{v}'"))?;
            if let Some(prev) = found {
                if prev != n {
                    bail!("conflicting Content-Length headers ({prev} vs {n})");
                }
            }
            found = Some(n);
        }
    }
    Ok(found)
}

async fn read_body_to_sink<W: Write>(
    headers: &[(String, String)],
    mut stream: TlsStream<TcpStream>,
    initial: Vec<u8>,
    max_bytes: usize,
    sink: &mut W,
) -> Result<usize> {
    let chunked = is_chunked_encoding(headers);
    let content_length = if chunked {
        None
    } else {
        parse_content_length(headers)?
    };

    if let Some(len) = content_length {
        if len > max_bytes {
            bail!("HTTP response size ({len} bytes) exceeds limit ({max_bytes} bytes)");
        }
    }

    let mut tmp = [0u8; 8192];
    let mut written: usize = 0;

    if chunked {
        let mut raw = initial;
        let mut cursor = 0usize;
        loop {
            let line_end = loop {
                if let Some(rel) = raw[cursor..].windows(2).position(|w| w == b"\r\n") {
                    break cursor + rel;
                }
                let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
                    .await
                    .context("timed out reading HTTP chunk header")?
                    .context("error reading HTTP chunk header")?;
                if n == 0 {
                    bail!("unexpected EOF inside HTTP chunked header");
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw.len().saturating_sub(cursor) > 16 * 1024 {
                    bail!("HTTP chunk size line exceeded 16 KiB");
                }
            };

            let size_line = String::from_utf8_lossy(&raw[cursor..line_end]);
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(size_hex, 16)
                .with_context(|| format!("invalid HTTP chunk size '{size_hex}'"))?;
            cursor = line_end + 2;

            if chunk_len == 0 {
                break;
            }
            if written.saturating_add(chunk_len) > max_bytes {
                bail!("chunked response exceeded maximum size ({max_bytes} bytes)");
            }

            // Drain what's already buffered in `raw` first
            let avail = raw.len().saturating_sub(cursor).min(chunk_len);
            if avail > 0 {
                sink.write_all(&raw[cursor..cursor + avail])?;
                written += avail;
                cursor += avail;
            }
            let mut remaining = chunk_len - avail;
            while remaining > 0 {
                let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
                    .await
                    .context("timed out reading HTTP chunk payload")?
                    .context("error reading HTTP chunk payload")?;
                if n == 0 {
                    bail!("unexpected EOF inside HTTP chunk payload ({remaining} bytes short)");
                }
                let take = n.min(remaining);
                sink.write_all(&tmp[..take])?;
                written += take;
                remaining -= take;
                if n > take {
                    raw = tmp[take..n].to_vec();
                    cursor = 0;
                    break;
                }
            }
            if raw.len() == cursor {
                raw.clear();
                cursor = 0;
            }

            // Expect trailing CRLF after chunk payload
            while raw.len().saturating_sub(cursor) < 2 {
                let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
                    .await
                    .context("timed out reading HTTP chunk trailer")?
                    .context("error reading HTTP chunk trailer")?;
                if n == 0 {
                    bail!("unexpected EOF before trailing CRLF of HTTP chunk");
                }
                raw.extend_from_slice(&tmp[..n]);
            }
            if &raw[cursor..cursor + 2] != b"\r\n" {
                bail!("malformed HTTP chunk delimiter");
            }
            cursor += 2;
            if cursor > 4096 {
                raw.drain(..cursor);
                cursor = 0;
            }
        }
    } else if let Some(expected_len) = content_length {
        let initial_take = initial.len().min(expected_len);
        if initial_take > 0 {
            sink.write_all(&initial[..initial_take])?;
            written += initial_take;
        }
        while written < expected_len {
            let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
                .await
                .context("timed out reading HTTPS response body")?
                .context("error reading HTTPS response body")?;
            if n == 0 {
                bail!(
                    "truncated HTTPS download: received {written} of {expected_len} expected bytes"
                );
            }
            let take = n.min(expected_len - written);
            sink.write_all(&tmp[..take])?;
            written += take;
        }
    } else {
        if initial.len() > max_bytes {
            bail!("HTTP response exceeded maximum size ({max_bytes} bytes)");
        }
        if !initial.is_empty() {
            sink.write_all(&initial)?;
            written += initial.len();
        }
        loop {
            match tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if written.saturating_add(n) > max_bytes {
                        bail!("HTTP response exceeded maximum size ({max_bytes} bytes)");
                    }
                    sink.write_all(&tmp[..n])?;
                    written += n;
                }
                Ok(Err(e)) if e.kind() == ErrorKind::UnexpectedEof => break,
                Ok(Err(e)) => return Err(e).context("error reading HTTPS response body"),
                Err(_) => bail!("timed out reading HTTPS response body"),
            }
        }
    }

    sink.flush()?;
    Ok(written)
}

async fn https_get_bytes(
    url: &str,
    tls_mode: &TlsVerifyMode,
    initial_headers: &[(&str, &str)],
    follow_redirects: bool,
    max_bytes: usize,
) -> Result<HttpsRawResponse> {
    let mut current_url = url.to_string();
    for hop in 0..=MAX_REDIRECTS {
        let parsed = parse_https_url(&current_url)?;
        let hdrs = if hop == 0 { initial_headers } else { &[] };
        let (status, headers, stream, initial_body) =
            send_https_once(&parsed, tls_mode, hdrs).await?;

        if follow_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = header_value(&headers, "location")
                .with_context(|| format!("HTTP {status} redirect without Location header"))?;
            current_url = resolve_redirect_url(&parsed, loc)?;
            continue;
        }

        let mut body = Vec::new();
        read_body_to_sink(&headers, stream, initial_body, max_bytes, &mut body).await?;
        return Ok(HttpsRawResponse {
            status,
            headers,
            body,
        });
    }
    bail!("too many HTTPS redirects (exceeded {MAX_REDIRECTS} hops)")
}

struct HashingFileWriter {
    file: File,
    hasher: Sha256,
}

impl Write for HashingFileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file.write_all(buf)?;
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

async fn https_get_to_file(
    url: &str,
    tls_mode: &TlsVerifyMode,
    dest_path: &Path,
    max_bytes: usize,
) -> Result<(usize, String)> {
    tokio::time::timeout(TOTAL_DOWNLOAD_TIMEOUT, async {
        let mut current_url = url.to_string();
        for _hop in 0..=MAX_REDIRECTS {
            let parsed = parse_https_url(&current_url)?;
            let (status, headers, stream, initial_body) =
                send_https_once(&parsed, tls_mode, &[]).await?;

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = header_value(&headers, "location")
                    .with_context(|| format!("HTTP {status} redirect without Location header"))?;
                current_url = resolve_redirect_url(&parsed, loc)?;
                continue;
            }

            if !(200..300).contains(&status) {
                bail!("download from {current_url} failed with HTTP {status}");
            }

            let file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(dest_path)
                .with_context(|| format!("failed creating staging file {}", dest_path.display()))?;
            let mut writer = HashingFileWriter {
                file,
                hasher: Sha256::new(),
            };
            let n =
                read_body_to_sink(&headers, stream, initial_body, max_bytes, &mut writer).await?;
            writer.file.sync_all().ok();
            let digest = hex::encode(writer.hasher.finalize());
            return Ok((n, digest));
        }
        bail!("too many HTTPS redirects (exceeded {MAX_REDIRECTS} hops)")
    })
    .await
    .context("download timed out after 300s")?
}

#[derive(Debug, Deserialize)]
struct GithubReleaseApi {
    tag_name: String,
    html_url: Option<String>,
    published_at: Option<String>,
    body: Option<String>,
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("\n...");
    }
    out
}

pub async fn check_for_updates() -> Result<UpdateCheckResult> {
    let install_method = detect_install_method()?;
    let arch = ArchTarget::current()?;
    check_for_updates_with(&UpdaterEndpoints::github_default(), install_method, arch).await
}

pub async fn check_for_updates_with(
    endpoints: &UpdaterEndpoints,
    install_method: InstallMethod,
    arch: ArchTarget,
) -> Result<UpdateCheckResult> {
    let api_base = endpoints.api_base.trim_end_matches('/');
    let web_base = endpoints.web_base.trim_end_matches('/');
    let repo = endpoints.repo.trim_matches('/');
    let api_url = format!("{api_base}/repos/{repo}/releases/latest");

    let api_headers = [
        ("Accept", "application/vnd.github+json"),
        ("X-GitHub-Api-Version", "2022-11-28"),
    ];

    let resp = https_get_bytes(
        &api_url,
        &endpoints.tls_mode,
        &api_headers,
        true,
        MAX_API_BYTES,
    )
    .await?;

    let (latest_tag, release_url, published_at, release_notes) =
        if (200..300).contains(&resp.status) {
            let parsed: GithubReleaseApi = serde_json::from_slice(&resp.body)
                .context("failed parsing GitHub Releases API JSON response")?;
            let tag = validate_tag_name(&parsed.tag_name)?;
            let url = parsed
                .html_url
                .unwrap_or_else(|| format!("{web_base}/{repo}/releases/tag/{tag}"));
            let notes = parsed
                .body
                .map(|b| truncate_utf8(b.trim(), RELEASE_NOTES_MAX_CHARS))
                .filter(|b| !b.is_empty());
            (tag, url, parsed.published_at, notes)
        } else if resp.status == 403 || resp.status == 429 {
            // Fallback on GitHub API rate-limit using HTML /releases/latest redirect Location header
            let fallback_url = format!("{web_base}/{repo}/releases/latest");
            let web_resp = https_get_bytes(
                &fallback_url,
                &endpoints.tls_mode,
                &[],
                false,
                MAX_API_BYTES,
            )
            .await?;
            if !matches!(web_resp.status, 301 | 302 | 303 | 307 | 308) {
                bail!(
                "GitHub API rate-limited (HTTP {}) and fallback release lookup returned HTTP {}",
                resp.status,
                web_resp.status
            );
            }
            let loc = header_value(&web_resp.headers, "location")
                .context("GitHub /releases/latest redirect missing Location header")?;
            let (_, raw_tag) = loc
                .rsplit_once("/releases/tag/")
                .with_context(|| format!("unexpected release redirect target '{loc}'"))?;
            let clean_tag = raw_tag.split(['?', '#']).next().unwrap_or(raw_tag);
            let tag = validate_tag_name(clean_tag)?;
            (
                tag.clone(),
                format!("{web_base}/{repo}/releases/tag/{tag}"),
                None,
                None,
            )
        } else {
            bail!(
                "GitHub Releases check failed with HTTP {} from {}",
                resp.status,
                api_url
            );
        };

    let current_sv = SemVer::parse(CURRENT_VERSION)?;
    let latest_sv = SemVer::parse(&latest_tag)?;
    let update_available = latest_sv > current_sv;
    let latest_version = latest_sv.to_string();
    let asset_name = install_method.asset_name(arch, &latest_version);

    Ok(UpdateCheckResult {
        current_version: current_sv.to_string(),
        latest_version,
        latest_tag,
        update_available,
        release_url,
        published_at,
        release_notes,
        install_method_label: install_method.display_label().to_string(),
        binary_path: install_method.binary_path().display().to_string(),
        install_method: Some(install_method),
        arch: arch.rust_triple().to_string(),
        asset_name,
    })
}

fn verify_file_sha256_and_magic(
    path: &Path,
    expected_sha256: &str,
    install_method: &InstallMethod,
) -> Result<()> {
    let mut file = File::open(path)
        .with_context(|| format!("failed opening staged file {}", path.display()))?;
    let mut magic = [0u8; 8];
    let magic_len = file
        .read(&mut magic)
        .with_context(|| format!("failed reading header from {}", path.display()))?;

    match install_method {
        InstallMethod::DebianPackage { .. } => {
            if magic_len < 8 || &magic[..8] != b"!<arch>\n" {
                bail!(
                    "staged Debian package {} does not have valid ar/deb magic header",
                    path.display()
                );
            }
        }
        InstallMethod::SystemInstall { .. } | InstallMethod::UserBinary { .. } => {
            if cfg!(windows) {
                if magic_len < 2 || &magic[..2] != b"MZ" {
                    bail!(
                        "staged binary {} is not a valid Windows PE executable",
                        path.display()
                    );
                }
            } else if magic_len < 4 || &magic[..4] != b"\x7fELF" {
                bail!(
                    "staged binary {} is not a valid Linux ELF executable",
                    path.display()
                );
            }
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(&magic[..magic_len]);
    let mut buf = [0u8; 16384];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected_sha256.to_ascii_lowercase() {
        bail!(
            "SHA-256 verification failed for {} (expected {}, got {})",
            path.display(),
            expected_sha256,
            actual
        );
    }
    Ok(())
}

pub async fn stage_update(
    endpoints: &UpdaterEndpoints,
    version_or_tag: &str,
    install_method: InstallMethod,
    arch: ArchTarget,
) -> Result<StagedUpdate> {
    let tag = validate_tag_name(version_or_tag)?;
    let sv = SemVer::parse(&tag)?;
    let version = sv.to_string();
    let asset_name = install_method.asset_name(arch, &version);

    let web_base = endpoints.web_base.trim_end_matches('/');
    let repo = endpoints.repo.trim_matches('/');
    let base_dl = format!("{web_base}/{repo}/releases/download/{tag}");

    // 1. Fetch and parse SHA256SUMS.txt first (fail fast if asset or checksum is absent)
    let sums_url = format!("{base_dl}/SHA256SUMS.txt");
    let sums_resp =
        https_get_bytes(&sums_url, &endpoints.tls_mode, &[], true, MAX_API_BYTES).await?;
    if !(200..300).contains(&sums_resp.status) {
        bail!(
            "failed fetching SHA256SUMS.txt for {tag} (HTTP {})",
            sums_resp.status
        );
    }
    let sums_text =
        String::from_utf8(sums_resp.body).context("SHA256SUMS.txt is not valid UTF-8")?;
    let expected_sha256 = parse_sha256sums(&sums_text, &asset_name).with_context(|| {
        format!("checksum for '{asset_name}' was not found in SHA256SUMS.txt for {tag}")
    })?;

    // 2. Stage artifact into a private 0700 directory
    let temp_dir = TempDirGuard::create_private("rusty-vpnclient-update")?;
    let staged_path = temp_dir.path.join(&asset_name);
    let asset_url = format!("{base_dl}/{asset_name}");

    let (_bytes, actual_sha256) = match https_get_to_file(
        &asset_url,
        &endpoints.tls_mode,
        &staged_path,
        MAX_DOWNLOAD_BYTES,
    )
    .await
    {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_file(&staged_path);
            return Err(e);
        }
    };

    if actual_sha256 != expected_sha256 {
        let _ = fs::remove_file(&staged_path);
        bail!(
            "SHA-256 verification failed for {asset_name} (expected {expected_sha256}, got {actual_sha256})"
        );
    }

    if let Err(e) = verify_file_sha256_and_magic(&staged_path, &expected_sha256, &install_method) {
        let _ = fs::remove_file(&staged_path);
        return Err(e);
    }

    Ok(StagedUpdate {
        _temp_dir: temp_dir,
        staged_path,
        sha256: expected_sha256,
        tag,
        version,
        install_method,
    })
}

fn validate_expected_sha256(hex_str: &str) -> Result<String> {
    let norm = hex_str.trim().to_ascii_lowercase();
    if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("expected SHA-256 must be a 64-character hex digest");
    }
    Ok(norm)
}

#[cfg(unix)]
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

fn refresh_user_launchers_if_present(
    bin_path: &Path,
    target_uid: u32,
    target_gid: u32,
    home: &Path,
) -> bool {
    #[cfg(unix)]
    {
        let desktop_entry = home.join(".local/share/applications/rusty-vpnclient.desktop");
        if desktop_entry.exists() {
            let _ = install_desktop_entry_for(home, target_uid, target_gid, bin_path);
        }
        let autostart_entry = home.join(".config/autostart/rusty-vpnclient-tray.desktop");
        if autostart_entry.exists() {
            let _ = install_tray_autostart_for(home, target_uid, target_gid, bin_path);
        }
    }
    #[cfg(windows)]
    {
        let _ = (
            install_desktop_entry_for(home, target_uid, target_gid, bin_path),
            crate::ui::desktop::is_tray_autostart_enabled()
                .then(|| install_tray_autostart_for(home, target_uid, target_gid, bin_path)),
        );
    }
    restart_user_tray_session(bin_path, target_uid, target_gid, home).unwrap_or(false)
}

#[cfg(unix)]
fn copy_and_atomic_replace_binary(src: &Path, dest: &Path) -> Result<()> {
    let parent = dest
        .parent()
        .with_context(|| format!("binary path {} has no parent directory", dest.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("failed creating {}", parent.display()))?;

    let tmp_dest = dest.with_file_name(format!(".rusty-vpnclient.new.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_dest);
    if let Err(e) = fs::copy(src, &tmp_dest) {
        let _ = fs::remove_file(&tmp_dest);
        return Err(e).with_context(|| {
            format!("failed copying {} to {}", src.display(), tmp_dest.display())
        });
    }
    if let Err(e) = fs::set_permissions(&tmp_dest, fs::Permissions::from_mode(0o755)) {
        let _ = fs::remove_file(&tmp_dest);
        return Err(e).context("failed setting 0755 permissions on new binary");
    }
    if let Err(e) = fs::rename(&tmp_dest, dest) {
        let _ = fs::remove_file(&tmp_dest);
        return Err(e).with_context(|| format!("failed replacing binary {}", dest.display()));
    }
    Ok(())
}

#[cfg(windows)]
fn copy_and_atomic_replace_binary(src: &Path, dest: &Path) -> Result<()> {
    let parent = dest
        .parent()
        .with_context(|| format!("binary path {} has no parent directory", dest.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("failed creating {}", parent.display()))?;

    // Windows allows renaming a currently running .exe, after which the new binary can be placed at `dest`.
    let old_path = dest.with_file_name(format!(
        ".{}.old.{}",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("rusty-vpnclient.exe"),
        std::process::id()
    ));
    let _ = fs::remove_file(&old_path);
    let moved_old = if dest.exists() {
        fs::rename(dest, &old_path)
            .with_context(|| format!("failed moving running binary {} aside", dest.display()))?;
        true
    } else {
        false
    };

    if let Err(e) = fs::copy(src, dest) {
        if moved_old {
            let _ = fs::rename(&old_path, dest);
        }
        return Err(e)
            .with_context(|| format!("failed copying {} to {}", src.display(), dest.display()));
    }
    if moved_old {
        let _ = fs::remove_file(&old_path);
    }
    Ok(())
}

#[cfg(unix)]
pub fn apply_staged_update(
    staged_path: &Path,
    expected_sha256: &str,
    install_method: &InstallMethod,
    target_uid: u32,
    target_gid: u32,
) -> Result<ApplyReport> {
    let expected = validate_expected_sha256(expected_sha256)?;
    let bin_path = install_method.binary_path();
    if !bin_path.is_absolute() {
        bail!("target binary path {} must be absolute", bin_path.display());
    }

    match install_method {
        InstallMethod::UserBinary { binary_path } => {
            verify_file_sha256_and_magic(staged_path, &expected, install_method)?;
            copy_and_atomic_replace_binary(staged_path, binary_path)?;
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
            if !is_elevated() {
                bail!("system self-update requires root privileges");
            }

            // Copy staged artifact into a fresh root-owned 0700 directory before verification (TOCTOU defense)
            let root_stage = TempDirGuard::create_private("rusty-vpnclient-root-stage")?;
            let root_bin_copy = root_stage.path.join("rusty-vpnclient");
            fs::copy(staged_path, &root_bin_copy).with_context(|| {
                format!(
                    "failed copying staged binary {} into root stage {}",
                    staged_path.display(),
                    root_bin_copy.display()
                )
            })?;
            verify_file_sha256_and_magic(&root_bin_copy, &expected, install_method)?;

            let backup_path =
                binary_path.with_file_name(format!(".rusty-vpnclient.bak.{}", std::process::id()));
            let _ = fs::remove_file(&backup_path);
            let had_backup = if binary_path.exists() {
                fs::copy(binary_path, &backup_path).with_context(|| {
                    format!("failed backing up existing {}", binary_path.display())
                })?;
                fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o755)).ok();
                true
            } else {
                false
            };

            if let Err(e) = copy_and_atomic_replace_binary(&root_bin_copy, binary_path) {
                let _ = fs::remove_file(&backup_path);
                return Err(e);
            }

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
                        if had_backup {
                            let _ = fs::remove_file(&backup_path);
                        }
                        let tray_running = user_home_for_uid(target_uid)
                            .map(|home| {
                                restart_user_tray_session(
                                    binary_path,
                                    target_uid,
                                    target_gid,
                                    &home,
                                )
                                .unwrap_or(false)
                            })
                            .unwrap_or(false);
                        Ok(ApplyReport {
                            restarted_daemon: true,
                            restarted_tray: tray_running,
                        })
                    }
                    Ok(o) => {
                        let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        if had_backup {
                            let _ = fs::rename(&backup_path, binary_path);
                        }
                        bail!(
                            "new binary install failed ({}); rolled back previous binary: {stderr}",
                            o.status
                        );
                    }
                    Err(e) => {
                        if had_backup {
                            let _ = fs::rename(&backup_path, binary_path);
                        }
                        Err(e).context("rolled back previous binary after execution failure")
                    }
                }
            } else {
                if had_backup {
                    let _ = fs::remove_file(&backup_path);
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
            if !is_elevated() {
                bail!("Debian package self-update requires root privileges");
            }

            let root_stage = TempDirGuard::create_private("rusty-vpnclient-deb-stage")?;
            let deb_filename = staged_path
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| n.ends_with(".deb"))
                .unwrap_or("rusty-vpnclient.deb");
            let root_deb_copy = root_stage.path.join(deb_filename);
            fs::copy(staged_path, &root_deb_copy).with_context(|| {
                format!(
                    "failed copying staged .deb {} into root stage {}",
                    staged_path.display(),
                    root_deb_copy.display()
                )
            })?;
            verify_file_sha256_and_magic(&root_deb_copy, &expected, install_method)?;
            // Make root-owned stage readable by unprivileged `_apt` user without granting write access
            fs::set_permissions(&root_stage.path, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&root_deb_copy, fs::Permissions::from_mode(0o644))?;

            let apt_available = Command::new("apt-get")
                .arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

            let install_out = if apt_available {
                Command::new("apt-get")
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .args(["install", "-y", "--allow-downgrades", "--"])
                    .arg(&root_deb_copy)
                    .output()
                    .context("failed executing `apt-get install` for .deb update")?
            } else {
                Command::new("dpkg")
                    .arg("-i")
                    .arg(&root_deb_copy)
                    .output()
                    .context("failed executing `dpkg -i` for .deb update")?
            };

            if !install_out.status.success() {
                let stderr = String::from_utf8_lossy(&install_out.stderr);
                let stdout = String::from_utf8_lossy(&install_out.stdout);
                bail!(
                    ".deb installation failed ({}): {} {}",
                    install_out.status,
                    stderr.trim(),
                    stdout.trim()
                );
            }

            let mut restarted_daemon = false;
            if Path::new(SYSTEMD_UNIT_PATH).exists() {
                let _ = Command::new("systemctl").arg("daemon-reload").output();
                if let Ok(o) = Command::new("systemctl")
                    .args(["restart", SYSTEMD_UNIT_NAME])
                    .output()
                {
                    if o.status.success() {
                        let _ = wait_for_daemon_socket(Path::new(DEFAULT_SOCKET_PATH));
                        restarted_daemon = true;
                    }
                }
            }

            let restarted_tray = user_home_for_uid(target_uid)
                .map(|home| {
                    restart_user_tray_session(binary_path, target_uid, target_gid, &home)
                        .unwrap_or(false)
                })
                .unwrap_or(false);

            Ok(ApplyReport {
                restarted_daemon,
                restarted_tray,
            })
        }
    }
}

#[cfg(windows)]
pub fn apply_staged_update(
    staged_path: &Path,
    expected_sha256: &str,
    install_method: &InstallMethod,
    target_uid: u32,
    target_gid: u32,
) -> Result<ApplyReport> {
    let expected = validate_expected_sha256(expected_sha256)?;
    let bin_path = install_method.binary_path();
    if !bin_path.is_absolute() {
        bail!("target binary path {} must be absolute", bin_path.display());
    }

    match install_method {
        InstallMethod::UserBinary { binary_path } => {
            verify_file_sha256_and_magic(staged_path, &expected, install_method)?;
            copy_and_atomic_replace_binary(staged_path, binary_path)?;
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
            if !is_elevated() {
                bail!("system self-update requires Administrator privileges");
            }

            let admin_stage = TempDirGuard::create_private("rusty-vpnclient-admin-stage")?;
            let staged_copy = admin_stage.path.join("rusty-vpnclient.exe");
            fs::copy(staged_path, &staged_copy).with_context(|| {
                format!(
                    "failed copying staged binary {} into {}",
                    staged_path.display(),
                    staged_copy.display()
                )
            })?;
            verify_file_sha256_and_magic(&staged_copy, &expected, install_method)?;

            if *daemon_installed {
                // Stop Windows service cleanly before replacing the binary on disk
                let _ = Command::new("sc")
                    .args(["stop", crate::systemd::WINDOWS_SERVICE_NAME])
                    .output();
                std::thread::sleep(Duration::from_millis(800));
            }

            copy_and_atomic_replace_binary(&staged_copy, binary_path)?;

            if *daemon_installed {
                let out = Command::new(binary_path)
                    .args(["install-daemon", "--binary"])
                    .arg(binary_path)
                    .arg("--no-copy-binary")
                    .output()
                    .with_context(|| {
                        format!(
                            "failed running updated `{}` install-daemon",
                            binary_path.display()
                        )
                    })?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    bail!(
                        "updated binary failed starting Windows service ({}): {}",
                        out.status,
                        stderr.trim()
                    );
                }
                let tray_running = user_home_for_uid(target_uid)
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
                    restarted_daemon: true,
                    restarted_tray: tray_running,
                })
            } else {
                let tray_running = user_home_for_uid(target_uid)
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
                    restarted_tray: tray_running,
                })
            }
        }
        InstallMethod::DebianPackage { .. } => {
            bail!("Debian package updates are only supported on Debian/Ubuntu Linux")
        }
    }
}

#[cfg(unix)]
fn find_pkexec() -> &'static str {
    if Path::new("/usr/bin/pkexec").exists() {
        "/usr/bin/pkexec"
    } else {
        "pkexec"
    }
}

pub fn apply_staged_with_privilege(
    staged: &StagedUpdate,
    elevation: ElevationMethod,
    target_uid: u32,
    target_gid: u32,
) -> Result<ApplyReport> {
    if !staged.install_method.needs_root() || is_elevated() || elevation == ElevationMethod::Direct
    {
        return apply_staged_update(
            &staged.staged_path,
            &staged.sha256,
            &staged.install_method,
            target_uid,
            target_gid,
        );
    }

    let current_exe =
        std::env::current_exe().context("failed locating current rusty-vpnclient binary")?;
    let current_exe = canonicalize_exe_path(current_exe);
    let slug = staged.install_method.cli_slug();
    let target_bin = staged.install_method.binary_path().to_string_lossy();
    let uid_str = target_uid.to_string();

    let helper_args = [
        "self-update",
        "--apply-staged",
        &staged.staged_path.to_string_lossy(),
        "--expected-sha256",
        &staged.sha256,
        "--install-method",
        slug,
        "--target-bin",
        target_bin.as_ref(),
        "--user",
        &uid_str,
    ];

    match elevation {
        ElevationMethod::Sudo => {
            let status = Command::new("sudo")
                .arg(&current_exe)
                .args(helper_args)
                .status()
                .context("failed running `sudo rusty-vpnclient self-update --apply-staged`")?;
            if !status.success() {
                bail!("privileged self-update via sudo failed ({status})");
            }
            Ok(ApplyReport {
                restarted_daemon: matches!(
                    staged.install_method,
                    InstallMethod::SystemInstall {
                        daemon_installed: true,
                        ..
                    } | InstallMethod::DebianPackage { .. }
                ),
                restarted_tray: true,
            })
        }
        ElevationMethod::Pkexec => {
            #[cfg(unix)]
            {
                let out = Command::new(find_pkexec())
                    .arg(&current_exe)
                    .args(helper_args)
                    .output()
                    .context(
                        "failed running `pkexec rusty-vpnclient self-update --apply-staged`",
                    )?;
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
                Ok(ApplyReport {
                    restarted_daemon: matches!(
                        staged.install_method,
                        InstallMethod::SystemInstall {
                            daemon_installed: true,
                            ..
                        } | InstallMethod::DebianPackage { .. }
                    ),
                    restarted_tray: true,
                })
            }
            #[cfg(not(unix))]
            {
                let _ = helper_args;
                bail!("pkexec is only available on Unix systems")
            }
        }
        ElevationMethod::Uac => {
            #[cfg(windows)]
            {
                let owned_args: Vec<String> =
                    helper_args.iter().map(|s| (*s).to_string()).collect();
                let code = crate::platform::run_elevated_and_wait(&current_exe, &owned_args)?;
                if code != 0 {
                    bail!("privileged self-update via UAC failed (exit code {code})");
                }
                Ok(ApplyReport {
                    restarted_daemon: matches!(
                        staged.install_method,
                        InstallMethod::SystemInstall {
                            daemon_installed: true,
                            ..
                        }
                    ),
                    restarted_tray: true,
                })
            }
            #[cfg(not(windows))]
            {
                let _ = helper_args;
                bail!("UAC elevation is only available on Windows")
            }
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
    use std::sync::Arc;

    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::server::TlsStream as ServerTlsStream;
    use tokio_rustls::TlsAcceptor;

    fn make_pinned_tls_server() -> (TlsAcceptor, TlsVerifyMode) {
        let cert = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let der: CertificateDer<'static> = cert.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&Sha256::digest(der.as_ref()));

        let provider = crate::providers::tls::ring_provider();
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der], key)
            .unwrap();
        (
            TlsAcceptor::from(Arc::new(server_cfg)),
            TlsVerifyMode::PinnedSha256(fp),
        )
    }

    #[test]
    fn test_semver_parse_and_ordering() {
        let v011 = SemVer::parse("0.1.1").unwrap();
        let v012_v = SemVer::parse("v0.1.2").unwrap();
        let v0110 = SemVer::parse("v0.1.10").unwrap();
        let v012_alpha1 = SemVer::parse("v0.1.2-alpha.1").unwrap();
        let v012_alpha2 = SemVer::parse("v0.1.2-alpha.2").unwrap();
        let v012_beta = SemVer::parse("v0.1.2-beta").unwrap();

        assert!(v012_v > v011);
        assert!(v0110 > v012_v);
        assert!(v012_v > v012_alpha1);
        assert!(v012_alpha2 > v012_alpha1);
        assert!(v012_beta > v012_alpha2);
        assert_eq!(
            SemVer::parse("v1.2.3+build.45").unwrap().to_string(),
            "1.2.3"
        );

        assert!(SemVer::parse("0.1").is_err());
        assert!(SemVer::parse("v1.2.3.4").is_err());
        assert!(SemVer::parse("1.2.3-").is_err());
    }

    #[test]
    fn test_validate_tag_name_safety() {
        assert_eq!(validate_tag_name("0.1.2").unwrap(), "v0.1.2");
        assert_eq!(validate_tag_name("v0.1.2").unwrap(), "v0.1.2");
        assert_eq!(validate_tag_name("V0.2.0-rc.1").unwrap(), "v0.2.0-rc.1");

        assert!(validate_tag_name("").is_err());
        assert!(validate_tag_name("v0.1.2/../../etc").is_err());
        assert!(validate_tag_name("v0.1.2?foo=bar").is_err());
        assert!(validate_tag_name("not-a-version").is_err());
    }

    #[test]
    fn test_parse_https_url_and_redirects() {
        let u = parse_https_url(
            "https://github.com/org/repo/releases/download/v0.1.2/app?token=abc&sig=123",
        )
        .unwrap();
        assert_eq!(u.host, "github.com");
        assert_eq!(u.port, 443);
        assert_eq!(
            u.path_and_query,
            "/org/repo/releases/download/v0.1.2/app?token=abc&sig=123"
        );

        let u6 = parse_https_url("https://[::1]:8443/api").unwrap();
        assert_eq!(u6.host, "::1");
        assert_eq!(u6.port, 8443);
        assert_eq!(u6.path_and_query, "/api");

        // HTTP scheme must be refused
        assert!(parse_https_url("http://github.com/a").is_err());
        assert!(parse_https_url("https://github.com/a\r\nEvil: 1").is_err());

        // Redirects
        assert!(resolve_redirect_url(&u, "http://insecure.example.com/bin").is_err());
        assert_eq!(
            resolve_redirect_url(&u, "/other/path?x=1").unwrap(),
            "https://github.com/other/path?x=1"
        );
        assert_eq!(
            resolve_redirect_url(&u, "https://objects.githubusercontent.com/dl?a=1&b=2").unwrap(),
            "https://objects.githubusercontent.com/dl?a=1&b=2"
        );
    }

    #[test]
    fn test_parse_sha256sums_and_systemd_exec() {
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sums = format!(
            "{}  rusty-vpnclient-x86_64-unknown-linux-gnu\n\
             {} *./rusty-vpnclient_0.1.2_amd64.deb\n",
            hex64.to_ascii_uppercase(),
            "fedcba98".repeat(8)
        );
        assert_eq!(
            parse_sha256sums(&sums, "rusty-vpnclient-x86_64-unknown-linux-gnu").as_deref(),
            Some(hex64)
        );
        assert_eq!(
            parse_sha256sums(&sums, "rusty-vpnclient_0.1.2_amd64.deb").as_deref(),
            Some("fedcba98".repeat(8).as_str())
        );
        assert_eq!(parse_sha256sums(&sums, "missing.deb"), None);

        let unit = "\
[Service]
ExecStart=/usr/local/bin/rusty-vpnclient daemon --allowed-uid 1000
";
        assert_eq!(
            parse_systemd_exec_binary(unit),
            Some(PathBuf::from("/usr/local/bin/rusty-vpnclient"))
        );

        let unit_quoted = "ExecStart=\"/opt/my tools/rusty-vpnclient\" daemon\n";
        assert_eq!(
            parse_systemd_exec_binary(unit_quoted),
            Some(PathBuf::from("/opt/my tools/rusty-vpnclient"))
        );
    }

    async fn read_http_req_target(stream: &mut ServerTlsStream<TcpStream>) -> String {
        let mut reader = BufReader::new(stream);
        let mut first_line = String::new();
        reader.read_line(&mut first_line).await.unwrap();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 || line == "\r\n" {
                break;
            }
        }
        first_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .to_string()
    }

    #[tokio::test]
    async fn test_check_for_updates_api_and_rate_limit_fallback() {
        let (acceptor, tls_mode) = make_pinned_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            // Request 1: API JSON success
            if let Ok((tcp, _)) = listener.accept().await {
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let target = read_http_req_target(&mut tls).await;
                assert_eq!(
                    target,
                    "/repos/caceresjayder/rusty-vpnclient/releases/latest"
                );
                let body = r#"{"tag_name":"v9.9.9","html_url":"https://github.com/caceresjayder/rusty-vpnclient/releases/tag/v9.9.9","published_at":"2026-12-15T12:00:00Z","body":"Release highlights"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                tls.write_all(resp.as_bytes()).await.unwrap();
                tls.shutdown().await.ok();
            }

            // Request 2: API returns 403 rate limit -> fallback hits web /releases/latest returning 302
            if let Ok((tcp, _)) = listener.accept().await {
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let _ = read_http_req_target(&mut tls).await;
                let resp =
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                tls.write_all(resp.as_bytes()).await.unwrap();
                tls.shutdown().await.ok();
            }
            if let Ok((tcp, _)) = listener.accept().await {
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let target = read_http_req_target(&mut tls).await;
                assert_eq!(target, "/caceresjayder/rusty-vpnclient/releases/latest");
                let resp = "HTTP/1.1 302 Found\r\nLocation: /caceresjayder/rusty-vpnclient/releases/tag/v8.8.8\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                tls.write_all(resp.as_bytes()).await.unwrap();
                tls.shutdown().await.ok();
            }
        });

        let endpoints = UpdaterEndpoints {
            api_base: format!("https://localhost:{port}"),
            web_base: format!("https://localhost:{port}"),
            repo: GITHUB_REPO.to_string(),
            tls_mode,
        };
        let method = InstallMethod::UserBinary {
            binary_path: PathBuf::from("/home/test/.local/bin/rusty-vpnclient"),
        };

        let res1 = check_for_updates_with(&endpoints, method.clone(), ArchTarget::X86_64)
            .await
            .unwrap();
        assert!(res1.update_available);
        assert_eq!(res1.latest_version, "9.9.9");
        assert_eq!(res1.latest_tag, "v9.9.9");
        assert_eq!(res1.release_notes.as_deref(), Some("Release highlights"));
        assert_eq!(res1.asset_name, ArchTarget::X86_64.binary_asset_name());

        let res2 = check_for_updates_with(&endpoints, method, ArchTarget::Aarch64)
            .await
            .unwrap();
        assert!(res2.update_available);
        assert_eq!(res2.latest_version, "8.8.8");
        assert_eq!(res2.latest_tag, "v8.8.8");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_stage_and_apply_user_binary_via_redirect_and_chunked() {
        let (acceptor, tls_mode) = make_pinned_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let fake_bin: Vec<u8> = if cfg!(windows) {
            b"MZ-mock-rusty-vpnclient-binary-v9.9.9".to_vec()
        } else {
            b"\x7fELF-mock-rusty-vpnclient-binary-v9.9.9".to_vec()
        };
        let digest = hex::encode(Sha256::digest(&fake_bin));
        let asset_name = ArchTarget::X86_64.binary_asset_name();
        let sums_body = format!("{digest}  {asset_name}\n");

        let server = tokio::spawn(async move {
            // 1. SHA256SUMS.txt
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let t1 = read_http_req_target(&mut tls).await;
            assert!(t1.ends_with("/SHA256SUMS.txt"));
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sums_body.len(),
                sums_body
            );
            tls.write_all(r1.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();

            // 2. Binary initial request -> 302 redirect with query params
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let r2 = format!(
                "HTTP/1.1 302 Found\r\nLocation: https://localhost:{port}/cdn/blob?sig=xyz&exp=999\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(r2.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();

            // 3. Binary redirect target -> chunked Transfer-Encoding
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let t3 = read_http_req_target(&mut tls).await;
            assert_eq!(t3, "/cdn/blob?sig=xyz&exp=999");

            let mid = fake_bin.len() / 2;
            let part1 = &fake_bin[..mid];
            let part2 = &fake_bin[mid..];
            let mut chunked_resp =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    .to_vec();
            chunked_resp.extend_from_slice(format!("{:x}\r\n", part1.len()).as_bytes());
            chunked_resp.extend_from_slice(part1);
            chunked_resp.extend_from_slice(b"\r\n");
            chunked_resp.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
            chunked_resp.extend_from_slice(part2);
            chunked_resp.extend_from_slice(b"\r\n0\r\n\r\n");
            tls.write_all(&chunked_resp).await.unwrap();
            tls.shutdown().await.ok();
        });

        let temp_install = TempDirGuard::create_private("rusty-vpnclient-target").unwrap();
        let target_bin = temp_install.path.join("rusty-vpnclient");
        fs::write(&target_bin, b"\x7fELF-old-version").unwrap();

        let endpoints = UpdaterEndpoints {
            api_base: format!("https://localhost:{port}"),
            web_base: format!("https://localhost:{port}"),
            repo: GITHUB_REPO.to_string(),
            tls_mode,
        };
        let method = InstallMethod::UserBinary {
            binary_path: target_bin.clone(),
        };

        let staged = stage_update(&endpoints, "v9.9.9", method.clone(), ArchTarget::X86_64)
            .await
            .unwrap();
        assert_eq!(staged.sha256, digest);
        assert_eq!(staged.version, "9.9.9");

        let report =
            apply_staged_update(&staged.staged_path, &staged.sha256, &method, 65534, 65534)
                .unwrap();
        assert!(!report.restarted_daemon);

        let installed_bytes = fs::read(&target_bin).unwrap();
        let expected_bytes: &[u8] = if cfg!(windows) {
            b"MZ-mock-rusty-vpnclient-binary-v9.9.9"
        } else {
            b"\x7fELF-mock-rusty-vpnclient-binary-v9.9.9"
        };
        assert_eq!(installed_bytes, expected_bytes);
        #[cfg(unix)]
        {
            let mode = fs::metadata(&target_bin).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_security_rejects_checksum_mismatch_http_downgrade_and_truncation() {
        let (acceptor, tls_mode) = make_pinned_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asset_name = ArchTarget::X86_64.binary_asset_name();

        let server = tokio::spawn(async move {
            // Case A: Bad checksum
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let wrong_sums = format!("{}  {asset_name}\n", "aa".repeat(32));
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                wrong_sums.len(),
                wrong_sums
            );
            tls.write_all(r1.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();

            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let payload: &[u8] = if cfg!(windows) {
                b"MZ-tampered"
            } else {
                b"\x7fELF-tampered"
            };
            let mut r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            r2.extend_from_slice(payload);
            tls.write_all(&r2).await.unwrap();
            tls.shutdown().await.ok();

            // Case B: http:// redirect downgrade
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let r3 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                wrong_sums.len(),
                wrong_sums
            );
            tls.write_all(r3.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();

            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let r4 = "HTTP/1.1 302 Found\r\nLocation: http://evil.example.com/payload\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            tls.write_all(r4.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();

            // Case C: Truncated Content-Length body
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let r5 = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort";
            tls.write_all(r5.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();
        });

        let endpoints = UpdaterEndpoints {
            api_base: format!("https://localhost:{port}"),
            web_base: format!("https://localhost:{port}"),
            repo: GITHUB_REPO.to_string(),
            tls_mode: tls_mode.clone(),
        };
        let method = InstallMethod::UserBinary {
            binary_path: PathBuf::from("/home/test/.local/bin/rusty-vpnclient"),
        };

        let err_sha = stage_update(&endpoints, "v1.0.0", method.clone(), ArchTarget::X86_64)
            .await
            .unwrap_err();
        assert!(
            format!("{err_sha:#}").contains("SHA-256 verification failed"),
            "unexpected error: {err_sha:#}"
        );

        let err_http = stage_update(&endpoints, "v1.0.0", method, ArchTarget::X86_64)
            .await
            .unwrap_err();
        assert!(
            format!("{err_http:#}").contains("insecure HTTP downgrade"),
            "unexpected error: {err_http:#}"
        );

        let err_trunc = https_get_bytes(
            &format!("https://localhost:{port}/truncated"),
            &tls_mode,
            &[],
            false,
            MAX_API_BYTES,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err_trunc:#}").contains("truncated HTTPS download"),
            "unexpected error: {err_trunc:#}"
        );

        server.await.unwrap();
    }
}
