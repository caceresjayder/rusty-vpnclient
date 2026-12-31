pub mod http;
pub mod install;
pub mod manifest;
pub mod semver;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::providers::tls::TlsVerifyMode;

pub use http::{
    is_allowed_github_host, is_disallowed_ip, parse_https_url, resolve_redirect_url,
    validate_release_html_url, ParsedHttpsUrl, RedirectPolicy,
};
pub use install::{
    apply_staged_update, apply_staged_update_with_options, apply_staged_with_privilege,
    apply_staged_with_privilege_options, default_target_user_ids, detect_install_method,
    parse_systemd_exec_binary, ApplyOptions,
};
pub use manifest::{
    decode_ed25519_pubkey, decode_ed25519_signature, parse_sha256sums,
    validate_attestation_bundles, validate_attestation_response, verify_ed25519_signature,
    ReleaseVerification, RELEASE_PUBKEY_ENV, RELEASE_SIGNER_WORKFLOW_PATH,
};
pub use semver::{ensure_not_downgrade, validate_tag_name, SemVer};

use http::{
    header_value, https_get_bytes_with_policy, https_get_to_file_with_policy, MAX_API_BYTES,
    MAX_DOWNLOAD_BYTES,
};
use install::{verify_file_magic, TempDirGuard};
use manifest::{verify_with_gh_attestation, GhVerifyOutcome};

pub const GITHUB_REPO: &str = "caceresjayder/rusty-vpnclient";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GITHUB_API_BASE: &str = "https://api.github.com";
pub const GITHUB_WEB_BASE: &str = "https://github.com";

const RELEASE_NOTES_MAX_CHARS: usize = 4096;
pub(crate) const MAX_SIG_BYTES: usize = 4096;

fn write_private_stage_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let path = dir.join(name);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("failed creating verification artifact {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed writing verification artifact {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed syncing verification artifact {}", path.display()))?;
    Ok(path)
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
        match self {
            Self::X86_64 => "x86_64-unknown-linux-gnu",
            Self::Aarch64 => "aarch64-unknown-linux-gnu",
        }
    }

    pub fn deb_arch(self) -> &'static str {
        match self {
            Self::X86_64 => "amd64",
            Self::Aarch64 => "arm64",
        }
    }

    pub fn binary_asset_name(self) -> String {
        format!("rusty-vpnclient-{}", self.rust_triple())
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
            } => "System install (binary + systemd daemon)",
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

#[derive(Debug, Clone)]
pub struct StageOptions {
    /// Explicit opt-out allowing updates when neither an Ed25519 signature nor a GitHub
    /// build-provenance attestation can be verified. Defaults to `false` (fail closed).
    pub allow_unsigned: bool,
    /// Allow staging a release older than `CURRENT_VERSION`. Defaults to `false`.
    pub allow_downgrade: bool,
    /// Optional explicit 32-byte Ed25519 release public key overriding
    /// `option_env!("RUSTY_VPNCLIENT_RELEASE_PUBKEY")`.
    pub ed25519_pubkey: Option<[u8; 32]>,
    /// Whether to invoke `/usr/bin/gh` or `/usr/local/bin/gh` for Sigstore attestation verification.
    pub use_gh_cli: bool,
}

impl Default for StageOptions {
    fn default() -> Self {
        Self {
            allow_unsigned: false,
            allow_downgrade: false,
            ed25519_pubkey: None,
            use_gh_cli: true,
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
pub struct StagedUpdate {
    _temp_dir: TempDirGuard,
    pub staged_path: PathBuf,
    pub sha256: String,
    pub tag: String,
    pub version: String,
    pub asset_name: String,
    pub checksums_path: PathBuf,
    pub signature_path: Option<PathBuf>,
    pub attestation_bundle_path: Option<PathBuf>,
    pub allow_unsigned: bool,
    pub install_method: InstallMethod,
    pub verification: ReleaseVerification,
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
    check_for_updates_with_policy(endpoints, install_method, arch, &RedirectPolicy::GithubOnly)
        .await
}

async fn check_for_updates_with_policy(
    endpoints: &UpdaterEndpoints,
    install_method: InstallMethod,
    arch: ArchTarget,
    policy: &RedirectPolicy,
) -> Result<UpdateCheckResult> {
    let api_base = endpoints.api_base.trim_end_matches('/');
    let web_base = endpoints.web_base.trim_end_matches('/');
    let repo = endpoints.repo.trim_matches('/');
    let api_url = format!("{api_base}/repos/{repo}/releases/latest");

    let api_headers = [
        ("Accept", "application/vnd.github+json"),
        ("X-GitHub-Api-Version", "2022-11-28"),
    ];

    let resp = https_get_bytes_with_policy(
        &api_url,
        &endpoints.tls_mode,
        &api_headers,
        true,
        MAX_API_BYTES,
        policy,
    )
    .await?;

    let (latest_tag, release_url, published_at, release_notes) =
        if (200..300).contains(&resp.status) {
            let parsed: GithubReleaseApi = serde_json::from_slice(&resp.body)
                .context("failed parsing GitHub Releases API JSON response")?;
            let tag = validate_tag_name(&parsed.tag_name)?;
            let fallback_html = format!("{web_base}/{repo}/releases/tag/{tag}");
            let raw_url = parsed.html_url.unwrap_or(fallback_html);
            let url = validate_release_html_url(&raw_url, web_base, repo, policy)?;
            let notes = parsed
                .body
                .map(|b| truncate_utf8(b.trim(), RELEASE_NOTES_MAX_CHARS))
                .filter(|b| !b.is_empty());
            (tag, url, parsed.published_at, notes)
        } else if resp.status == 403 || resp.status == 429 {
            // Fallback on GitHub API rate-limit using HTML /releases/latest redirect Location header
            let fallback_url = format!("{web_base}/{repo}/releases/latest");
            let web_resp = https_get_bytes_with_policy(
                &fallback_url,
                &endpoints.tls_mode,
                &[],
                false,
                MAX_API_BYTES,
                policy,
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
            let fallback_parsed = parse_https_url(&fallback_url)?;
            let resolved = http::resolve_redirect_url_with_policy(&fallback_parsed, loc, policy)?;
            let validated = validate_release_html_url(&resolved, web_base, repo, policy)?;
            let expected_tag_prefix = format!("/{repo}/releases/tag/");
            let validated_parsed = parse_https_url(&validated)?;
            let raw_tag = validated_parsed
                .path_and_query
                .strip_prefix(&expected_tag_prefix)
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

pub async fn stage_update(
    endpoints: &UpdaterEndpoints,
    version_or_tag: &str,
    install_method: InstallMethod,
    arch: ArchTarget,
) -> Result<StagedUpdate> {
    stage_update_with_options(
        endpoints,
        version_or_tag,
        install_method,
        arch,
        &StageOptions::default(),
    )
    .await
}

pub async fn stage_update_with_options(
    endpoints: &UpdaterEndpoints,
    version_or_tag: &str,
    install_method: InstallMethod,
    arch: ArchTarget,
    options: &StageOptions,
) -> Result<StagedUpdate> {
    stage_update_with_policy_and_options(
        endpoints,
        version_or_tag,
        install_method,
        arch,
        &RedirectPolicy::GithubOnly,
        options,
    )
    .await
}

async fn stage_update_with_policy_and_options(
    endpoints: &UpdaterEndpoints,
    version_or_tag: &str,
    install_method: InstallMethod,
    arch: ArchTarget,
    policy: &RedirectPolicy,
    options: &StageOptions,
) -> Result<StagedUpdate> {
    let tag = validate_tag_name(version_or_tag)?;
    let target_sv = SemVer::parse(&tag)?;
    let current_sv = SemVer::parse(CURRENT_VERSION)?;
    ensure_not_downgrade(&target_sv, &current_sv, options.allow_downgrade)?;

    let version = target_sv.to_string();
    let asset_name = install_method.asset_name(arch, &version);

    let api_base = endpoints.api_base.trim_end_matches('/');
    let web_base = endpoints.web_base.trim_end_matches('/');
    let repo = endpoints.repo.trim_matches('/');
    let base_dl = format!("{web_base}/{repo}/releases/download/{tag}");

    // 1. Fetch and parse SHA256SUMS.txt first (fail fast if asset, checksum, or duplicates exist)
    let sums_url = format!("{base_dl}/SHA256SUMS.txt");
    let sums_resp = https_get_bytes_with_policy(
        &sums_url,
        &endpoints.tls_mode,
        &[],
        true,
        MAX_API_BYTES,
        policy,
    )
    .await?;
    if !(200..300).contains(&sums_resp.status) {
        bail!(
            "failed fetching SHA256SUMS.txt for {tag} (HTTP {})",
            sums_resp.status
        );
    }
    let sums_text =
        String::from_utf8(sums_resp.body.clone()).context("SHA256SUMS.txt is not valid UTF-8")?;
    let expected_sha256 = parse_sha256sums(&sums_text, &asset_name)?.with_context(|| {
        format!("checksum for '{asset_name}' was not found in SHA256SUMS.txt for {tag}")
    })?;

    // 2. Check optional detached Ed25519 signature (SHA256SUMS.txt.sig)
    let configured_pubkey = match options.ed25519_pubkey {
        Some(pk) => Some(pk),
        None => match RELEASE_PUBKEY_ENV {
            Some(raw) if !raw.trim().is_empty() => Some(decode_ed25519_pubkey(raw)?),
            _ => None,
        },
    };

    let mut ed25519_verified = false;
    let mut verified_sig_bytes: Option<Vec<u8>> = None;
    let ed25519_note = String::from("no release Ed25519 public key configured");
    if let Some(ref pubkey) = configured_pubkey {
        let sig_url = format!("{base_dl}/SHA256SUMS.txt.sig");
        let sig_resp = https_get_bytes_with_policy(
            &sig_url,
            &endpoints.tls_mode,
            &[],
            true,
            MAX_SIG_BYTES,
            policy,
        )
        .await
        .with_context(|| {
            format!("failed fetching required detached signature SHA256SUMS.txt.sig for {tag}")
        })?;
        if !(200..300).contains(&sig_resp.status) {
            bail!(
                "refusing update {tag} ({asset_name}): Ed25519 release public key is configured, but SHA256SUMS.txt.sig returned HTTP {}",
                sig_resp.status
            );
        }
        verify_ed25519_signature(&sums_resp.body, &sig_resp.body, pubkey)?;
        verified_sig_bytes = Some(sig_resp.body);
        ed25519_verified = true;
    }

    // 3. Stage artifact and verification material into a private 0700 directory
    let temp_dir = TempDirGuard::create_private("rusty-vpnclient-update")?;
    let checksums_path =
        write_private_stage_file(&temp_dir.path, "SHA256SUMS.txt", &sums_resp.body)?;
    let signature_path = match verified_sig_bytes.as_deref() {
        Some(sig) => Some(write_private_stage_file(
            &temp_dir.path,
            "SHA256SUMS.txt.sig",
            sig,
        )?),
        None => None,
    };
    let staged_path = temp_dir.path.join(&asset_name);
    let asset_url = format!("{base_dl}/{asset_name}");

    let (_bytes, actual_sha256) = match https_get_to_file_with_policy(
        &asset_url,
        &endpoints.tls_mode,
        &staged_path,
        MAX_DOWNLOAD_BYTES,
        policy,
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

    // Check only the 8-byte magic header here; root re-hashes in apply_staged_update for TOCTOU defense
    if let Err(e) = verify_file_magic(&staged_path, &install_method) {
        let _ = fs::remove_file(&staged_path);
        return Err(e);
    }

    // 4. Require cryptographically verified Ed25519 signature OR `gh attestation verify`
    //    (never accept unverified GitHub Attestations API JSON on its own).
    let mut attestation_bundle_path: Option<PathBuf> = None;
    let verification = if ed25519_verified {
        ReleaseVerification::Ed25519Signature
    } else {
        let source_ref = format!("refs/tags/{tag}");
        let mut verified = None;
        let mut att_note = String::new();
        let mut gh_rejected_errors: Vec<String> = Vec::new();

        if options.use_gh_cli {
            let att_url = format!("{api_base}/repos/{repo}/attestations/sha256:{actual_sha256}");
            let api_headers = [
                ("Accept", "application/vnd.github+json"),
                ("X-GitHub-Api-Version", "2022-11-28"),
            ];

            match https_get_bytes_with_policy(
                &att_url,
                &endpoints.tls_mode,
                &api_headers,
                true,
                MAX_API_BYTES,
                policy,
            )
            .await
            {
                Ok(att_resp) if (200..300).contains(&att_resp.status) => {
                    match validate_attestation_bundles(
                        &att_resp.body,
                        &actual_sha256,
                        repo,
                        RELEASE_SIGNER_WORKFLOW_PATH,
                        Some(&asset_name),
                        Some(&tag),
                    ) {
                        Ok(bundles) if !bundles.is_empty() => {
                            let mut gh_unavailable = None;
                            for (idx, bundle_json) in bundles.iter().enumerate() {
                                match verify_with_gh_attestation(
                                    &staged_path,
                                    Some(bundle_json),
                                    repo,
                                    &source_ref,
                                    &temp_dir.path,
                                ) {
                                    GhVerifyOutcome::Verified => {
                                        attestation_bundle_path = Some(write_private_stage_file(
                                            &temp_dir.path,
                                            "attestation.bundle.json",
                                            bundle_json.as_bytes(),
                                        )?);
                                        verified = Some(ReleaseVerification::GhAttestation);
                                        break;
                                    }
                                    GhVerifyOutcome::Unsupported => {
                                        gh_unavailable =
                                            Some("gh CLI lacks 'attestation verify' subcommand");
                                        break;
                                    }
                                    GhVerifyOutcome::NotFound => {
                                        gh_unavailable = Some(
                                            "trusted gh binary (/usr/bin/gh or /usr/local/bin/gh) not found",
                                        );
                                        break;
                                    }
                                    GhVerifyOutcome::Failed(reason) => {
                                        gh_rejected_errors
                                            .push(format!("bundle #{}: {reason}", idx + 1));
                                    }
                                }
                            }
                            if verified.is_none() {
                                if let Some(msg) = gh_unavailable {
                                    att_note = msg.to_string();
                                } else if !gh_rejected_errors.is_empty() {
                                    let _ = fs::remove_file(&staged_path);
                                    bail!(
                                        "GitHub CLI attestation verification failed for all {} matching bundle(s): {}",
                                        gh_rejected_errors.len(),
                                        gh_rejected_errors.join("; ")
                                    );
                                }
                            }
                        }
                        Ok(_) => {
                            att_note = format!(
                                "no matching build-provenance attestation for {repo}/{RELEASE_SIGNER_WORKFLOW_PATH} ({asset_name} @ {source_ref})"
                            );
                        }
                        Err(e) => {
                            att_note = format!("invalid Attestations API payload: {e:#}");
                        }
                    }
                }
                Ok(att_resp) => {
                    att_note = format!("Attestations API returned HTTP {}", att_resp.status);
                }
                Err(e) => {
                    att_note = format!("Attestations API lookup failed: {e:#}");
                }
            }

            if verified.is_none() {
                match verify_with_gh_attestation(
                    &staged_path,
                    None,
                    repo,
                    &source_ref,
                    &temp_dir.path,
                ) {
                    GhVerifyOutcome::Verified => {
                        verified = Some(ReleaseVerification::GhAttestation);
                    }
                    GhVerifyOutcome::Failed(reason) => {
                        att_note = format!("{att_note}; gh attestation verify failed: {reason}");
                    }
                    GhVerifyOutcome::Unsupported | GhVerifyOutcome::NotFound => {}
                }
            }
        } else {
            att_note =
                "gh CLI verification disabled; unverified Attestations API JSON is not trusted"
                    .to_string();
        }

        match verified {
            Some(v) => v,
            None if options.allow_unsigned => {
                warn!(
                    "proceeding with UNSIGNED update {tag} ({asset_name}) due to explicit allow_unsigned opt-out ({ed25519_note}; {att_note})"
                );
                ReleaseVerification::UnsignedAllowed
            }
            None => {
                let _ = fs::remove_file(&staged_path);
                bail!(
                    "refusing unverified update {tag} ({asset_name}): Ed25519 check unavailable ({ed25519_note}) and provenance attestation verification failed ({att_note}). Pass explicit allow_unsigned opt-out only if you accept the risk."
                );
            }
        }
    };

    Ok(StagedUpdate {
        _temp_dir: temp_dir,
        staged_path,
        sha256: expected_sha256,
        tag,
        version,
        asset_name,
        checksums_path,
        signature_path,
        attestation_bundle_path,
        allow_unsigned: verification == ReleaseVerification::UnsignedAllowed,
        install_method,
        verification,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use base64::Engine as _;
    use rcgen::generate_simple_self_signed;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use sha2::{Digest, Sha256};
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

    fn make_ed25519_keypair() -> (Ed25519KeyPair, [u8; 32]) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(kp.public_key().as_ref());
        (kp, pubkey)
    }

    fn make_attestation_json(
        sha256: &str,
        repo: &str,
        wf_path: &str,
        include_sig: bool,
    ) -> Vec<u8> {
        let statement = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [
                {
                    "name": "rusty-vpnclient-x86_64-unknown-linux-gnu",
                    "digest": { "sha256": sha256 }
                }
            ],
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "workflow": {
                            "repository": format!("https://github.com/{repo}"),
                            "path": wf_path,
                            "ref": "refs/tags/v9.9.9"
                        }
                    }
                }
            }
        });
        let payload_b64 = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&statement).unwrap());
        let sigs = if include_sig {
            serde_json::json!([{ "sig": "bW9ja3NpZw==" }])
        } else {
            serde_json::json!([])
        };
        serde_json::to_vec(&serde_json::json!({
            "attestations": [
                {
                    "bundle": {
                        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                        "verificationMaterial": { "certificate": {} },
                        "dsseEnvelope": {
                            "payloadType": "application/vnd.in-toto+json",
                            "payload": payload_b64,
                            "signatures": sigs
                        }
                    }
                }
            ]
        }))
        .unwrap()
    }

    async fn read_http_req_target(stream: &mut ServerTlsStream<tokio::net::TcpStream>) -> String {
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

        assert!(ensure_not_downgrade(&v011, &v012_v, false).is_err());
        assert!(ensure_not_downgrade(&v011, &v012_v, true).is_ok());
        assert!(ensure_not_downgrade(&v012_v, &v012_v, false).is_ok());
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
    fn test_parse_https_url_redirects_allowlist_and_private_ips() {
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

        // Case-insensitive https scheme ok; http, spaces, non-ASCII, CRLF rejected
        assert!(parse_https_url("HTTPS://github.com/a").is_ok());
        assert!(parse_https_url("http://github.com/a").is_err());
        assert!(parse_https_url("HTTP://github.com/a").is_err());
        assert!(parse_https_url("https://github.com/a b").is_err());
        assert!(parse_https_url("https://github.com/café").is_err());
        assert!(parse_https_url("https://github.com/a\r\nEvil: 1").is_err());

        // Redirects: allowlist, port 443, scheme case-insensitivity
        assert!(resolve_redirect_url(&u, "http://insecure.example.com/bin").is_err());
        assert!(resolve_redirect_url(&u, "HTTP://github.com/bin").is_err());
        assert!(resolve_redirect_url(&u, "ftp://github.com/bin").is_err());
        assert!(resolve_redirect_url(&u, "https://evil.example.com/bin").is_err());
        assert!(resolve_redirect_url(&u, "https://evilgithubusercontent.com/bin").is_err());
        assert!(resolve_redirect_url(&u, "https://github.com:8443/bin").is_err());
        assert!(resolve_redirect_url(&u, "https://127.0.0.1/bin").is_err());
        assert!(resolve_redirect_url(&u, "https://[::1]/bin").is_err());
        assert_eq!(
            resolve_redirect_url(&u, "/other/path?x=1").unwrap(),
            "https://github.com/other/path?x=1"
        );
        assert_eq!(
            resolve_redirect_url(&u, "https://objects.githubusercontent.com/dl?a=1&b=2").unwrap(),
            "https://objects.githubusercontent.com/dl?a=1&b=2"
        );
        assert_eq!(
            resolve_redirect_url(&u, "HTTPS://release-assets.githubusercontent.com/dl").unwrap(),
            "https://release-assets.githubusercontent.com/dl"
        );

        assert!(is_allowed_github_host("github.com"));
        assert!(is_allowed_github_host("api.github.com"));
        assert!(is_allowed_github_host("objects.githubusercontent.com"));
        assert!(is_allowed_github_host(
            "release-assets.githubusercontent.com"
        ));
        assert!(!is_allowed_github_host("raw.githubusercontent.com"));
        assert!(!is_allowed_github_host("gist.githubusercontent.com"));
        assert!(!is_allowed_github_host("sub.cdn.githubusercontent.com"));
        assert!(!is_allowed_github_host("127.0.0.1"));
        assert!(!is_allowed_github_host("notgithub.com"));
        assert!(!is_allowed_github_host("bad..githubusercontent.com"));

        // Private/loopback/reserved IP rejection
        assert!(is_disallowed_ip("127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("172.16.5.1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("192.168.1.1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("100.64.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("169.254.1.1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("192.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("240.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("::1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("::127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("fc00::1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("64:ff9b::1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("64:ff9b:1::1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip(
            "2002:c000:0201::".parse::<IpAddr>().unwrap()
        ));
        assert!(is_disallowed_ip("2001::1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip("100::1".parse::<IpAddr>().unwrap()));
        assert!(is_disallowed_ip(
            "::ffff:127.0.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_disallowed_ip("140.82.121.4".parse::<IpAddr>().unwrap()));
        assert!(!is_disallowed_ip(
            "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
        ));

        // html_url validation
        assert!(validate_release_html_url(
            "https://github.com/caceresjayder/rusty-vpnclient/releases/tag/v1.0.0",
            GITHUB_WEB_BASE,
            GITHUB_REPO,
            &RedirectPolicy::GithubOnly
        )
        .is_ok());
        assert!(validate_release_html_url(
            "https://evil.example.com/caceresjayder/rusty-vpnclient/releases/tag/v1.0.0",
            GITHUB_WEB_BASE,
            GITHUB_REPO,
            &RedirectPolicy::GithubOnly
        )
        .is_err());
        assert!(validate_release_html_url(
            "https://github.com/other/repo/releases/tag/v1.0.0",
            GITHUB_WEB_BASE,
            GITHUB_REPO,
            &RedirectPolicy::GithubOnly
        )
        .is_err());
    }

    #[test]
    fn test_chunk_size_and_sha256sums_duplicates() {
        assert_eq!(http::parse_chunk_size_line("1a").unwrap(), 0x1a);
        assert_eq!(http::parse_chunk_size_line("1a;ext=val").unwrap(), 0x1a);
        assert!(http::parse_chunk_size_line("+1a").is_err());
        assert!(http::parse_chunk_size_line("-1").is_err());
        assert!(http::parse_chunk_size_line("").is_err());
        assert!(http::parse_chunk_size_line("0x10").is_err());

        // Strict Content-Length, Transfer-Encoding, and Content-Encoding checks
        assert!(http::parse_content_length(&[("Content-Length".into(), "+10".into())]).is_err());
        assert_eq!(
            http::parse_content_length(&[("Content-Length".into(), "42".into())]).unwrap(),
            Some(42)
        );
        assert!(
            http::is_chunked_encoding(&[("Transfer-Encoding".into(), "chunked".into())]).unwrap()
        );
        assert!(
            http::is_chunked_encoding(&[("Transfer-Encoding".into(), "gzip, chunked".into())])
                .is_err()
        );
        assert!(
            http::is_chunked_encoding(&[("Transfer-Encoding".into(), "xchunked".into())]).is_err()
        );
        assert!(http::is_chunked_encoding(&[("Content-Encoding".into(), "gzip".into())]).is_err());
        assert!(
            !http::is_chunked_encoding(&[("Content-Encoding".into(), "identity".into())]).unwrap()
        );

        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sums = format!(
            "{}  rusty-vpnclient-x86_64-unknown-linux-gnu\n\
             {} *./rusty-vpnclient_0.1.2_amd64.deb\n",
            hex64.to_ascii_uppercase(),
            "fedcba98".repeat(8)
        );
        assert_eq!(
            parse_sha256sums(&sums, "rusty-vpnclient-x86_64-unknown-linux-gnu")
                .unwrap()
                .as_deref(),
            Some(hex64)
        );
        assert_eq!(
            parse_sha256sums(&sums, "rusty-vpnclient_0.1.2_amd64.deb")
                .unwrap()
                .as_deref(),
            Some("fedcba98".repeat(8).as_str())
        );
        assert_eq!(parse_sha256sums(&sums, "missing.deb").unwrap(), None);

        // Duplicate entries must be rejected (including normalized ./ and * variants)
        let dup_sums = format!(
            "{}  rusty-vpnclient-x86_64-unknown-linux-gnu\n\
             {} *./rusty-vpnclient-x86_64-unknown-linux-gnu\n",
            hex64,
            "aa".repeat(32)
        );
        assert!(parse_sha256sums(&dup_sums, "rusty-vpnclient-x86_64-unknown-linux-gnu").is_err());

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

    #[test]
    fn test_ed25519_and_attestation_verification() {
        let (kp, pubkey) = make_ed25519_keypair();
        let (_other_kp, other_pubkey) = make_ed25519_keypair();
        let msg = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  rusty-vpnclient-x86_64-unknown-linux-gnu\n";
        let sig = kp.sign(msg);

        // Pass with raw, hex, and base64 signatures and decoded pubkey
        verify_ed25519_signature(msg, sig.as_ref(), &pubkey).unwrap();
        verify_ed25519_signature(msg, hex::encode(sig.as_ref()).as_bytes(), &pubkey).unwrap();
        verify_ed25519_signature(
            msg,
            base64::engine::general_purpose::STANDARD
                .encode(sig.as_ref())
                .as_bytes(),
            &pubkey,
        )
        .unwrap();
        assert_eq!(decode_ed25519_pubkey(&hex::encode(pubkey)).unwrap(), pubkey);
        assert_eq!(
            decode_ed25519_pubkey(&base64::engine::general_purpose::STANDARD.encode(pubkey))
                .unwrap(),
            pubkey
        );

        // Fail with wrong key or tampered message
        assert!(verify_ed25519_signature(msg, sig.as_ref(), &other_pubkey).is_err());
        assert!(verify_ed25519_signature(b"tampered", sig.as_ref(), &pubkey).is_err());

        // Attestation JSON validation
        let digest = "ab".repeat(32);
        let ok_json =
            make_attestation_json(&digest, GITHUB_REPO, RELEASE_SIGNER_WORKFLOW_PATH, true);
        assert!(validate_attestation_response(
            &ok_json,
            &digest,
            GITHUB_REPO,
            RELEASE_SIGNER_WORKFLOW_PATH
        )
        .unwrap()
        .is_some());
        let wrong_digest = make_attestation_json(
            &"cd".repeat(32),
            GITHUB_REPO,
            RELEASE_SIGNER_WORKFLOW_PATH,
            true,
        );
        assert!(validate_attestation_response(
            &wrong_digest,
            &digest,
            GITHUB_REPO,
            RELEASE_SIGNER_WORKFLOW_PATH
        )
        .unwrap()
        .is_none());
        let wrong_repo =
            make_attestation_json(&digest, "evil/fork", RELEASE_SIGNER_WORKFLOW_PATH, true);
        assert!(validate_attestation_response(
            &wrong_repo,
            &digest,
            GITHUB_REPO,
            RELEASE_SIGNER_WORKFLOW_PATH
        )
        .unwrap()
        .is_none());
        let wrong_wf =
            make_attestation_json(&digest, GITHUB_REPO, ".github/workflows/evil.yml", true);
        assert!(validate_attestation_response(
            &wrong_wf,
            &digest,
            GITHUB_REPO,
            RELEASE_SIGNER_WORKFLOW_PATH
        )
        .unwrap()
        .is_none());
        let no_sig =
            make_attestation_json(&digest, GITHUB_REPO, RELEASE_SIGNER_WORKFLOW_PATH, false);
        assert!(validate_attestation_response(
            &no_sig,
            &digest,
            GITHUB_REPO,
            RELEASE_SIGNER_WORKFLOW_PATH
        )
        .unwrap()
        .is_none());

        // Strict pre-validation: empty verificationMaterial, wrong artifact name, wrong tag ref, multi-bundle
        let empty_vm = serde_json::to_vec(&serde_json::json!({
            "attestations": [{
                "bundle": {
                    "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "verificationMaterial": {},
                    "dsseEnvelope": {
                        "payloadType": "application/vnd.in-toto+json",
                        "payload": base64::engine::general_purpose::STANDARD.encode(
                            serde_json::to_vec(&serde_json::json!({
                                "_type": "https://in-toto.io/Statement/v1",
                                "predicateType": "https://slsa.dev/provenance/v1",
                                "subject": [{
                                    "name": "rusty-vpnclient-x86_64-unknown-linux-gnu",
                                    "digest": { "sha256": digest }
                                }],
                                "predicate": {
                                    "buildDefinition": {
                                        "externalParameters": {
                                            "workflow": {
                                                "repository": format!("https://github.com/{GITHUB_REPO}"),
                                                "path": RELEASE_SIGNER_WORKFLOW_PATH,
                                                "ref": "refs/tags/v9.9.9"
                                            }
                                        }
                                    }
                                }
                            })).unwrap()
                        ),
                        "signatures": [{ "sig": "bW9ja3NpZw==" }]
                    }
                }
            }]
        })).unwrap();
        assert!(validate_attestation_bundles(
            &empty_vm,
            &digest,
            GITHUB_REPO,
            RELEASE_SIGNER_WORKFLOW_PATH,
            Some("rusty-vpnclient-x86_64-unknown-linux-gnu"),
            Some("v9.9.9")
        )
        .unwrap()
        .is_empty());

        assert!(validate_attestation_bundles(
            &ok_json,
            &digest,
            GITHUB_REPO,
            RELEASE_SIGNER_WORKFLOW_PATH,
            Some("wrong-asset-name"),
            Some("v9.9.9")
        )
        .unwrap()
        .is_empty());
        assert!(validate_attestation_bundles(
            &ok_json,
            &digest,
            GITHUB_REPO,
            RELEASE_SIGNER_WORKFLOW_PATH,
            Some("rusty-vpnclient-x86_64-unknown-linux-gnu"),
            Some("v9.9.10")
        )
        .unwrap()
        .is_empty());

        let one_ok: serde_json::Value = serde_json::from_slice(&ok_json).unwrap();
        let entry = one_ok["attestations"][0].clone();
        let multi = serde_json::to_vec(&serde_json::json!({
            "attestations": [entry.clone(), entry]
        }))
        .unwrap();
        assert_eq!(
            validate_attestation_bundles(
                &multi,
                &digest,
                GITHUB_REPO,
                RELEASE_SIGNER_WORKFLOW_PATH,
                Some("rusty-vpnclient-x86_64-unknown-linux-gnu"),
                Some("v9.9.9")
            )
            .unwrap()
            .len(),
            2
        );
    }

    #[test]
    fn test_install_security_helpers_temp_pinning_deb_and_magic() {
        // Root ignores TMPDIR
        assert_eq!(install::private_temp_base_dir(true), PathBuf::from("/tmp"));
        let td = TempDirGuard::create_private("rusty-vpnclient-perm-test").unwrap();
        assert_eq!(
            fs::metadata(&td.path).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Magic check (ELF and deb)
        let elf_path = td.path.join("good-elf");
        fs::write(&elf_path, b"\x7fELF1234").unwrap();
        let bad_path = td.path.join("bad");
        fs::write(&bad_path, b"NOPE1234").unwrap();
        let deb_path = td.path.join("good.deb");
        fs::write(&deb_path, b"!<arch>\nrest").unwrap();

        let bin_method = InstallMethod::UserBinary {
            binary_path: elf_path.clone(),
        };
        let deb_method = InstallMethod::DebianPackage {
            binary_path: PathBuf::from("/usr/bin/rusty-vpnclient"),
        };
        assert!(verify_file_magic(&elf_path, &bin_method).is_ok());
        assert!(verify_file_magic(&bad_path, &bin_method).is_err());
        assert!(verify_file_magic(&deb_path, &deb_method).is_ok());
        assert!(verify_file_magic(&bad_path, &deb_method).is_err());

        // Symlink rejected by open_staged_regular_file
        let link_path = td.path.join("symlink-elf");
        std::os::unix::fs::symlink(&elf_path, &link_path).unwrap();
        assert!(install::open_staged_regular_file(&link_path, MAX_DOWNLOAD_BYTES as u64).is_err());

        // Pinning check
        let unit = "ExecStart=/usr/local/bin/rusty-vpnclient daemon --allowed-uid 1000\n";
        assert!(install::verify_pinned_target_bin(&elf_path, &elf_path, Some(unit)).is_ok());
        assert!(install::verify_pinned_target_bin(
            Path::new("/usr/local/bin/rusty-vpnclient"),
            &elf_path,
            Some(unit)
        )
        .is_ok());
        assert!(install::verify_pinned_target_bin(
            Path::new("/tmp/evil-target"),
            &elf_path,
            Some(unit)
        )
        .is_err());

        // .deb control metadata & downgrade validation
        let current_sv = SemVer::parse("1.2.3").unwrap();
        let ok_info = install::parse_deb_control_fields(
            "Package: rusty-vpnclient\nArchitecture: amd64\nVersion: 1.2.4\n",
        );
        assert!(install::validate_deb_control_info(&ok_info, "amd64", &current_sv, false).is_ok());
        let bad_pkg = install::parse_deb_control_fields(
            "Package: evil\nArchitecture: amd64\nVersion: 2.0.0\n",
        );
        assert!(install::validate_deb_control_info(&bad_pkg, "amd64", &current_sv, false).is_err());
        let bad_arch = install::parse_deb_control_fields(
            "Package: rusty-vpnclient\nArchitecture: arm64\nVersion: 2.0.0\n",
        );
        assert!(
            install::validate_deb_control_info(&bad_arch, "amd64", &current_sv, false).is_err()
        );
        let downgrade = install::parse_deb_control_fields(
            "Package: rusty-vpnclient\nArchitecture: amd64\nVersion: 1.2.2\n",
        );
        assert!(
            install::validate_deb_control_info(&downgrade, "amd64", &current_sv, false).is_err()
        );
        assert!(install::validate_deb_control_info(&downgrade, "amd64", &current_sv, true).is_ok());

        // parse_apply_report_output never fabricates true
        assert_eq!(
            install::parse_apply_report_output(
                "Applied update to /usr/bin/rusty-vpnclient (daemon restarted: true, tray restarted: false).\n"
            ),
            ApplyReport {
                restarted_daemon: true,
                restarted_tray: false,
            }
        );
        assert_eq!(
            install::parse_apply_report_output("unexpected output"),
            ApplyReport {
                restarted_daemon: false,
                restarted_tray: false,
            }
        );
    }

    #[tokio::test]
    async fn test_check_for_updates_api_and_rate_limit_fallback() {
        let (acceptor, tls_mode) = make_pinned_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let policy = RedirectPolicy::AllowExactOrigin {
            host: "localhost".to_string(),
            port,
        };

        let server = tokio::spawn(async move {
            // Request 1: API JSON success
            if let Ok((tcp, _)) = listener.accept().await {
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let target = read_http_req_target(&mut tls).await;
                assert_eq!(
                    target,
                    "/repos/caceresjayder/rusty-vpnclient/releases/latest"
                );
                let body = format!(
                    r#"{{"tag_name":"v9.9.9","html_url":"https://localhost:{port}/caceresjayder/rusty-vpnclient/releases/tag/v9.9.9","published_at":"2026-12-15T12:00:00Z","body":"Release highlights"}}"#
                );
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

        let res1 =
            check_for_updates_with_policy(&endpoints, method.clone(), ArchTarget::X86_64, &policy)
                .await
                .unwrap();
        assert!(res1.update_available);
        assert_eq!(res1.latest_version, "9.9.9");
        assert_eq!(res1.latest_tag, "v9.9.9");
        assert_eq!(res1.release_notes.as_deref(), Some("Release highlights"));
        assert_eq!(res1.asset_name, "rusty-vpnclient-x86_64-unknown-linux-gnu");

        let res2 = check_for_updates_with_policy(&endpoints, method, ArchTarget::Aarch64, &policy)
            .await
            .unwrap();
        assert!(res2.update_available);
        assert_eq!(res2.latest_version, "8.8.8");
        assert_eq!(res2.latest_tag, "v8.8.8");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_stage_and_apply_signed_user_binary_via_redirect_and_chunked_trailers() {
        let (acceptor, tls_mode) = make_pinned_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let policy = RedirectPolicy::AllowExactOrigin {
            host: "localhost".to_string(),
            port,
        };

        let (kp, pubkey) = make_ed25519_keypair();
        let fake_elf = b"\x7fELF-mock-rusty-vpnclient-binary-v9.9.9".to_vec();
        let digest = hex::encode(Sha256::digest(&fake_elf));
        let asset_name = ArchTarget::X86_64.binary_asset_name();
        let sums_body = format!("{digest}  {asset_name}\n");
        let sig_bytes = kp.sign(sums_body.as_bytes()).as_ref().to_vec();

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

            // 2. SHA256SUMS.txt.sig
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let t2 = read_http_req_target(&mut tls).await;
            assert!(t2.ends_with("/SHA256SUMS.txt.sig"));
            let mut r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                sig_bytes.len()
            )
            .into_bytes();
            r2.extend_from_slice(&sig_bytes);
            tls.write_all(&r2).await.unwrap();
            tls.shutdown().await.ok();

            // 3. Binary initial request -> 302 redirect with query params
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let r3 = format!(
                "HTTP/1.1 302 Found\r\nLocation: https://localhost:{port}/cdn/blob?sig=xyz&exp=999\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(r3.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();

            // 4. Binary redirect target -> chunked Transfer-Encoding with trailer header
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let t4 = read_http_req_target(&mut tls).await;
            assert_eq!(t4, "/cdn/blob?sig=xyz&exp=999");

            let mid = fake_elf.len() / 2;
            let part1 = &fake_elf[..mid];
            let part2 = &fake_elf[mid..];
            let mut chunked_resp =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    .to_vec();
            chunked_resp.extend_from_slice(format!("{:x}\r\n", part1.len()).as_bytes());
            chunked_resp.extend_from_slice(part1);
            chunked_resp.extend_from_slice(b"\r\n");
            chunked_resp.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
            chunked_resp.extend_from_slice(part2);
            chunked_resp.extend_from_slice(b"\r\n0\r\nX-Checksum: ok\r\n\r\n");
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
        let opts = StageOptions {
            allow_unsigned: false,
            allow_downgrade: false,
            ed25519_pubkey: Some(pubkey),
            use_gh_cli: false,
        };

        let staged = stage_update_with_policy_and_options(
            &endpoints,
            "v9.9.9",
            method.clone(),
            ArchTarget::X86_64,
            &policy,
            &opts,
        )
        .await
        .unwrap();
        assert_eq!(staged.sha256, digest);
        assert_eq!(staged.version, "9.9.9");
        assert_eq!(staged.verification, ReleaseVerification::Ed25519Signature);

        let report =
            apply_staged_update(&staged.staged_path, &staged.sha256, &method, 65534, 65534)
                .unwrap();
        assert!(!report.restarted_daemon);

        let installed_bytes = fs::read(&target_bin).unwrap();
        assert_eq!(
            installed_bytes,
            b"\x7fELF-mock-rusty-vpnclient-binary-v9.9.9"
        );
        let mode = fs::metadata(&target_bin).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_unsigned_fail_closed_vs_opt_out_and_downgrade_rejection() {
        let (acceptor, tls_mode) = make_pinned_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let policy = RedirectPolicy::AllowExactOrigin {
            host: "localhost".to_string(),
            port,
        };

        let fake_elf = b"\x7fELF-unsigned-binary".to_vec();
        let digest = hex::encode(Sha256::digest(&fake_elf));
        let asset_name = ArchTarget::X86_64.binary_asset_name();
        let sums_body = format!("{digest}  {asset_name}\n");

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                // SHA256SUMS.txt
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let _ = read_http_req_target(&mut tls).await;
                let r1 = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    sums_body.len(),
                    sums_body
                );
                tls.write_all(r1.as_bytes()).await.unwrap();
                tls.shutdown().await.ok();

                // binary
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let _ = read_http_req_target(&mut tls).await;
                let mut r2 = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    fake_elf.len()
                )
                .into_bytes();
                r2.extend_from_slice(&fake_elf);
                tls.write_all(&r2).await.unwrap();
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

        // Downgrade refused before any network request
        let err_down = stage_update_with_policy_and_options(
            &endpoints,
            "v0.0.1",
            method.clone(),
            ArchTarget::X86_64,
            &policy,
            &StageOptions {
                allow_unsigned: true,
                allow_downgrade: false,
                ed25519_pubkey: None,
                use_gh_cli: false,
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{err_down:#}").contains("refusing downgrade"));

        // Unsigned fails closed by default
        let err_unsigned = stage_update_with_policy_and_options(
            &endpoints,
            "v9.9.9",
            method.clone(),
            ArchTarget::X86_64,
            &policy,
            &StageOptions {
                allow_unsigned: false,
                allow_downgrade: false,
                ed25519_pubkey: None,
                use_gh_cli: false,
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{err_unsigned:#}").contains("refusing unverified update"));

        // Explicit opt-out allows unsigned
        let staged = stage_update_with_policy_and_options(
            &endpoints,
            "v9.9.9",
            method,
            ArchTarget::X86_64,
            &policy,
            &StageOptions {
                allow_unsigned: true,
                allow_downgrade: false,
                ed25519_pubkey: None,
                use_gh_cli: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(staged.verification, ReleaseVerification::UnsignedAllowed);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ed25519_missing_sig_fails_closed_and_unverified_api_rejected() {
        let (acceptor, tls_mode) = make_pinned_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let policy = RedirectPolicy::AllowExactOrigin {
            host: "localhost".to_string(),
            port,
        };

        let (_kp, pubkey) = make_ed25519_keypair();
        let fake_elf = b"\x7fELF-binary-for-sig-test".to_vec();
        let digest = hex::encode(Sha256::digest(&fake_elf));
        let asset_name = ArchTarget::X86_64.binary_asset_name();
        let sums_body = format!("{digest}  {asset_name}\n");

        let server = tokio::spawn(async move {
            // Case 1: Ed25519 configured, SHA256SUMS.txt.sig returns 404 -> must fail closed
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sums_body.len(),
                sums_body
            );
            tls.write_all(r1.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();

            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let r_sig = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            tls.write_all(r_sig.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();

            // Case 2: No Ed25519 key, use_gh_cli = false -> API JSON must NOT be accepted
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            tls.write_all(r1.as_bytes()).await.unwrap();
            tls.shutdown().await.ok();

            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_http_req_target(&mut tls).await;
            let mut r_bin = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                fake_elf.len()
            )
            .into_bytes();
            r_bin.extend_from_slice(&fake_elf);
            tls.write_all(&r_bin).await.unwrap();
            tls.shutdown().await.ok();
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

        let err_missing_sig = stage_update_with_policy_and_options(
            &endpoints,
            "v9.9.9",
            method.clone(),
            ArchTarget::X86_64,
            &policy,
            &StageOptions {
                allow_unsigned: true,
                allow_downgrade: false,
                ed25519_pubkey: Some(pubkey),
                use_gh_cli: false,
            },
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err_missing_sig:#}").contains("SHA256SUMS.txt.sig returned HTTP 404"),
            "unexpected error: {err_missing_sig:#}"
        );

        let err_no_gh = stage_update_with_policy_and_options(
            &endpoints,
            "v9.9.9",
            method,
            ArchTarget::X86_64,
            &policy,
            &StageOptions {
                allow_unsigned: false,
                allow_downgrade: false,
                ed25519_pubkey: None,
                use_gh_cli: false,
            },
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err_no_gh:#}").contains("refusing unverified update"),
            "unexpected error: {err_no_gh:#}"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_security_rejects_checksum_mismatch_http_downgrade_crlf_and_truncation() {
        let (acceptor, tls_mode) = make_pinned_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let policy = RedirectPolicy::AllowExactOrigin {
            host: "localhost".to_string(),
            port,
        };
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
            let payload = b"\x7fELF-tampered";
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
        let opts = StageOptions {
            allow_unsigned: true,
            allow_downgrade: false,
            ed25519_pubkey: None,
            use_gh_cli: false,
        };

        let err_sha = stage_update_with_policy_and_options(
            &endpoints,
            "v1.0.0",
            method.clone(),
            ArchTarget::X86_64,
            &policy,
            &opts,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err_sha:#}").contains("SHA-256 verification failed"),
            "unexpected error: {err_sha:#}"
        );

        let err_http = stage_update_with_policy_and_options(
            &endpoints,
            "v1.0.0",
            method,
            ArchTarget::X86_64,
            &policy,
            &opts,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err_http:#}").contains("insecure HTTP downgrade"),
            "unexpected error: {err_http:#}"
        );

        let err_trunc = https_get_bytes_with_policy(
            &format!("https://localhost:{port}/truncated"),
            &tls_mode,
            &[],
            false,
            MAX_API_BYTES,
            &policy,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err_trunc:#}").contains("truncated HTTPS download"),
            "unexpected error: {err_trunc:#}"
        );

        // CRLF injection in extra_headers must be rejected before connecting
        let err_crlf = http::https_get_bytes(
            "https://github.com/test",
            &tls_mode,
            &[("X-Evil", "foo\r\nInjected: 1")],
            false,
            MAX_API_BYTES,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err_crlf:#}").contains("disallowed control characters"),
            "unexpected error: {err_crlf:#}"
        );

        server.await.unwrap();
    }
}
