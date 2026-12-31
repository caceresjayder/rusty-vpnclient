use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;

pub const RELEASE_PUBKEY_ENV: Option<&str> = option_env!("RUSTY_VPNCLIENT_RELEASE_PUBKEY");
pub const RELEASE_SIGNER_WORKFLOW_PATH: &str = ".github/workflows/release.yml";

const GH_CANDIDATE_PATHS: &[&str] = &["/usr/bin/gh", "/usr/local/bin/gh"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseVerification {
    Ed25519Signature,
    GhAttestation,
    UnsignedAllowed,
}

impl ReleaseVerification {
    pub fn display_label(self) -> &'static str {
        match self {
            Self::Ed25519Signature => "Ed25519 detached signature",
            Self::GhAttestation => "GitHub CLI Sigstore build-provenance attestation",
            Self::UnsignedAllowed => "unsigned (explicitly allowed)",
        }
    }
}

/// Parses a `SHA256SUMS.txt` manifest for `asset_name` (supports `<hex>  <name>`,
/// `<hex> *<name>`, and optional `./` prefix), rejecting duplicate entries.
pub fn parse_sha256sums(contents: &str, asset_name: &str) -> Result<Option<String>> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut matched: Option<String> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(hex_raw) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let hex_part = hex_raw.trim();
        let file_part = rest.trim().trim_start_matches('*').trim_start_matches("./");
        if file_part.is_empty() {
            continue;
        }
        if !seen.insert(file_part.to_string()) {
            bail!("duplicate entry '{file_part}' in SHA256SUMS.txt");
        }
        if file_part == asset_name {
            if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("invalid SHA-256 hex digest for '{asset_name}' in SHA256SUMS.txt");
            }
            matched = Some(hex_part.to_ascii_lowercase());
        }
    }

    Ok(matched)
}

pub fn validate_expected_sha256(hex_str: &str) -> Result<String> {
    let norm = hex_str.trim().to_ascii_lowercase();
    if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("expected SHA-256 must be a 64-character hex digest");
    }
    Ok(norm)
}

fn decode_fixed_hex_or_base64<const N: usize>(raw: &str, label: &str) -> Result<[u8; N]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{label} is empty");
    }
    let decoded = if trimmed.len() == N * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).with_context(|| format!("invalid hex in {label}"))?
    } else if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        bytes
    } else if let Ok(bytes) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed) {
        bytes
    } else if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE.decode(trimmed) {
        bytes
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(trimmed)
            .with_context(|| format!("{label} must be valid hex or Base64"))?
    };

    if decoded.len() != N {
        bail!("{label} must decode to {N} bytes (got {})", decoded.len());
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Decodes a 32-byte Ed25519 public key from hex (64 chars) or Base64.
pub fn decode_ed25519_pubkey(raw: &str) -> Result<[u8; 32]> {
    decode_fixed_hex_or_base64::<32>(raw, "Ed25519 release public key")
}

/// Decodes a 64-byte Ed25519 signature from raw 64 bytes, 128-char hex, or Base64.
pub fn decode_ed25519_signature(raw: &[u8]) -> Result<[u8; 64]> {
    if raw.len() == 64 {
        let mut out = [0u8; 64];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let text = std::str::from_utf8(raw)
        .context("Ed25519 signature is neither 64 raw bytes nor valid UTF-8 hex/Base64")?;
    decode_fixed_hex_or_base64::<64>(text, "Ed25519 signature")
}

/// Verifies a detached Ed25519 signature over `message` using `ring::signature::ED25519`.
pub fn verify_ed25519_signature(message: &[u8], sig_bytes: &[u8], pubkey: &[u8; 32]) -> Result<()> {
    let sig = decode_ed25519_signature(sig_bytes)?;
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(message, &sig)
        .map_err(|_| anyhow::anyhow!("Ed25519 signature verification failed for SHA256SUMS.txt"))
}

pub fn find_gh_binary() -> Option<&'static str> {
    GH_CANDIDATE_PATHS
        .iter()
        .copied()
        .find(|p| Path::new(p).is_file())
}

#[derive(Debug, Deserialize)]
struct AttestationsApiResponse {
    #[serde(default)]
    attestations: Vec<AttestationEntry>,
}

#[derive(Debug, Deserialize)]
struct AttestationEntry {
    bundle: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct InTotoStatement {
    #[serde(rename = "_type")]
    statement_type: String,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    #[serde(default)]
    subject: Vec<InTotoSubject>,
    predicate: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct InTotoSubject {
    name: Option<String>,
    digest: Option<InTotoDigest>,
}

#[derive(Debug, Deserialize)]
struct InTotoDigest {
    sha256: Option<String>,
}

/// Pre-validates a GitHub Attestations API response JSON for `expected_sha256`, `repo`,
/// `signer_workflow_path`, optional `expected_artifact_name`, and optional `expected_tag`,
/// returning all structurally matching Sigstore bundles serialized as JSON for cryptographic
/// verification via `gh attestation verify`.
///
/// NOTE: This function performs NO cryptographic verification on its own; callers MUST verify
/// returned bundles with `verify_with_gh_attestation` (never trust the API JSON directly).
pub fn validate_attestation_bundles(
    body: &[u8],
    expected_sha256: &str,
    repo: &str,
    signer_workflow_path: &str,
    expected_artifact_name: Option<&str>,
    expected_tag: Option<&str>,
) -> Result<Vec<String>> {
    let expected_hex = validate_expected_sha256(expected_sha256)?;
    let expected_repo_url = format!("https://github.com/{}", repo.trim_matches('/'));
    let expected_ref = expected_tag.map(|t| format!("refs/tags/{t}"));
    let parsed: AttestationsApiResponse =
        serde_json::from_slice(body).context("invalid JSON from GitHub Attestations API")?;

    let mut matches = Vec::new();
    for entry in parsed.attestations {
        let Some(bundle) = entry.bundle else {
            continue;
        };
        let media_type = bundle
            .get("mediaType")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !media_type.starts_with("application/vnd.dev.sigstore.bundle.") {
            continue;
        }
        // Reject empty verificationMaterial objects (`{}`).
        if bundle
            .get("verificationMaterial")
            .and_then(|v| v.as_object())
            .is_none_or(|m| m.is_empty())
        {
            continue;
        }
        let Some(dsse) = bundle.get("dsseEnvelope").and_then(|v| v.as_object()) else {
            continue;
        };
        if dsse.get("payloadType").and_then(|v| v.as_str()) != Some("application/vnd.in-toto+json")
        {
            continue;
        }
        let valid_sigs = dsse
            .get("signatures")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| {
                !arr.is_empty()
                    && arr.iter().any(|s| {
                        s.get("sig")
                            .and_then(|v| v.as_str())
                            .is_some_and(|sig| !sig.trim().is_empty())
                    })
            });
        if !valid_sigs {
            continue;
        }
        let Some(payload_b64) = dsse.get("payload").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(payload_bytes) =
            base64::engine::general_purpose::STANDARD.decode(payload_b64.trim())
        else {
            continue;
        };
        let Ok(stmt) = serde_json::from_slice::<InTotoStatement>(&payload_bytes) else {
            continue;
        };
        if stmt.statement_type != "https://in-toto.io/Statement/v1"
            || !stmt
                .predicate_type
                .starts_with("https://slsa.dev/provenance/")
        {
            continue;
        }
        let subject_matches = stmt.subject.iter().any(|s| {
            let digest_ok = s
                .digest
                .as_ref()
                .and_then(|d| d.sha256.as_deref())
                .is_some_and(|h| h.eq_ignore_ascii_case(&expected_hex));
            let name_ok = match expected_artifact_name {
                Some(expected_name) => s.name.as_deref() == Some(expected_name),
                None => true,
            };
            digest_ok && name_ok
        });
        if !subject_matches {
            continue;
        }
        let Some(workflow) = stmt
            .predicate
            .as_ref()
            .and_then(|p| p.pointer("/buildDefinition/externalParameters/workflow"))
        else {
            continue;
        };
        let wf_repo = workflow
            .get("repository")
            .and_then(|v| v.as_str())
            .map(|s| s.trim_end_matches('/').trim_end_matches(".git"))
            .unwrap_or("");
        let wf_path = workflow.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let ref_ok = match expected_ref.as_deref() {
            Some(want_ref) => workflow.get("ref").and_then(|v| v.as_str()) == Some(want_ref),
            None => true,
        };
        if wf_repo.eq_ignore_ascii_case(&expected_repo_url)
            && wf_path == signer_workflow_path
            && ref_ok
        {
            matches.push(serde_json::to_string(&bundle)?);
        }
    }

    Ok(matches)
}

/// Pre-validates a GitHub Attestations API response JSON and returns the first structurally
/// matching Sigstore bundle (not cryptographically verified on its own).
pub fn validate_attestation_response(
    body: &[u8],
    expected_sha256: &str,
    repo: &str,
    signer_workflow_path: &str,
) -> Result<Option<String>> {
    Ok(validate_attestation_bundles(
        body,
        expected_sha256,
        repo,
        signer_workflow_path,
        None,
        None,
    )?
    .into_iter()
    .next())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhVerifyOutcome {
    Verified,
    Unsupported,
    NotFound,
    Failed(String),
}

/// Runs `/usr/bin/gh` or `/usr/local/bin/gh` `attestation verify` against `staged_path`,
/// binding repository, signer workflow, and `--source-ref`.
pub fn verify_with_gh_attestation(
    staged_path: &Path,
    bundle_json: Option<&str>,
    repo: &str,
    source_ref: &str,
    temp_dir: &Path,
) -> GhVerifyOutcome {
    let Some(gh_bin) = find_gh_binary() else {
        return GhVerifyOutcome::NotFound;
    };
    let signer_workflow = format!("{}/{RELEASE_SIGNER_WORKFLOW_PATH}", repo.trim_matches('/'));
    let mut cmd = Command::new(gh_bin);
    cmd.env_remove("GH_HOST").env_remove("SIGSTORE_TUF_ROOT");
    if unsafe { libc::geteuid() } == 0 {
        cmd.env_remove("GH_CONFIG_DIR");
    }
    cmd.args(["attestation", "verify"])
        .arg(staged_path)
        .args(["--repo", repo.trim_matches('/')])
        .args(["--signer-workflow", &signer_workflow])
        .args(["--source-ref", source_ref])
        .stdin(Stdio::null());

    let mut bundle_path_guard = None;
    if let Some(json) = bundle_json {
        let mut rand_bytes = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rand_bytes);
        let bundle_path = temp_dir.join(format!("attestation-{}.json", hex::encode(rand_bytes)));
        let created = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&bundle_path)
            .and_then(|mut f| {
                f.write_all(json.as_bytes())?;
                f.sync_all()
            });
        match created {
            Ok(()) => {
                cmd.args(["--bundle"]);
                cmd.arg(&bundle_path);
                bundle_path_guard = Some(bundle_path);
            }
            Err(e) => {
                return GhVerifyOutcome::Failed(format!("failed staging attestation bundle: {e}"));
            }
        }
    }

    let result = cmd.output();
    if let Some(p) = bundle_path_guard {
        let _ = std::fs::remove_file(p);
    }

    match result {
        Ok(o) if o.status.success() => GhVerifyOutcome::Verified,
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            if stderr.contains("unknown command \"attestation\"") {
                GhVerifyOutcome::Unsupported
            } else {
                let detail = stderr.trim();
                if detail.is_empty() {
                    GhVerifyOutcome::Failed(format!(
                        "`{gh_bin} attestation verify` exited with {}",
                        o.status
                    ))
                } else {
                    GhVerifyOutcome::Failed(detail.to_string())
                }
            }
        }
        Err(e) => GhVerifyOutcome::Failed(format!("failed running `{gh_bin}`: {e}")),
    }
}
