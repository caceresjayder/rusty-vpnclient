use std::cmp::Ordering;
use std::fmt;

use anyhow::{bail, Context, Result};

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

/// Rejects downgrading from `current` to an older `target` version unless `allow_downgrade` is true.
pub fn ensure_not_downgrade(
    target: &SemVer,
    current: &SemVer,
    allow_downgrade: bool,
) -> Result<()> {
    if target < current && !allow_downgrade {
        bail!("refusing downgrade from v{current} to older version v{target}");
    }
    Ok(())
}
