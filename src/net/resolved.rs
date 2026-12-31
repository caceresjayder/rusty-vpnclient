use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

use tracing::{debug, info, warn};

use crate::config::validate_iface_name;

fn resolvectl_bin() -> &'static str {
    if Path::new("/usr/bin/resolvectl").exists() {
        "/usr/bin/resolvectl"
    } else if Path::new("/bin/resolvectl").exists() {
        "/bin/resolvectl"
    } else {
        "resolvectl"
    }
}

/// Parses an `/etc/nsswitch.conf` file and returns `true` when the `hosts:` database
/// uses `resolve` (`libnss_resolve`, Varlink `/run/systemd/resolve/io.systemd.Resolve`)
/// before `dns` (or without `dns`), which bypasses port-53 netfilter redirection.
pub fn parse_nsswitch_has_resolve(contents: &str) -> bool {
    for line in contents.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = stripped.strip_prefix("hosts:") else {
            continue;
        };
        let mut resolve_idx = None;
        let mut dns_idx = None;
        let mut idx = 0usize;
        for tok in rest.split_whitespace() {
            if tok.starts_with('[') && tok.ends_with(']') {
                continue;
            }
            if tok == "resolve" && resolve_idx.is_none() {
                resolve_idx = Some(idx);
            } else if tok == "dns" && dns_idx.is_none() {
                dns_idx = Some(idx);
            }
            idx += 1;
        }
        return match (resolve_idx, dns_idx) {
            (Some(r), Some(d)) => r < d,
            (Some(_), None) => true,
            (None, _) => false,
        };
    }
    false
}

/// Checks live `/etc/nsswitch.conf` for active `libnss_resolve` configuration.
pub fn nsswitch_uses_systemd_resolve() -> bool {
    fs::read_to_string("/etc/nsswitch.conf")
        .map(|s| parse_nsswitch_has_resolve(&s))
        .unwrap_or(false)
}

/// Validates and normalizes a server-pushed DNS routing/search domain,
/// rejecting bare TLDs, empty/oversized labels, underscores, leading/trailing hyphens,
/// and all-numeric TLDs (IP literals).
fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('~')
        .trim_start_matches('.')
        .trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return None;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    let tld = labels.last()?;
    if tld.len() < 2 || !tld.bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Builds the `resolvectl domain` argument list for the VPN interface:
/// - Full-PC non-split mode: `~.` catch-all routing domain + search domains
/// - Full-PC split-tunnel mode: `~domain` routing-only corporate domains
/// - Per-app mode with `mapped_cidrs`: `~domain` routing-only corporate domains (never `~.`)
pub fn build_resolved_domains(
    route_all_host: bool,
    split_tunnel: bool,
    dns_domains: &[String],
    has_mapped_cidrs: bool,
) -> Vec<String> {
    let mut normalized = Vec::new();
    for raw in dns_domains {
        if let Some(d) = normalize_domain(raw) {
            if !normalized.contains(&d) {
                normalized.push(d);
            }
        }
    }

    if route_all_host && !split_tunnel {
        let mut out = vec!["~.".to_string()];
        out.extend(normalized);
        out
    } else if (route_all_host && split_tunnel) || (!route_all_host && has_mapped_cidrs) {
        normalized.into_iter().map(|d| format!("~{d}")).collect()
    } else {
        Vec::new()
    }
}

/// Best-effort per-link DNS configuration via `resolvectl` for `systemd-resolved`.
/// Reverts partial state and returns `false` if any `resolvectl` subcommand fails.
pub fn configure_link_dns(
    iface: &str,
    dns_servers: &[Ipv4Addr],
    domains: &[String],
    default_route: bool,
) -> bool {
    if dns_servers.is_empty() || validate_iface_name(iface).is_err() {
        return false;
    }

    let bin = resolvectl_bin();
    let dns_strings: Vec<String> = dns_servers.iter().map(ToString::to_string).collect();
    let mut dns_args: Vec<&str> = vec!["dns", "--", iface];
    dns_args.extend(dns_strings.iter().map(String::as_str));

    match Command::new(bin).args(&dns_args).output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            debug!(
                "`{bin} dns {iface}` failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            return false;
        }
        Err(e) => {
            debug!("`{bin}` unavailable: {e}");
            return false;
        }
    }

    if !domains.is_empty() {
        let mut dom_args: Vec<&str> = vec!["domain", "--", iface];
        dom_args.extend(domains.iter().map(String::as_str));
        match Command::new(bin).args(&dom_args).output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                warn!(
                    "`{bin} domain {iface}` failed ({}): {}; reverting link DNS",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                revert_link_dns(iface);
                return false;
            }
            Err(e) => {
                warn!("`{bin} domain {iface}` spawn failed: {e}; reverting link DNS");
                revert_link_dns(iface);
                return false;
            }
        }
    }

    let dr_flag = if default_route { "yes" } else { "no" };
    match Command::new(bin)
        .args(["default-route", "--", iface, dr_flag])
        .output()
    {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            warn!(
                "`{bin} default-route {iface} {dr_flag}` failed ({}): {}; reverting link DNS",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            revert_link_dns(iface);
            return false;
        }
        Err(e) => {
            warn!("`{bin} default-route {iface} {dr_flag}` spawn failed: {e}; reverting link DNS");
            revert_link_dns(iface);
            return false;
        }
    }

    info!(
        "configured systemd-resolved link DNS on {iface}: servers=[{}], domains=[{}], default-route={dr_flag}",
        dns_strings.join(", "),
        domains.join(", ")
    );
    true
}

/// Best-effort cleanup of per-link `systemd-resolved` state.
pub fn revert_link_dns(iface: &str) {
    if validate_iface_name(iface).is_err() {
        return;
    }
    let bin = resolvectl_bin();
    let _ = Command::new(bin).args(["revert", "--", iface]).output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nsswitch_has_resolve() {
        assert!(!parse_nsswitch_has_resolve(
            "# comment\nhosts: files mdns4_minimal [NOTFOUND=return] dns\n"
        ));
        assert!(parse_nsswitch_has_resolve(
            "hosts: files mymachines resolve [!UNAVAIL=return] dns myhostname\n"
        ));
        assert!(parse_nsswitch_has_resolve("hosts: files resolve\n"));
        assert!(!parse_nsswitch_has_resolve(
            "hosts: files dns resolve [!UNAVAIL=return]\n"
        ));
        assert!(!parse_nsswitch_has_resolve(
            "# hosts: files resolve\nhosts: files dns\n"
        ));
    }

    #[test]
    fn test_build_resolved_domains_across_modes_and_validation() {
        let corp = vec![
            "Corp.Internal.".to_string(),
            ".corp.internal".to_string(),
            "dev.corp".to_string(),
            "bad domain".to_string(),
            "com".to_string(),
            "~org".to_string(),
            "-bad.example".to_string(),
            "a-.example".to_string(),
            "foo..bar".to_string(),
            "1.2.3.4".to_string(),
            "bad_label.example".to_string(),
            format!("{}.com", "a".repeat(64)),
        ];

        assert_eq!(
            build_resolved_domains(true, false, &corp, false),
            vec!["~.", "corp.internal", "dev.corp"]
        );
        assert_eq!(
            build_resolved_domains(true, true, &corp, false),
            vec!["~corp.internal", "~dev.corp"]
        );
        assert_eq!(
            build_resolved_domains(false, false, &corp, true),
            vec!["~corp.internal", "~dev.corp"]
        );
        assert!(build_resolved_domains(false, false, &corp, false).is_empty());
    }
}
