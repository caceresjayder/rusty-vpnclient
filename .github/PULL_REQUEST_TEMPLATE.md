## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / provider enhancement
- [ ] Security fix or hardening
- [ ] Documentation / CI / Maintenance

## Testing

- [ ] `sh -n install.sh`
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo check --all-targets --locked`
- [ ] `cargo clippy --all-targets --locked -- -D warnings`
- [ ] `cargo test --locked`

## Security Checklist

- [ ] No passwords, WireGuard keys, cookies, or real corporate VPN hostnames/IPs are committed.
- [ ] Root daemon / `SO_PEERCRED` / cgroup UID boundaries remain intact (least privilege).
- [ ] Any UI or README screenshots contain sanitized demo data only.
