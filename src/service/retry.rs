use std::time::{Duration, Instant};

use crate::providers::tls::extract_untrusted_cert_fingerprint;

pub const STABLE_CONNECTION_DURATION: Duration = Duration::from_secs(60);

fn contains_http_status_class(lower: &str, leading_digit: u8) -> bool {
    let bytes = lower.as_bytes();
    let needle = b"http ";
    let mut i = 0;
    while i + needle.len() + 3 <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let d0 = bytes[i + needle.len()];
            let d1 = bytes[i + needle.len() + 1];
            let d2 = bytes[i + needle.len() + 2];
            let next_ok = bytes
                .get(i + needle.len() + 3)
                .is_none_or(|b| !b.is_ascii_digit());
            if d0 == leading_digit && d1.is_ascii_digit() && d2.is_ascii_digit() && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Returns true only for known transient network/tunnel/5xx errors that should trigger
/// auto-reconnect; all auth, HTTP 4xx, certificate, config, and unknown errors return false
/// so bad credentials or blocked accounts never trigger lockout loops.
pub fn is_retryable_connect_error(msg: &str) -> bool {
    if extract_untrusted_cert_fingerprint(msg).is_some() {
        return false;
    }
    let lower = msg.to_ascii_lowercase();
    if contains_http_status_class(&lower, b'4') {
        return false;
    }
    let non_retryable = [
        "authentication",
        "auth rejected",
        "auth failed",
        "auth returned",
        "login rejected",
        "login failed",
        "login denied",
        "logincheck",
        "2fa",
        "otp",
        "invalid credentials",
        "bad credentials",
        "wrong password",
        "wrong token",
        "password is required",
        "username is required",
        "unauthorized",
        "forbidden",
        "permission denied",
        "access denied",
        "account locked",
        "temporarily blocked",
        "too many",
        "rate limit",
        "lockout",
        "portal denied",
        "tunnel mode disabled",
        "rejected session",
        "rejected tunnel",
        "rejected /remote/",
        "without session-token",
        "missing <jnlp>",
        "did not issue mrhsession",
        "certificate",
        "unknownissuer",
        "wireguard private key",
        "wireguard peer public key",
        "wireguard interface",
        "is not valid base64",
        "must decode to 32 bytes",
        "xml parse error",
        "getconfig xml error",
    ];
    if non_retryable.iter().any(|needle| lower.contains(needle)) {
        return false;
    }

    if contains_http_status_class(&lower, b'5') {
        return true;
    }
    let retryable = [
        "tcp connect",
        "connection refused",
        "connection reset",
        "connection aborted",
        "broken pipe",
        "unexpected eof",
        "eof before",
        "eof inside",
        "failed to lookup",
        "failed resolving",
        "name or service not known",
        "temporary failure in name resolution",
        "dns",
        "network is unreachable",
        "host is unreachable",
        "no route to host",
        "message too long",
        "timed out",
        "timeout",
        "deadline has elapsed",
        "tls handshake",
        "tls tunnel closed",
        "tunnel closed",
        "tunnel read",
        "tunnel write",
        "lcp",
        "ipcp",
        "ppp",
        "dpd timed out",
        "keepalive timed out",
        "control queue saturated",
        "route to vpn gateway changed",
        "host route",
        "wireguard handshake",
        "wireguard udp",
        "wireguard session expired",
        "wireguard keepalive",
        "wireguard peer unresponsive",
    ];
    retryable.iter().any(|needle| lower.contains(needle))
}

/// Capped exponential backoff schedule in seconds for auto-reconnect attempts.
pub fn reconnect_backoff_secs(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 2,
        2 => 4,
        3 => 8,
        4 => 15,
        _ => 30,
    }
}

/// Tracks reconnect attempts and connection stability so backoff only resets after a
/// session stays up for `STABLE_CONNECTION_DURATION`, and repeated rapid route flips
/// enforce a backoff floor instead of storming at 0s.
#[derive(Debug, Default)]
pub struct ReconnectState {
    pub attempt: u32,
    connected_at: Option<Instant>,
    consecutive_immediate: u32,
}

impl ReconnectState {
    pub fn mark_connected(&mut self, now: Instant) {
        self.connected_at = Some(now);
    }

    pub fn next_delay_after_connect_error(&mut self) -> (u32, u64) {
        self.connected_at = None;
        self.consecutive_immediate = 0;
        self.attempt = self.attempt.saturating_add(1);
        (self.attempt, reconnect_backoff_secs(self.attempt))
    }

    pub fn next_delay_after_drop(&mut self, now: Instant, immediate_requested: bool) -> (u32, u64) {
        if self
            .connected_at
            .is_some_and(|t| now.saturating_duration_since(t) >= STABLE_CONNECTION_DURATION)
        {
            self.attempt = 0;
            self.consecutive_immediate = 0;
        }
        self.connected_at = None;
        self.attempt = self.attempt.saturating_add(1);
        if immediate_requested {
            if self.consecutive_immediate == 0 {
                self.consecutive_immediate = 1;
                (self.attempt, 0)
            } else {
                self.consecutive_immediate = self.consecutive_immediate.saturating_add(1);
                (self.attempt, reconnect_backoff_secs(self.attempt).max(2))
            }
        } else {
            self.consecutive_immediate = 0;
            (self.attempt, reconnect_backoff_secs(self.attempt))
        }
    }
}
