use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use anyhow::{Context, Result};
use eframe::egui;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::oneshot;
use zeroize::Zeroize;

use crate::config::{ProfileConfig, VpnProvider};
use crate::daemon::{UiBridgeEvent, UiBridgeInbound};
use crate::ipc::StatusInfo;
use crate::secret::SecretString;
use crate::ui::apps::current_exe_sanitized;
use crate::ui::common::{resolve_system_bin, validate_ipc_socket_path};
use crate::ui::controller::{emit, ControllerState, UiEvent};

const MAX_BRIDGE_LINE_BYTES: usize = 64 * 1024;
const CHILD_REAP_TIMEOUT: Duration = Duration::from_secs(3);
const PKEXEC_CANDIDATES: &[&str] = &["/usr/bin/pkexec", "/bin/pkexec"];

pub struct ActiveBridge {
    pub id: u64,
    pub stdin: Option<ChildStdin>,
    pub cancel_tx: Option<oneshot::Sender<()>>,
}

pub(crate) struct ResolvedCredentials {
    pub(crate) password: Option<SecretString>,
    pub(crate) wg_private_key: Option<SecretString>,
    pub(crate) wg_preshared_key: Option<SecretString>,
}

fn find_pkexec() -> &'static str {
    resolve_system_bin(PKEXEC_CANDIDATES)
}

async fn read_line_capped<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<(String, bool)>> {
    let mut buf = Vec::new();
    let mut truncated = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() && !truncated {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if !truncated {
                let take = pos.min(max_bytes.saturating_sub(buf.len()));
                buf.extend_from_slice(&available[..take]);
                if take < pos {
                    truncated = true;
                }
            }
            reader.consume(pos + 1);
            break;
        }
        if !truncated {
            let take = available.len().min(max_bytes.saturating_sub(buf.len()));
            buf.extend_from_slice(&available[..take]);
            if take < available.len() {
                truncated = true;
            }
        }
        let len = available.len();
        reader.consume(len);
    }
    if !truncated && buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some((
        String::from_utf8_lossy(&buf).into_owned(),
        truncated,
    )))
}

async fn reap_child_with_timeout(
    mut child: Child,
    timeout: Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => Ok(Some(status)),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            // Detach reaping so we neither hang on an unkillable setuid pkexec nor leave a zombie.
            tokio::spawn(async move {
                let _ = child.wait().await;
            });
            Ok(None)
        }
    }
}

async fn terminate_and_reap_child(
    mut child: Child,
    timeout: Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    // On setuid-root pkexec, non-root kill fails with EPERM; ignore EPERM and wait with a bound.
    let _ = child.start_kill();
    reap_child_with_timeout(child, timeout).await
}

fn format_truncated_log(line: &str) -> String {
    let preview: String = line.chars().take(256).collect();
    format!("[truncated >{MAX_BRIDGE_LINE_BYTES}B] {preview}")
}

pub fn format_host_arg(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') {
        if trimmed.contains("]:") {
            trimmed.to_string()
        } else {
            format!("{trimmed}:{port}")
        }
    } else if trimmed.parse::<std::net::Ipv6Addr>().is_ok() || trimmed.matches(':').count() > 1 {
        format!("[{trimmed}]:{port}")
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        if !h.is_empty() && p.parse::<u16>().is_ok() {
            trimmed.to_string()
        } else {
            format!("{trimmed}:{port}")
        }
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Builds the full argument vector for `pkexec <exe> up --ui-bridge ...`, using `--flag=<val>`
/// for value-taking options to prevent leading-`-` confusion.
pub fn build_pkexec_up_args(exe: &Path, profile: &ProfileConfig) -> Vec<String> {
    let host = profile.host.as_deref().unwrap_or("").trim();
    let mut args = vec![
        exe.to_string_lossy().into_owned(),
        "up".into(),
        "--ui-bridge".into(),
        format!("--provider={}", profile.provider.cli_slug()),
        format!("--host={}", format_host_arg(host, profile.port)),
        format!("--iface={}", profile.iface),
        format!("--cgroup={}", profile.cgroup),
        format!("--table={}", profile.table),
        format!("--fwmark=0x{:x}", profile.fwmark),
        format!("--rule-prio={}", profile.rule_prio),
        format!("--dns-capture={}", profile.dns_capture),
        format!("--mtu={}", profile.mtu),
        format!("--socket={}", profile.socket_path),
    ];

    if profile.provider == VpnProvider::WireGuard {
        if let Some(addr) = profile
            .wireguard
            .address
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            args.push(format!("--wg-address={}", addr.trim()));
        }
        if let Some(pk) = profile
            .wireguard
            .peer_public_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            args.push(format!("--wg-peer-public-key={}", pk.trim()));
        }
        for dns in &profile.wireguard.dns_servers {
            args.push(format!("--wg-dns={}", dns.trim()));
        }
        for aip in &profile.wireguard.allowed_ips {
            args.push(format!("--wg-allowed-ip={}", aip.trim()));
        }
        if let Some(ka) = profile.wireguard.persistent_keepalive {
            args.push(format!("--wg-keepalive={ka}"));
        }
    } else {
        if let Some(user) = profile.username.as_deref().filter(|s| !s.trim().is_empty()) {
            args.push(format!("--username={}", user.trim()));
        }
        if let Some(realm) = profile.realm.as_deref().filter(|s| !s.trim().is_empty()) {
            args.push(format!("--realm={}", realm.trim()));
        }
        if let Some(fp) = profile
            .trusted_cert
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            args.push(format!("--trusted-cert={}", fp.trim()));
        }
        if profile.insecure {
            args.push("--insecure".into());
        }
    }

    if profile.split_tunnel {
        args.push("--split".into());
    }
    if profile.route_all_host {
        args.push("--all-traffic".into());
    }
    for route in &profile.extra_routes {
        args.push(format!("--route={route}"));
    }
    for cidr in &profile.mapped_cidrs {
        args.push(format!("--map-cidr={cidr}"));
    }
    if profile.allow_ipv6 {
        args.push("--allow-ipv6".into());
    }
    if profile.dns_fallback_on_nxdomain {
        args.push("--dns-fallback-on-nxdomain".into());
    } else {
        args.push("--no-dns-fallback-on-nxdomain".into());
    }
    if profile.bypass_tailscale {
        args.push("--bypass-tailscale".into());
    } else {
        args.push("--no-bypass-tailscale".into());
    }

    args
}

fn is_current_session(state: &ControllerState, session_id: u64) -> bool {
    state.bridge_gen.load(Ordering::SeqCst) == session_id
}

async fn clear_bridge_if_matching(state: &ControllerState, session_id: u64) {
    let mut guard = state.active_bridge.lock().await;
    if guard.as_ref().is_some_and(|b| b.id == session_id) {
        *guard = None;
    }
}

async fn clear_bridge_stdin_if_matching(state: &ControllerState, session_id: u64) {
    // Once Connected, CancelOtp can no longer cancel the elevated tunnel, so clear the bridge
    // handle entirely without bumping bridge_gen (future Disconnected events still flow).
    clear_bridge_if_matching(state, session_id).await;
}

pub(crate) async fn submit_otp_to_bridge(
    state: &ControllerState,
    code: SecretString,
) -> Result<()> {
    let mut guard = state.active_bridge.lock().await;
    let Some(ref mut bridge) = *guard else {
        anyhow::bail!("No active 2FA session is awaiting a code.");
    };
    let Some(ref mut stdin) = bridge.stdin else {
        anyhow::bail!("The active 2FA session is no longer accepting an OTP code.");
    };
    let mut msg = UiBridgeInbound::Otp {
        code: code.expose_secret().to_string(),
    };
    let mut line = serde_json::to_string(&msg).context("failed encoding OTP message")?;
    line.push('\n');
    if let UiBridgeInbound::Otp { ref mut code } = msg {
        code.zeroize();
    }
    let res = stdin
        .write_all(line.as_bytes())
        .await
        .context("failed writing OTP code to bridge stdin");
    line.zeroize();
    res?;
    stdin
        .flush()
        .await
        .context("failed flushing OTP code to bridge stdin")?;
    Ok(())
}

pub(crate) async fn cancel_active_bridge(state: &ControllerState) -> bool {
    let taken = {
        let mut guard = state.active_bridge.lock().await;
        let has_live_handle = guard
            .as_ref()
            .is_some_and(|b| b.stdin.is_some() || b.cancel_tx.is_some());
        if !has_live_handle {
            return false;
        }
        state.bridge_gen.fetch_add(1, Ordering::SeqCst);
        guard.take()
    };
    let Some(mut bridge) = taken else {
        return false;
    };
    if let Some(mut stdin) = bridge.stdin.take() {
        if let Ok(mut json) = serde_json::to_string(&UiBridgeInbound::Cancel) {
            json.push('\n');
            let _ = stdin.write_all(json.as_bytes()).await;
            let _ = stdin.flush().await;
            json.zeroize();
        }
    }
    if let Some(cancel_tx) = bridge.cancel_tx.take() {
        let _ = cancel_tx.send(());
    }
    true
}

fn zeroize_credentials_msg(msg: &mut UiBridgeInbound) {
    if let UiBridgeInbound::Credentials {
        password,
        otp,
        cookie,
        wg_private_key,
        wg_preshared_key,
    } = msg
    {
        for s in [password, otp, cookie, wg_private_key, wg_preshared_key]
            .into_iter()
            .flatten()
        {
            s.zeroize();
        }
    }
}

pub(crate) async fn connect_via_pkexec(
    profile_name: &str,
    profile: &ProfileConfig,
    creds: ResolvedCredentials,
    state: Arc<ControllerState>,
    ev_tx: mpsc::Sender<UiEvent>,
    ctx: egui::Context,
) -> Result<()> {
    validate_ipc_socket_path(Path::new(&profile.socket_path))?;

    // Terminate any previous pkexec session cleanly before launching a new one.
    let _ = cancel_active_bridge(&state).await;
    let session_id = state.bridge_gen.fetch_add(1, Ordering::SeqCst) + 1;

    *state.active_socket.write().await = std::path::PathBuf::from(&profile.socket_path);

    let exe = current_exe_sanitized()?;
    let args = build_pkexec_up_args(&exe, profile);
    let mut cmd = Command::new(find_pkexec());
    cmd.args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed launching `pkexec rusty-vpnclient up --ui-bridge`")?;

    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => {
            let _ = terminate_and_reap_child(child, CHILD_REAP_TIMEOUT).await;
            anyhow::bail!("failed capturing child stdin");
        }
    };
    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            drop(stdin);
            let _ = terminate_and_reap_child(child, CHILD_REAP_TIMEOUT).await;
            anyhow::bail!("failed capturing child stdout");
        }
    };
    let stderr = match child.stderr.take() {
        Some(s) => s,
        None => {
            drop(stdin);
            let _ = terminate_and_reap_child(child, CHILD_REAP_TIMEOUT).await;
            anyhow::bail!("failed capturing child stderr");
        }
    };

    let mut creds_msg = UiBridgeInbound::Credentials {
        password: creds
            .password
            .as_ref()
            .map(|s| s.expose_secret().to_string()),
        otp: None,
        cookie: None,
        wg_private_key: creds
            .wg_private_key
            .as_ref()
            .map(|s| s.expose_secret().to_string()),
        wg_preshared_key: creds
            .wg_preshared_key
            .as_ref()
            .map(|s| s.expose_secret().to_string()),
    };
    let ser_res = serde_json::to_string(&creds_msg);
    zeroize_credentials_msg(&mut creds_msg);
    let mut line = match ser_res {
        Ok(mut s) => {
            s.push('\n');
            s
        }
        Err(e) => {
            drop(stdin);
            let _ = terminate_and_reap_child(child, CHILD_REAP_TIMEOUT).await;
            return Err(e).context("failed serializing credentials for UI bridge");
        }
    };

    let write_res = async {
        stdin
            .write_all(line.as_bytes())
            .await
            .context("failed writing credentials to UI bridge stdin")?;
        stdin
            .flush()
            .await
            .context("failed flushing bridge stdin")?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    line.zeroize();
    if let Err(e) = write_res {
        drop(stdin);
        let _ = terminate_and_reap_child(child, CHILD_REAP_TIMEOUT).await;
        return Err(e);
    }

    let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
    *state.active_bridge.lock().await = Some(ActiveBridge {
        id: session_id,
        stdin: Some(stdin),
        cancel_tx: Some(cancel_tx),
    });

    let err_handle = {
        let ev = ev_tx.clone();
        let ctx_s = ctx.clone();
        let st_err = Arc::clone(&state);
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr);
            while let Ok(Some((line, truncated))) =
                read_line_capped(&mut reader, MAX_BRIDGE_LINE_BYTES).await
            {
                if !is_current_session(&st_err, session_id) {
                    break;
                }
                let out = if truncated {
                    format_truncated_log(&line)
                } else {
                    line
                };
                emit(&ev, &ctx_s, UiEvent::LogLine(out));
            }
        })
    };

    let prof_name_owned = profile_name.to_string();
    let launched_dns_capture = profile.dns_capture.to_string();
    let launched_split_tunnel = profile.split_tunnel;
    let launched_allow_ipv6 = profile.allow_ipv6;
    let st_out = Arc::clone(&state);
    let ev_out = ev_tx;
    let ctx_out = ctx;

    tokio::spawn(async move {
        let mut reader = BufReader::new(stdout);
        let mut saw_connected = false;
        let mut saw_terminal_error = false;
        let mut cancelled = false;

        loop {
            tokio::select! {
                _ = &mut cancel_rx => {
                    cancelled = true;
                    break;
                }
                line_res = read_line_capped(&mut reader, MAX_BRIDGE_LINE_BYTES) => {
                    let Ok(Some((line, truncated))) = line_res else {
                        break;
                    };
                    if !is_current_session(&st_out, session_id) {
                        break;
                    }
                    if truncated {
                        emit(&ev_out, &ctx_out, UiEvent::LogLine(format_truncated_log(&line)));
                        continue;
                    }
                    let Ok(event) = serde_json::from_str::<UiBridgeEvent>(&line) else {
                        if !line.trim().is_empty() {
                            emit(&ev_out, &ctx_out, UiEvent::LogLine(line));
                        }
                        continue;
                    };
                    match event {
                        UiBridgeEvent::Connecting { gateway } => {
                            emit(&ev_out, &ctx_out, UiEvent::Connecting { gateway });
                        }
                        UiBridgeEvent::OtpRequired { prompt, tokeninfo } => {
                            emit(
                                &ev_out,
                                &ctx_out,
                                UiEvent::OtpRequested { prompt, tokeninfo },
                            );
                        }
                        UiBridgeEvent::CertUntrusted {
                            fingerprint,
                            message,
                        } => {
                            saw_terminal_error = true;
                            clear_bridge_if_matching(&st_out, session_id).await;
                            emit(
                                &ev_out,
                                &ctx_out,
                                UiEvent::CertUntrusted {
                                    profile_name: prof_name_owned.clone(),
                                    fingerprint,
                                    message,
                                },
                            );
                        }
                        UiBridgeEvent::Connected {
                            profile_name,
                            provider,
                            gateway,
                            iface,
                            local_ip,
                            peer_ip,
                            mtu,
                            dns_servers,
                            dns_port,
                            cgroup,
                            mode,
                            route_all_host,
                            mapped_cidrs,
                        } => {
                            saw_connected = true;
                            clear_bridge_stdin_if_matching(&st_out, session_id).await;
                            emit(
                                &ev_out,
                                &ctx_out,
                                UiEvent::Connected(StatusInfo {
                                    profile_name,
                                    provider,
                                    gateway,
                                    iface,
                                    local_ip,
                                    peer_ip,
                                    mtu,
                                    dns_servers,
                                    dns_port,
                                    cgroup,
                                    mode,
                                    route_all_host,
                                    mapped_cidrs,
                                    dns_capture: launched_dns_capture.clone(),
                                    split_tunnel: launched_split_tunnel,
                                    allow_ipv6: launched_allow_ipv6,
                                    uptime_secs: 0,
                                    tx_bytes: 0,
                                    rx_bytes: 0,
                                    tx_packets: 0,
                                    rx_packets: 0,
                                    proc_count: 0,
                                }),
                            );
                        }
                        UiBridgeEvent::Error { message } => {
                            saw_terminal_error = true;
                            clear_bridge_if_matching(&st_out, session_id).await;
                            emit(
                                &ev_out,
                                &ctx_out,
                                UiEvent::StatusUpdated {
                                    status: None,
                                    procs: Vec::new(),
                                },
                            );
                            emit(
                                &ev_out,
                                &ctx_out,
                                UiEvent::Notice {
                                    is_error: true,
                                    text: message,
                                },
                            );
                        }
                        UiBridgeEvent::Disconnected { reason } => {
                            clear_bridge_if_matching(&st_out, session_id).await;
                            emit(
                                &ev_out,
                                &ctx_out,
                                UiEvent::StatusUpdated {
                                    status: None,
                                    procs: Vec::new(),
                                },
                            );
                            emit(
                                &ev_out,
                                &ctx_out,
                                UiEvent::Notice {
                                    is_error: false,
                                    text: reason,
                                },
                            );
                        }
                    }
                }
            }
        }

        clear_bridge_if_matching(&st_out, session_id).await;
        let exit_res = if cancelled || !saw_connected {
            terminate_and_reap_child(child, CHILD_REAP_TIMEOUT).await
        } else {
            reap_child_with_timeout(child, CHILD_REAP_TIMEOUT).await
        };

        let mut err_task = err_handle;
        if tokio::time::timeout(Duration::from_millis(150), &mut err_task)
            .await
            .is_err()
        {
            err_task.abort();
            let _ = err_task.await;
        }

        if cancelled {
            if matches!(exit_res, Ok(None)) {
                emit(
                    &ev_out,
                    &ctx_out,
                    UiEvent::Notice {
                        is_error: false,
                        text: "Cancellation requested, but the elevated pkexec helper did not exit promptly (detached).".to_string(),
                    },
                );
            }
            return;
        }
        if !is_current_session(&st_out, session_id) {
            return;
        }
        match exit_res {
            Ok(Some(exit)) => {
                if !exit.success() && !saw_terminal_error {
                    let msg = if exit.code() == Some(126) || exit.code() == Some(127) {
                        "Administrator authentication (pkexec) was cancelled or denied.".to_string()
                    } else {
                        format!("rusty-vpnclient daemon exited ({exit})")
                    };
                    emit(
                        &ev_out,
                        &ctx_out,
                        UiEvent::Notice {
                            is_error: true,
                            text: msg,
                        },
                    );
                }
                if saw_connected || !saw_terminal_error {
                    emit(
                        &ev_out,
                        &ctx_out,
                        UiEvent::StatusUpdated {
                            status: None,
                            procs: Vec::new(),
                        },
                    );
                }
            }
            Ok(None) => {
                emit(
                    &ev_out,
                    &ctx_out,
                    UiEvent::Notice {
                        is_error: false,
                        text: "pkexec helper did not finish exiting within timeout (detached)."
                            .to_string(),
                    },
                );
                if saw_connected || !saw_terminal_error {
                    emit(
                        &ev_out,
                        &ctx_out,
                        UiEvent::StatusUpdated {
                            status: None,
                            procs: Vec::new(),
                        },
                    );
                }
            }
            Err(_) => {}
        }
    });

    Ok(())
}

pub(crate) async fn run_pkexec_install_daemon() -> Result<()> {
    let exe = current_exe_sanitized()?;
    let uid = unsafe { libc::getuid() };
    let out = Command::new(find_pkexec())
        .arg(&exe)
        .arg("install")
        .arg(format!("--user={uid}"))
        .output()
        .await
        .context("failed running `pkexec rusty-vpnclient install`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() == Some(126) || out.status.code() == Some(127) {
            anyhow::bail!("Administrator authentication was cancelled or denied.");
        }
        anyhow::bail!("install failed ({}): {}", out.status, stderr.trim());
    }
    Ok(())
}

pub(crate) async fn run_pkexec_cleanup(profile: &ProfileConfig) -> Result<()> {
    let exe = current_exe_sanitized()?;
    let out = Command::new(find_pkexec())
        .arg(&exe)
        .arg("cleanup")
        .arg(format!("--iface={}", profile.iface))
        .arg(format!("--cgroup={}", profile.cgroup))
        .arg(format!("--table={}", profile.table))
        .arg(format!("--fwmark=0x{:x}", profile.fwmark))
        .arg(format!("--socket={}", profile.socket_path))
        .output()
        .await
        .context("failed running `pkexec rusty-vpnclient cleanup`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("cleanup failed ({}): {}", out.status, stderr.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DnsCaptureMode;

    #[test]
    fn test_build_pkexec_up_args_includes_bypass_tailscale_flags() {
        let exe = Path::new("/usr/local/bin/rusty-vpnclient");
        let prof_on = ProfileConfig {
            host: Some("vpn.corp.com".into()),
            port: 10443,
            username: Some("alice".into()),
            bypass_tailscale: true,
            dns_fallback_on_nxdomain: false,
            dns_capture: DnsCaptureMode::All,
            split_tunnel: true,
            allow_ipv6: true,
            ..Default::default()
        };
        let args_on = build_pkexec_up_args(exe, &prof_on);
        assert!(args_on.contains(&"--bypass-tailscale".to_string()));
        assert!(!args_on.contains(&"--no-bypass-tailscale".to_string()));
        assert!(args_on.contains(&"--no-dns-fallback-on-nxdomain".to_string()));
        assert!(args_on.contains(&"--split".to_string()));
        assert!(args_on.contains(&"--allow-ipv6".to_string()));
        assert!(args_on.contains(&"--host=vpn.corp.com:10443".to_string()));
        assert!(args_on.contains(&"--username=alice".to_string()));

        let prof_off = ProfileConfig {
            host: Some("::1".into()),
            port: 443,
            bypass_tailscale: false,
            dns_fallback_on_nxdomain: true,
            ..Default::default()
        };
        let args_off = build_pkexec_up_args(exe, &prof_off);
        assert!(args_off.contains(&"--no-bypass-tailscale".to_string()));
        assert!(!args_off.contains(&"--bypass-tailscale".to_string()));
        assert!(args_off.contains(&"--dns-fallback-on-nxdomain".to_string()));
        assert!(args_off.contains(&"--host=[::1]:443".to_string()));
    }

    #[test]
    fn test_format_host_arg_handles_host_port_and_ipv6() {
        assert_eq!(format_host_arg("vpn.corp.com", 10443), "vpn.corp.com:10443");
        assert_eq!(
            format_host_arg("vpn.corp.com:8443", 10443),
            "vpn.corp.com:8443"
        );
        assert_eq!(format_host_arg("1.2.3.4:8443", 443), "1.2.3.4:8443");
        assert_eq!(format_host_arg("::1", 443), "[::1]:443");
        assert_eq!(format_host_arg("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(format_host_arg("fe80::1%eth0", 443), "[fe80::1%eth0]:443");
        assert_eq!(format_host_arg("[::1]", 443), "[::1]:443");
        assert_eq!(format_host_arg("[::1]:8443", 443), "[::1]:8443");
    }

    #[test]
    fn test_build_pkexec_up_args_uses_equals_for_leading_dash_values() {
        let exe = Path::new("/usr/local/bin/rusty-vpnclient");
        let prof = ProfileConfig {
            host: Some("-evil".into()),
            port: 443,
            username: Some("-alice".into()),
            realm: Some("-corp".into()),
            ..Default::default()
        };
        let args = build_pkexec_up_args(exe, &prof);
        assert!(args.contains(&"--host=-evil:443".to_string()));
        assert!(args.contains(&"--username=-alice".to_string()));
        assert!(args.contains(&"--realm=-corp".to_string()));
        assert!(!args.contains(&"-evil:443".to_string()));
        assert!(!args.contains(&"-alice".to_string()));
        assert!(!args.contains(&"-corp".to_string()));
    }

    #[tokio::test]
    async fn test_read_line_capped_truncates_and_stays_aligned() {
        let input = b"short\r\n0123456789ABCDEF\nnext".to_vec();
        let mut reader = BufReader::with_capacity(4, &input[..]);
        assert_eq!(
            read_line_capped(&mut reader, 8).await.unwrap(),
            Some(("short".to_string(), false))
        );
        assert_eq!(
            read_line_capped(&mut reader, 8).await.unwrap(),
            Some(("01234567".to_string(), true))
        );
        assert_eq!(
            read_line_capped(&mut reader, 8).await.unwrap(),
            Some(("next".to_string(), false))
        );
        assert_eq!(read_line_capped(&mut reader, 8).await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_cancel_active_bridge_noop_after_connected() {
        use crate::config::{AppConfig, DEFAULT_SOCKET_PATH};
        use std::sync::atomic::AtomicU64;
        use tokio::sync::{Mutex, RwLock};

        let state = ControllerState {
            config_path: RwLock::new(std::path::PathBuf::new()),
            config: RwLock::new(AppConfig::default()),
            last_config_mtime: Mutex::new(None),
            active_socket: RwLock::new(std::path::PathBuf::from(DEFAULT_SOCKET_PATH)),
            bridge_gen: AtomicU64::new(7),
            active_bridge: Mutex::new(Some(ActiveBridge {
                id: 7,
                stdin: None,
                cancel_tx: None,
            })),
            keyring: Mutex::new(None),
        };
        assert!(!cancel_active_bridge(&state).await);
        assert_eq!(state.bridge_gen.load(Ordering::SeqCst), 7);

        clear_bridge_stdin_if_matching(&state, 7).await;
        assert!(state.active_bridge.lock().await.is_none());
        assert!(!cancel_active_bridge(&state).await);
        assert_eq!(state.bridge_gen.load(Ordering::SeqCst), 7);
    }

    #[tokio::test]
    async fn test_reap_child_with_timeout_detaches_without_hanging() {
        let child = Command::new("sleep").arg("10").spawn().unwrap();
        let pid = child.id();
        let started = std::time::Instant::now();
        let res = reap_child_with_timeout(child, Duration::from_millis(80))
            .await
            .unwrap();
        assert!(res.is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
        if let Some(pid) = pid {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
    }
}
