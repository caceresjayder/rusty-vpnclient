use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use anyhow::{Context, Result};
use eframe::egui;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, Command};
use tokio::sync::oneshot;
use zeroize::Zeroize;

use crate::config::{ProfileConfig, VpnProvider};
use crate::daemon::{UiBridgeEvent, UiBridgeInbound};
use crate::ipc::StatusInfo;
use crate::secret::SecretString;
use crate::ui::apps::current_exe_sanitized;
use crate::ui::common::validate_ipc_socket_path;
use crate::ui::controller::{emit, ControllerState, UiEvent};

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
    if Path::new("/usr/bin/pkexec").exists() {
        "/usr/bin/pkexec"
    } else {
        "pkexec"
    }
}

pub fn format_host_arg(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else if (trimmed.starts_with('[') && !trimmed.contains("]:")) || !trimmed.contains(':') {
        format!("{trimmed}:{port}")
    } else {
        trimmed.to_string()
    }
}

/// Builds the full argument vector for `pkexec <exe> up --ui-bridge ...`.
pub fn build_pkexec_up_args(exe: &Path, profile: &ProfileConfig) -> Vec<String> {
    let host = profile.host.as_deref().unwrap_or("").trim();
    let mut args = vec![
        exe.to_string_lossy().into_owned(),
        "up".into(),
        "--ui-bridge".into(),
        "--provider".into(),
        profile.provider.cli_slug().into(),
        "--host".into(),
        format_host_arg(host, profile.port),
        "--iface".into(),
        profile.iface.clone(),
        "--cgroup".into(),
        profile.cgroup.clone(),
        "--table".into(),
        profile.table.to_string(),
        "--fwmark".into(),
        format!("0x{:x}", profile.fwmark),
        "--rule-prio".into(),
        profile.rule_prio.to_string(),
        "--dns-capture".into(),
        profile.dns_capture.to_string(),
        "--mtu".into(),
        profile.mtu.to_string(),
        "--socket".into(),
        profile.socket_path.clone(),
    ];

    if profile.provider == VpnProvider::WireGuard {
        if let Some(addr) = profile
            .wireguard
            .address
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            args.push("--wg-address".into());
            args.push(addr.trim().into());
        }
        if let Some(pk) = profile
            .wireguard
            .peer_public_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            args.push("--wg-peer-public-key".into());
            args.push(pk.trim().into());
        }
        for dns in &profile.wireguard.dns_servers {
            args.push("--wg-dns".into());
            args.push(dns.trim().into());
        }
        for aip in &profile.wireguard.allowed_ips {
            args.push("--wg-allowed-ip".into());
            args.push(aip.trim().into());
        }
        if let Some(ka) = profile.wireguard.persistent_keepalive {
            args.push("--wg-keepalive".into());
            args.push(ka.to_string());
        }
    } else {
        if let Some(user) = profile.username.as_deref().filter(|s| !s.trim().is_empty()) {
            args.push("--username".into());
            args.push(user.trim().into());
        }
        if let Some(realm) = profile.realm.as_deref().filter(|s| !s.trim().is_empty()) {
            args.push("--realm".into());
            args.push(realm.trim().into());
        }
        if let Some(fp) = profile
            .trusted_cert
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            args.push("--trusted-cert".into());
            args.push(fp.trim().into());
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
        args.push("--route".into());
        args.push(route.clone());
    }
    for cidr in &profile.mapped_cidrs {
        args.push("--map-cidr".into());
        args.push(cidr.clone());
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
    let mut guard = state.active_bridge.lock().await;
    if let Some(ref mut bridge) = *guard {
        if bridge.id == session_id {
            bridge.stdin = None;
            bridge.cancel_tx = None;
        }
    }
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
        if guard.is_some() {
            state.bridge_gen.fetch_add(1, Ordering::SeqCst);
        }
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
            let _ = child.kill().await;
            let _ = child.wait().await;
            anyhow::bail!("failed capturing child stdin");
        }
    };
    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            anyhow::bail!("failed capturing child stdout");
        }
    };
    let stderr = match child.stderr.take() {
        Some(s) => s,
        None => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            anyhow::bail!("failed capturing child stderr");
        }
    };

    let mut creds_msg = UiBridgeInbound::Credentials {
        password: creds.password.as_ref().map(|s| s.expose_secret().to_string()),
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
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(e).context("failed serializing credentials for UI bridge");
        }
    };

    let write_res = async {
        stdin
            .write_all(line.as_bytes())
            .await
            .context("failed writing credentials to UI bridge stdin")?;
        stdin.flush().await.context("failed flushing bridge stdin")?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    line.zeroize();
    if let Err(e) = write_res {
        drop(stdin);
        let _ = child.kill().await;
        let _ = child.wait().await;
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
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if is_current_session(&st_err, session_id) {
                    emit(&ev, &ctx_s, UiEvent::LogLine(line));
                }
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
        let mut reader = BufReader::new(stdout).lines();
        let mut saw_connected = false;
        let mut saw_terminal_error = false;
        let mut cancelled = false;

        loop {
            tokio::select! {
                _ = &mut cancel_rx => {
                    cancelled = true;
                    break;
                }
                line_res = reader.next_line() => {
                    let Ok(Some(line)) = line_res else {
                        break;
                    };
                    if !is_current_session(&st_out, session_id) {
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
        if cancelled {
            let _ = child.kill().await;
        }
        let exit_res = child.wait().await;

        let mut err_task = err_handle;
        if tokio::time::timeout(Duration::from_millis(150), &mut err_task)
            .await
            .is_err()
        {
            err_task.abort();
            let _ = err_task.await;
        }

        if cancelled || !is_current_session(&st_out, session_id) {
            return;
        }
        if let Ok(exit) = exit_res {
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
    });

    Ok(())
}

pub(crate) async fn run_pkexec_install_daemon() -> Result<()> {
    let exe = current_exe_sanitized()?;
    let uid = unsafe { libc::getuid() };
    let out = Command::new(find_pkexec())
        .arg(&exe)
        .arg("install")
        .arg("--user")
        .arg(uid.to_string())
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
        .arg("--iface")
        .arg(&profile.iface)
        .arg("--cgroup")
        .arg(&profile.cgroup)
        .arg("--table")
        .arg(profile.table.to_string())
        .arg("--fwmark")
        .arg(format!("0x{:x}", profile.fwmark))
        .arg("--socket")
        .arg(&profile.socket_path)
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
        assert!(args_on.contains(&"vpn.corp.com:10443".to_string()));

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
        assert!(args_off.contains(&"[::1]:443".to_string()));
    }
}
