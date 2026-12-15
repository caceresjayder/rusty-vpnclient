use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use tokio::sync::mpsc;
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, GetDC, ReleaseDC, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetWindowLongPtrW,
    PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetWindowLongPtrW,
    TrackPopupMenu, TranslateMessage, CW_USEDEFAULT, GWLP_USERDATA, HICON, HMENU, ICONINFO,
    MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_RBUTTONUP, WM_USER, WNDCLASSW, WS_OVERLAPPED,
};

use crate::config::{load_config, save_config, AppConfig, VpnProvider, DEFAULT_SOCKET_PATH};
use crate::ipc::{send_ipc_request, ConnectionPhase, IpcRequest, IpcResponse, StatusInfo};
use crate::keyring::{SecretKind, SystemKeyring};
use crate::platform::to_wide_nul;
use crate::ui::desktop::{
    install_tray_autostart, is_tray_autostart_enabled, uninstall_tray_autostart,
};
use crate::ui::tray::{render_tray_rgba, TrayIconState};
use crate::updater::{
    apply_staged_with_privilege, check_for_updates, default_target_user_ids, detect_install_method,
    stage_update, ArchTarget, ElevationMethod, UpdateCheckResult, UpdateOutcome, UpdaterEndpoints,
    CURRENT_VERSION,
};

const WM_TRAY_CALLBACK: u32 = WM_USER + 1;
const WM_TRAY_REFRESH: u32 = WM_USER + 2;
const WM_TRAY_QUIT: u32 = WM_USER + 3;
const TRAY_ICON_ID: u32 = 1;

#[derive(Debug, Clone)]
enum TrayAction {
    ConnectProfile(String),
    Disconnect,
    ReconnectNow,
    OpenUi { profile: Option<String> },
    ToggleAutostart(bool),
    ToggleRouteAllHost(bool),
    ReloadConfig,
    CheckForUpdates,
    InstallUpdate(String),
    UpdateCheckFinished(std::result::Result<UpdateCheckResult, String>),
    UpdateInstallFinished(std::result::Result<UpdateOutcome, String>),
    Quit,
}

#[derive(Clone, Default)]
struct TraySharedState {
    config: AppConfig,
    phase: Option<ConnectionPhase>,
    autostart_enabled: bool,
    last_notice: Option<String>,
    pending_balloon: Option<String>,
    update_available: Option<String>,
    update_busy: bool,
}

impl TraySharedState {
    fn icon_state(&self) -> TrayIconState {
        match &self.phase {
            Some(ConnectionPhase::Connected(_)) => TrayIconState::Connected,
            Some(ConnectionPhase::Connecting { .. })
            | Some(ConnectionPhase::Reconnecting { .. }) => TrayIconState::Connecting,
            Some(ConnectionPhase::OtpRequired { .. })
            | Some(ConnectionPhase::CertUntrusted { .. })
            | Some(ConnectionPhase::Error { .. }) => TrayIconState::Attention,
            Some(ConnectionPhase::Idle) | None => TrayIconState::Disconnected,
        }
    }

    fn active_profile_name(&self) -> Option<String> {
        match &self.phase {
            Some(ConnectionPhase::Connected(s)) => {
                if !s.profile_name.trim().is_empty() {
                    Some(s.profile_name.clone())
                } else {
                    self.config.default_profile.clone()
                }
            }
            Some(ConnectionPhase::Connecting { profile_name, .. })
            | Some(ConnectionPhase::Reconnecting { profile_name, .. })
            | Some(ConnectionPhase::OtpRequired { profile_name, .. })
            | Some(ConnectionPhase::CertUntrusted { profile_name, .. }) => {
                Some(profile_name.clone())
            }
            _ => None,
        }
    }

    fn status_summary(&self) -> (String, bool) {
        match &self.phase {
            None => (
                "Service offline — Click to open UI / install service".to_string(),
                true,
            ),
            Some(ConnectionPhase::Idle) => ("VPN: Disconnected".to_string(), false),
            Some(ConnectionPhase::Connecting {
                profile_name,
                gateway,
            }) => (format!("Connecting: {profile_name} ({gateway})..."), false),
            Some(ConnectionPhase::OtpRequired { profile_name, .. }) => (
                format!("2FA Required ({profile_name}) — Click to enter code"),
                true,
            ),
            Some(ConnectionPhase::CertUntrusted { profile_name, .. }) => (
                format!("Trust Certificate ({profile_name}) — Click to review"),
                true,
            ),
            Some(ConnectionPhase::Reconnecting {
                profile_name,
                attempt,
                next_retry_secs,
                ..
            }) => (
                format!("Reconnecting: {profile_name} (#{attempt}, {next_retry_secs}s)"),
                false,
            ),
            Some(ConnectionPhase::Connected(s)) => {
                let name = if s.profile_name.trim().is_empty() {
                    "VPN"
                } else {
                    s.profile_name.trim()
                };
                let full_tag = if s.route_all_host { " [Full PC]" } else { "" };
                (
                    format!("Connected: {name} ({}){full_tag}", s.local_ip),
                    false,
                )
            }
            Some(ConnectionPhase::Error {
                profile_name,
                message,
            }) => {
                let short_err: String = message.chars().take(48).collect();
                (format!("Error ({profile_name}): {short_err}"), true)
            }
        }
    }
}

struct TrayWindowCtx {
    shared: Arc<Mutex<TraySharedState>>,
    action_tx: mpsc::UnboundedSender<TrayAction>,
    icon_disconnected: HICON,
    icon_connecting: HICON,
    icon_connected: HICON,
    icon_attention: HICON,
    menu_commands: Vec<TrayAction>,
}

fn create_hicon(size: i32, state: TrayIconState) -> HICON {
    let s = size.max(16);
    let rgba = render_tray_rgba(s, state);
    let mut bgra = vec![0u8; (s * s * 4) as usize];
    for (idx, px) in rgba.as_chunks::<4>().0.iter().enumerate() {
        let base = idx * 4;
        bgra[base] = px[2];
        bgra[base + 1] = px[1];
        bgra[base + 2] = px[0];
        bgra[base + 3] = px[3];
    }

    let mut bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: s,
            biHeight: -s, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };

    unsafe {
        let hdc = GetDC(std::ptr::null_mut());
        let mut bits_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let hbm_color = CreateDIBSection(
            hdc,
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            std::ptr::null_mut(),
            0,
        );
        if !hdc.is_null() {
            let _ = ReleaseDC(std::ptr::null_mut(), hdc);
        }
        if hbm_color.is_null() || bits_ptr.is_null() {
            return std::ptr::null_mut();
        }
        std::ptr::copy_nonoverlapping(bgra.as_ptr(), bits_ptr as *mut u8, bgra.len());
        let hbm_mask = CreateBitmap(s, s, 1, 1, std::ptr::null());
        let ii = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let hicon = CreateIconIndirect(&ii);
        let _ = DeleteObject(hbm_color);
        if !hbm_mask.is_null() {
            let _ = DeleteObject(hbm_mask);
        }
        hicon
    }
}

fn fill_wide_buf(buf: &mut [u16], text: &str) {
    buf.fill(0);
    let wide: Vec<u16> = text
        .encode_utf16()
        .take(buf.len().saturating_sub(1))
        .collect();
    buf[..wide.len()].copy_from_slice(&wide);
}

fn update_notify_icon(hwnd: HWND, ctx: &TrayWindowCtx, msg: u32) {
    let (icon_state, tip, balloon) = {
        let mut guard = ctx.shared.lock().unwrap();
        let st = guard.icon_state();
        let (summary, _) = guard.status_summary();
        let balloon = guard.pending_balloon.take();
        (st, format!("Rusty VPNClient — {summary}"), balloon)
    };
    let hicon = match icon_state {
        TrayIconState::Disconnected => ctx.icon_disconnected,
        TrayIconState::Connecting => ctx.icon_connecting,
        TrayIconState::Connected => ctx.icon_connected,
        TrayIconState::Attention => ctx.icon_attention,
    };

    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: WM_TRAY_CALLBACK,
        hIcon: hicon,
        ..Default::default()
    };
    fill_wide_buf(&mut nid.szTip, &tip);
    if let Some(ref b) = balloon {
        nid.uFlags |= NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO;
        fill_wide_buf(&mut nid.szInfoTitle, "Rusty VPNClient");
        fill_wide_buf(&mut nid.szInfo, b);
    }
    unsafe {
        let _ = Shell_NotifyIconW(msg, &nid);
    }
}

fn append_menu_item(menu: HMENU, flags: u32, id: usize, label: &str) {
    let wide = to_wide_nul(label);
    unsafe {
        let _ = AppendMenuW(menu, flags, id, wide.as_ptr());
    }
}

fn show_context_menu(hwnd: HWND, ctx: &mut TrayWindowCtx) {
    let snap = ctx.shared.lock().unwrap().clone();
    ctx.menu_commands.clear();
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }

    let is_busy = matches!(
        &snap.phase,
        Some(ConnectionPhase::Connected(_))
            | Some(ConnectionPhase::Connecting { .. })
            | Some(ConnectionPhase::Reconnecting { .. })
    );
    let is_reconnecting = matches!(&snap.phase, Some(ConnectionPhase::Reconnecting { .. }));
    let active_profile = snap.active_profile_name();

    let (status_label, clickable_status) = snap.status_summary();
    if clickable_status {
        let id = ctx.menu_commands.len() + 1;
        ctx.menu_commands.push(TrayAction::OpenUi {
            profile: active_profile.clone(),
        });
        append_menu_item(menu, MF_STRING, id, &status_label);
    } else {
        append_menu_item(menu, MF_STRING | MF_GRAYED, 0, &status_label);
    }

    if let Some(ref notice) = snap.last_notice {
        append_menu_item(menu, MF_STRING | MF_GRAYED, 0, notice);
    }

    if is_reconnecting {
        let id = ctx.menu_commands.len() + 1;
        ctx.menu_commands.push(TrayAction::ReconnectNow);
        append_menu_item(menu, MF_STRING, id, "Retry Now");
    }
    if is_busy {
        let id = ctx.menu_commands.len() + 1;
        ctx.menu_commands.push(TrayAction::Disconnect);
        append_menu_item(menu, MF_STRING, id, "Disconnect");
    }

    unsafe {
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    }
    append_menu_item(menu, MF_STRING | MF_GRAYED, 0, "Connections");

    let mut profile_names: Vec<String> = snap.config.profiles.keys().cloned().collect();
    profile_names.sort();

    if profile_names.is_empty() {
        let id = ctx.menu_commands.len() + 1;
        ctx.menu_commands.push(TrayAction::OpenUi { profile: None });
        append_menu_item(menu, MF_STRING, id, "No saved profiles — Open UI...");
    } else {
        for name in &profile_names {
            let is_active = active_profile.as_deref() == Some(name.as_str()) && is_busy;
            let prof_opt = snap.config.profiles.get(name);
            let prov_tag = prof_opt
                .map(|p| format!(" [{}]", p.provider.short_name()))
                .unwrap_or_default();
            let host_suffix = prof_opt
                .and_then(|p| p.host.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| format!(" ({h})"))
                .unwrap_or_default();
            let full_tag = if prof_opt.map(|p| p.route_all_host).unwrap_or(false) {
                " [Full PC]"
            } else {
                ""
            };
            let label = format!("{name}{prov_tag}{host_suffix}{full_tag}");
            let id = ctx.menu_commands.len() + 1;
            if is_active {
                ctx.menu_commands.push(TrayAction::Disconnect);
            } else {
                ctx.menu_commands
                    .push(TrayAction::ConnectProfile(name.clone()));
            }
            let flag = if is_active {
                MF_STRING | MF_CHECKED
            } else {
                MF_STRING | MF_UNCHECKED
            };
            append_menu_item(menu, flag, id, &label);
        }

        let target_prof_name = active_profile
            .as_ref()
            .filter(|n| snap.config.profiles.contains_key(n.as_str()))
            .cloned()
            .or_else(|| snap.config.default_profile.clone())
            .or_else(|| profile_names.first().cloned());
        if let Some(target_name) = target_prof_name {
            let route_all = snap
                .config
                .profiles
                .get(&target_name)
                .map(|p| p.route_all_host)
                .unwrap_or(false);
            let id = ctx.menu_commands.len() + 1;
            ctx.menu_commands
                .push(TrayAction::ToggleRouteAllHost(!route_all));
            let flag = if route_all {
                MF_STRING | MF_CHECKED
            } else {
                MF_STRING | MF_UNCHECKED
            };
            append_menu_item(menu, flag, id, "Route Entire PC (All Traffic)");
        }
    }

    unsafe {
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    }
    {
        let id = ctx.menu_commands.len() + 1;
        ctx.menu_commands.push(TrayAction::OpenUi {
            profile: active_profile,
        });
        append_menu_item(menu, MF_STRING, id, "Open Rusty VPNClient UI...");
    }

    if snap.update_busy {
        append_menu_item(menu, MF_STRING | MF_GRAYED, 0, "Checking / Updating...");
    } else {
        if let Some(ref tag) = snap.update_available {
            let id = ctx.menu_commands.len() + 1;
            ctx.menu_commands
                .push(TrayAction::InstallUpdate(tag.clone()));
            append_menu_item(menu, MF_STRING, id, &format!("Install Update ({tag})..."));
        }
        let id = ctx.menu_commands.len() + 1;
        ctx.menu_commands.push(TrayAction::CheckForUpdates);
        append_menu_item(menu, MF_STRING, id, "Check for Updates");
    }

    {
        let id = ctx.menu_commands.len() + 1;
        ctx.menu_commands
            .push(TrayAction::ToggleAutostart(!snap.autostart_enabled));
        let flag = if snap.autostart_enabled {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING | MF_UNCHECKED
        };
        append_menu_item(menu, flag, id, "Start on Login");
    }

    {
        let id = ctx.menu_commands.len() + 1;
        ctx.menu_commands.push(TrayAction::Quit);
        append_menu_item(menu, MF_STRING, id, "Quit Tray");
    }

    let mut pt = POINT { x: 0, y: 0 };
    unsafe {
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        let _ = DestroyMenu(menu);
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_TRAY_REFRESH {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWindowCtx;
        if !ptr.is_null() {
            update_notify_icon(hwnd, &*ptr, NIM_MODIFY);
        }
        return 0;
    }
    if msg == WM_TRAY_QUIT {
        let _ = DestroyWindow(hwnd);
        return 0;
    }
    if msg == WM_TRAY_CALLBACK {
        let event = (lparam as u32) & 0xFFFF;
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWindowCtx;
        if !ptr.is_null() {
            let ctx = &mut *ptr;
            match event {
                WM_RBUTTONUP | WM_LBUTTONUP => {
                    let _ = ctx.action_tx.send(TrayAction::ReloadConfig);
                    show_context_menu(hwnd, ctx);
                }
                WM_LBUTTONDBLCLK => {
                    let prof = ctx.shared.lock().unwrap().active_profile_name();
                    let _ = ctx.action_tx.send(TrayAction::OpenUi { profile: prof });
                }
                _ => {}
            }
        }
        return 0;
    }
    if msg == WM_COMMAND {
        let cmd_id = (wparam & 0xFFFF) as usize;
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWindowCtx;
        if !ptr.is_null() && cmd_id > 0 {
            let ctx = &*ptr;
            if let Some(action) = ctx.menu_commands.get(cmd_id - 1) {
                let _ = ctx.action_tx.send(action.clone());
            }
        }
        return 0;
    }
    if msg == WM_DESTROY {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWindowCtx;
        if !ptr.is_null() {
            let nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: TRAY_ICON_ID,
                ..Default::default()
            };
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        PostQuitMessage(0);
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn load_config_or_default(path: &Path) -> (AppConfig, Option<SystemTime>) {
    let mtime = fs::metadata(path).and_then(|m| m.modified()).ok();
    let cfg = if path.exists() {
        load_config(path).unwrap_or_default()
    } else {
        AppConfig::default()
    };
    (cfg, mtime)
}

fn resolve_socket_for_tray(cfg: &AppConfig, override_sock: Option<&Path>) -> PathBuf {
    if let Some(p) = override_sock {
        return p.to_path_buf();
    }
    if let Some(ref def_name) = cfg.default_profile {
        if let Some(prof) = cfg.profiles.get(def_name) {
            if !prof.socket_path.trim().is_empty() {
                return PathBuf::from(&prof.socket_path);
            }
        }
    }
    if let Some(prof) = cfg.profiles.values().next() {
        if !prof.socket_path.trim().is_empty() {
            return PathBuf::from(&prof.socket_path);
        }
    }
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

fn active_socket_for_phase(
    cfg: &AppConfig,
    phase: Option<&ConnectionPhase>,
    override_sock: Option<&Path>,
) -> PathBuf {
    if let Some(p) = override_sock {
        return p.to_path_buf();
    }
    if let Some(
        ConnectionPhase::Connected(StatusInfo { profile_name, .. })
        | ConnectionPhase::Connecting { profile_name, .. }
        | ConnectionPhase::Reconnecting { profile_name, .. }
        | ConnectionPhase::OtpRequired { profile_name, .. }
        | ConnectionPhase::CertUntrusted { profile_name, .. },
    ) = phase
    {
        if let Some(prof) = cfg.profiles.get(profile_name) {
            if !prof.socket_path.trim().is_empty() {
                return PathBuf::from(&prof.socket_path);
            }
        }
    }
    resolve_socket_for_tray(cfg, override_sock)
}

fn spawn_ui_detached(config_path: &Path, profile: Option<&str>) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = Command::new(exe);
    cmd.arg("--config").arg(config_path);
    if let Some(p) = profile.filter(|s| !s.trim().is_empty()) {
        cmd.arg("--profile").arg(p);
    }
    cmd.arg("ui")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = cmd.spawn();
}

async fn poll_daemon_phase(socket_path: &Path) -> Option<ConnectionPhase> {
    let fut = send_ipc_request(socket_path, &IpcRequest::DaemonState);
    match tokio::time::timeout(Duration::from_secs(1), fut).await {
        Ok(Ok(IpcResponse::DaemonState(snap))) => Some(snap.phase),
        _ => None,
    }
}

async fn connect_profile_from_tray(
    profile_name: &str,
    cfg: &AppConfig,
    socket_override: Option<&Path>,
) -> Result<()> {
    let profile = cfg
        .profiles
        .get(profile_name)
        .cloned()
        .with_context(|| format!("Profile '{profile_name}' not found in config"))?;
    profile.validate()?;

    let sock = socket_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(&profile.socket_path));

    let ping = tokio::time::timeout(
        Duration::from_secs(1),
        send_ipc_request(&sock, &IpcRequest::Ping),
    )
    .await;
    if !matches!(ping, Ok(Ok(IpcResponse::Pong { persistent: true }))) {
        bail!("Windows service offline — open UI and click Install Service");
    }

    let kr = SystemKeyring::connect()
        .await
        .context("Windows Credential Manager unavailable")?;

    let (password, wg_private_key, wg_preshared_key) = if profile.provider == VpnProvider::WireGuard
    {
        let priv_key = kr
            .load_secret(profile_name, SecretKind::WireGuardPrivateKey)
            .await?
            .with_context(|| format!("No saved WireGuard private key for '{profile_name}'"))?;
        let psk = kr
            .load_secret(profile_name, SecretKind::WireGuardPresharedKey)
            .await
            .ok()
            .flatten();
        (None, Some(priv_key), psk)
    } else {
        let pw = kr
            .load_password(profile_name)
            .await?
            .with_context(|| format!("No saved keyring password for '{profile_name}'"))?;
        (Some(pw), None, None)
    };

    match send_ipc_request(
        &sock,
        &IpcRequest::Connect {
            profile_name: profile_name.to_string(),
            profile: Box::new(profile.clone()),
            password,
            otp: None,
            cookie: None,
            wg_private_key,
            wg_preshared_key,
            auto_reconnect: profile.auto_reconnect,
        },
    )
    .await?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => bail!("{message}"),
        other => bail!("unexpected service response: {other:?}"),
    }
}

pub async fn run_tray(config_path: PathBuf, socket_override: Option<PathBuf>) -> Result<()> {
    let mutex_name = to_wide_nul("Local\\RustyVPNClientTrayMutex");
    let mutex_handle = unsafe { CreateMutexW(std::ptr::null(), 1, mutex_name.as_ptr()) };
    if mutex_handle.is_null() {
        return Err(std::io::Error::last_os_error()).context("CreateMutexW failed");
    }
    let last_err = std::io::Error::last_os_error().raw_os_error();
    if last_err == Some(ERROR_ALREADY_EXISTS as i32) {
        unsafe {
            let _ = CloseHandle(mutex_handle);
        }
        info!("rusty-vpnclient tray is already running.");
        return Ok(());
    }

    let (mut cfg, mut last_mtime) = load_config_or_default(&config_path);
    let mut autostart_enabled = is_tray_autostart_enabled();
    let initial_sock = resolve_socket_for_tray(&cfg, socket_override.as_deref());
    let mut last_phase = poll_daemon_phase(&initial_sock).await;

    let shared = Arc::new(Mutex::new(TraySharedState {
        config: cfg.clone(),
        phase: last_phase.clone(),
        autostart_enabled,
        ..Default::default()
    }));

    let (action_tx, mut action_rx) = mpsc::unbounded_channel::<TrayAction>();
    let (hwnd_tx, hwnd_rx) = std::sync::mpsc::channel::<usize>();

    let shared_ui = Arc::clone(&shared);
    let action_tx_ui = action_tx.clone();
    let ui_thread = std::thread::Builder::new()
        .name("win32-tray-loop".into())
        .spawn(move || unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let class_name = to_wide_nul("RustyVPNClientTrayClass");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(tray_wnd_proc),
                hInstance: hinst,
                lpszClassName: class_name.as_ptr(),
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                WS_OVERLAPPED,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                let _ = hwnd_tx.send(0);
                return;
            }

            let mut ctx = Box::new(TrayWindowCtx {
                shared: shared_ui,
                action_tx: action_tx_ui.clone(),
                icon_disconnected: create_hicon(32, TrayIconState::Disconnected),
                icon_connecting: create_hicon(32, TrayIconState::Connecting),
                icon_connected: create_hicon(32, TrayIconState::Connected),
                icon_attention: create_hicon(32, TrayIconState::Attention),
                menu_commands: Vec::new(),
            });
            SetWindowLongPtrW(
                hwnd,
                GWLP_USERDATA,
                &mut *ctx as *mut TrayWindowCtx as isize,
            );
            update_notify_icon(hwnd, &ctx, NIM_ADD);
            let _ = hwnd_tx.send(hwnd as usize);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            for icon in [
                ctx.icon_disconnected,
                ctx.icon_connecting,
                ctx.icon_connected,
                ctx.icon_attention,
            ] {
                if !icon.is_null() {
                    let _ = DestroyIcon(icon);
                }
            }
            let _ = action_tx_ui.send(TrayAction::Quit);
        })
        .context("failed spawning Win32 tray thread")?;

    let hwnd_val = hwnd_rx.recv().unwrap_or(0);
    if hwnd_val == 0 {
        unsafe {
            let _ = CloseHandle(mutex_handle);
        }
        bail!("failed creating hidden Win32 tray window");
    }
    let notify_refresh = move || unsafe {
        let _ = PostMessageW(hwnd_val as HWND, WM_TRAY_REFRESH, 0, 0);
    };

    let mut poll_interval = tokio::time::interval(Duration::from_millis(1500));
    let mut last_notice: Option<String> = None;
    let mut update_available: Option<String> = None;
    let mut update_busy = false;
    let mut last_prompt_key: Option<String> = None;

    loop {
        let mut should_quit = false;
        let mut balloon_msg: Option<String> = None;

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                should_quit = true;
            }
            _ = poll_interval.tick() => {
                let current_mtime = fs::metadata(&config_path).and_then(|m| m.modified()).ok();
                if current_mtime != last_mtime {
                    let (new_cfg, new_mtime) = load_config_or_default(&config_path);
                    cfg = new_cfg;
                    last_mtime = new_mtime;
                }
                autostart_enabled = is_tray_autostart_enabled();
                let sock = active_socket_for_phase(&cfg, last_phase.as_ref(), socket_override.as_deref());
                last_phase = poll_daemon_phase(&sock).await;
                if matches!(last_phase, Some(ConnectionPhase::Connected(_))) {
                    last_notice = None;
                }
            }
            maybe_action = action_rx.recv() => {
                let Some(action) = maybe_action else {
                    break;
                };
                match action {
                    TrayAction::ReloadConfig => {
                        let (new_cfg, new_mtime) = load_config_or_default(&config_path);
                        cfg = new_cfg;
                        last_mtime = new_mtime;
                        autostart_enabled = is_tray_autostart_enabled();
                        let sock = active_socket_for_phase(&cfg, last_phase.as_ref(), socket_override.as_deref());
                        last_phase = poll_daemon_phase(&sock).await;
                    }
                    TrayAction::ConnectProfile(name) => {
                        let (new_cfg, new_mtime) = load_config_or_default(&config_path);
                        cfg = new_cfg;
                        last_mtime = new_mtime;
                        last_notice = None;
                        if let Err(e) = connect_profile_from_tray(&name, &cfg, socket_override.as_deref()).await {
                            let msg = format!("{e:#}");
                            warn!("tray connect failed: {msg}");
                            balloon_msg = Some(msg.clone());
                            last_notice = Some(msg);
                        } else {
                            let sock = active_socket_for_phase(&cfg, last_phase.as_ref(), socket_override.as_deref());
                            last_phase = poll_daemon_phase(&sock).await;
                        }
                    }
                    TrayAction::Disconnect => {
                        last_notice = None;
                        let sock = active_socket_for_phase(&cfg, last_phase.as_ref(), socket_override.as_deref());
                        match send_ipc_request(&sock, &IpcRequest::Disconnect).await {
                            Ok(IpcResponse::Ok) => {
                                last_phase = poll_daemon_phase(&sock).await;
                            }
                            Ok(IpcResponse::Error { message }) => {
                                last_notice = Some(message);
                            }
                            Err(e) => {
                                last_notice = Some(format!("{e:#}"));
                            }
                            _ => {}
                        }
                    }
                    TrayAction::ReconnectNow => {
                        let sock = active_socket_for_phase(&cfg, last_phase.as_ref(), socket_override.as_deref());
                        let _ = send_ipc_request(&sock, &IpcRequest::ReconnectNow).await;
                        last_phase = poll_daemon_phase(&sock).await;
                    }
                    TrayAction::OpenUi { profile } => {
                        spawn_ui_detached(&config_path, profile.as_deref());
                    }
                    TrayAction::ToggleAutostart(enable) => {
                        let res = if enable {
                            install_tray_autostart().map(|_| "Login autostart enabled".to_string())
                        } else {
                            uninstall_tray_autostart().map(|_| "Login autostart disabled".to_string())
                        };
                        match res {
                            Ok(msg) => {
                                autostart_enabled = enable;
                                last_notice = Some(msg);
                            }
                            Err(e) => {
                                last_notice = Some(format!("Autostart error: {e:#}"));
                            }
                        }
                    }
                    TrayAction::ToggleRouteAllHost(enable) => {
                        let (new_cfg, new_mtime) = load_config_or_default(&config_path);
                        cfg = new_cfg;
                        last_mtime = new_mtime;

                        let active_name = match &last_phase {
                            Some(ConnectionPhase::Connected(s)) => Some(s.profile_name.clone()),
                            Some(ConnectionPhase::Connecting { profile_name, .. })
                            | Some(ConnectionPhase::Reconnecting { profile_name, .. }) => {
                                Some(profile_name.clone())
                            }
                            _ => None,
                        };
                        let mut sorted_names: Vec<String> = cfg.profiles.keys().cloned().collect();
                        sorted_names.sort();
                        let target_name = active_name
                            .filter(|n| cfg.profiles.contains_key(n.as_str()))
                            .or_else(|| {
                                cfg.default_profile
                                    .clone()
                                    .filter(|n| cfg.profiles.contains_key(n.as_str()))
                            })
                            .or_else(|| sorted_names.into_iter().next());

                        if let Some(name) = target_name {
                            if let Some(prof) = cfg.profiles.get_mut(&name) {
                                prof.route_all_host = enable;
                            }
                            if let Err(e) = save_config(&config_path, &cfg) {
                                last_notice = Some(format!("Failed saving config: {e:#}"));
                            } else {
                                last_mtime =
                                    fs::metadata(&config_path).and_then(|m| m.modified()).ok();
                                let busy = matches!(
                                    last_phase,
                                    Some(ConnectionPhase::Connected(_))
                                        | Some(ConnectionPhase::Connecting { .. })
                                        | Some(ConnectionPhase::Reconnecting { .. })
                                );
                                if busy {
                                    last_notice = None;
                                    if let Err(e) = connect_profile_from_tray(
                                        &name,
                                        &cfg,
                                        socket_override.as_deref(),
                                    )
                                    .await
                                    {
                                        let msg = format!("{e:#}");
                                        balloon_msg = Some(msg.clone());
                                        last_notice = Some(msg);
                                    } else {
                                        let sock = active_socket_for_phase(
                                            &cfg,
                                            last_phase.as_ref(),
                                            socket_override.as_deref(),
                                        );
                                        last_phase = poll_daemon_phase(&sock).await;
                                    }
                                } else {
                                    last_notice = Some(if enable {
                                        format!("{name}: Entire PC routing enabled")
                                    } else {
                                        format!("{name}: Mapped subnets / split tunnel")
                                    });
                                }
                            }
                        }
                    }
                    TrayAction::CheckForUpdates => {
                        if !update_busy {
                            update_busy = true;
                            last_notice = Some("Checking for updates...".to_string());
                            let tx = action_tx.clone();
                            tokio::spawn(async move {
                                let res = check_for_updates().await.map_err(|e| format!("{e:#}"));
                                let _ = tx.send(TrayAction::UpdateCheckFinished(res));
                            });
                        }
                    }
                    TrayAction::InstallUpdate(tag) => {
                        if !update_busy {
                            update_busy = true;
                            last_notice = Some(format!("Downloading & verifying {tag}..."));
                            let tx = action_tx.clone();
                            tokio::spawn(async move {
                                let inner: Result<UpdateOutcome> = async {
                                    let install_method = detect_install_method()?;
                                    let arch = ArchTarget::current()?;
                                    let endpoints = UpdaterEndpoints::github_default();
                                    let staged =
                                        stage_update(&endpoints, &tag, install_method.clone(), arch)
                                            .await?;
                                    let (uid, gid) = default_target_user_ids();
                                    let to_version = staged.version.clone();
                                    let to_tag = staged.tag.clone();
                                    let sha256 = staged.sha256.clone();
                                    let install_method_label =
                                        install_method.display_label().to_string();
                                    let binary_path = install_method.binary_path().to_path_buf();
                                    let report = tokio::task::spawn_blocking(move || {
                                        apply_staged_with_privilege(
                                            &staged,
                                            ElevationMethod::Uac,
                                            uid,
                                            gid,
                                        )
                                    })
                                    .await
                                    .context("update installer task panicked")??;
                                    Ok(UpdateOutcome {
                                        from_version: CURRENT_VERSION.to_string(),
                                        to_version,
                                        to_tag,
                                        sha256,
                                        install_method_label,
                                        binary_path,
                                        restarted_daemon: report.restarted_daemon,
                                        restarted_tray: report.restarted_tray,
                                    })
                                }
                                .await;
                                let res = inner.map_err(|e| format!("{e:#}"));
                                let _ = tx.send(TrayAction::UpdateInstallFinished(res));
                            });
                        }
                    }
                    TrayAction::UpdateCheckFinished(res) => {
                        update_busy = false;
                        match res {
                            Ok(info) => {
                                if info.update_available {
                                    let msg = format!(
                                        "Update available: v{} -> v{}",
                                        info.current_version, info.latest_version
                                    );
                                    update_available = Some(info.latest_tag);
                                    balloon_msg = Some(msg.clone());
                                    last_notice = Some(msg);
                                } else {
                                    let msg = format!("Up to date (v{})", info.current_version);
                                    update_available = None;
                                    balloon_msg = Some(msg.clone());
                                    last_notice = Some(msg);
                                }
                            }
                            Err(msg) => {
                                let text = format!("Update check failed: {msg}");
                                balloon_msg = Some(text.clone());
                                last_notice = Some(text);
                            }
                        }
                    }
                    TrayAction::UpdateInstallFinished(res) => {
                        update_busy = false;
                        match res {
                            Ok(outcome) => {
                                update_available = None;
                                let msg = format!(
                                    "Updated to v{} (SHA-256 verified)",
                                    outcome.to_version
                                );
                                balloon_msg = Some(msg.clone());
                                last_notice = Some(msg);
                            }
                            Err(msg) => {
                                let text = format!("Update failed: {msg}");
                                balloon_msg = Some(text.clone());
                                last_notice = Some(text);
                            }
                        }
                    }
                    TrayAction::Quit => {
                        should_quit = true;
                    }
                }
            }
        }

        if should_quit {
            break;
        }

        let challenge_key = match &last_phase {
            Some(ConnectionPhase::OtpRequired {
                profile_name,
                prompt,
                ..
            }) => Some((
                format!("otp:{profile_name}:{prompt}"),
                Some(profile_name.clone()),
            )),
            Some(ConnectionPhase::CertUntrusted {
                profile_name,
                fingerprint,
                ..
            }) => Some((
                format!("cert:{profile_name}:{fingerprint}"),
                Some(profile_name.clone()),
            )),
            _ => None,
        };
        match challenge_key {
            Some((key, prof)) => {
                if last_prompt_key.as_deref() != Some(key.as_str()) {
                    last_prompt_key = Some(key);
                    spawn_ui_detached(&config_path, prof.as_deref());
                }
            }
            None => {
                last_prompt_key = None;
            }
        }

        {
            let mut guard = shared.lock().unwrap();
            guard.config = cfg.clone();
            guard.phase = last_phase.clone();
            guard.autostart_enabled = autostart_enabled;
            guard.last_notice = last_notice.clone();
            guard.update_available = update_available.clone();
            guard.update_busy = update_busy;
            if let Some(b) = balloon_msg {
                guard.pending_balloon = Some(b);
            }
        }
        notify_refresh();
    }

    unsafe {
        let _ = PostMessageW(hwnd_val as HWND, WM_TRAY_QUIT, 0, 0);
    }
    let _ = ui_thread.join();
    unsafe {
        let _ = CloseHandle(mutex_handle);
    }
    Ok(())
}
