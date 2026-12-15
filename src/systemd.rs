use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::Result;
#[cfg(target_os = "linux")]
use anyhow::{bail, Context};

#[cfg(target_os = "linux")]
use crate::config::{invoking_user_identity, user_home_for_uid};
#[cfg(target_os = "linux")]
use crate::ui::desktop::{
    install_desktop_entry_for, install_tray_autostart_for, restart_user_tray_session,
    stop_user_tray_session, uninstall_desktop_entry_for, uninstall_tray_autostart_for,
};

#[cfg(target_os = "linux")]
pub const DEFAULT_INSTALL_BIN: &str = "/usr/local/bin/rusty-vpnclient";
#[cfg(windows)]
pub const DEFAULT_INSTALL_BIN: &str = r"C:\Program Files\Rusty VPNClient\rusty-vpnclient.exe";
#[cfg(windows)]
pub const WINDOWS_SERVICE_NAME: &str = "RustyVPNClient";

pub const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/rusty-vpnclient.service";
pub const SYSTEMD_UNIT_NAME: &str = "rusty-vpnclient.service";

#[derive(Debug, Clone)]
pub struct FullInstallReport {
    pub binary: PathBuf,
    pub socket_path: String,
    pub allowed_uid: u32,
    pub desktop_entry: PathBuf,
    pub icon_path: PathBuf,
    pub tray_autostart: PathBuf,
    pub tray_started: bool,
}

pub fn render_systemd_unit(
    bin_path: &Path,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> String {
    let bin = bin_path.display();
    format!(
        "[Unit]\n\
         Description=Rusty VPNClient persistent multi-provider per-app VPN daemon\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin} daemon --allowed-uid {allowed_uid} --allowed-gid {allowed_gid} --socket {socket_path}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         RuntimeDirectory=rusty-vpnclient\n\
         RuntimeDirectoryMode=0755\n\
         KillMode=process\n\
         TimeoutStopSec=15\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

#[cfg(target_os = "linux")]
fn run_systemctl(args: &[&str]) -> Result<()> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("failed running `systemctl {}`", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`systemctl {}` failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn install_daemon(
    target_bin: &Path,
    copy_binary: bool,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient install-daemon` requires root privileges (use `sudo rusty-vpnclient install-daemon`)");
    }

    if copy_binary {
        let current =
            std::env::current_exe().context("failed locating current rusty-vpnclient binary")?;
        let current_canon = fs::canonicalize(&current).unwrap_or(current);
        let target_canon = fs::canonicalize(target_bin).ok();

        if target_canon.as_ref() != Some(&current_canon) {
            if let Some(parent) = target_bin.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed creating {}", parent.display()))?;
            }
            let tmp_bin =
                target_bin.with_file_name(format!(".rusty-vpnclient.new.{}", std::process::id()));
            fs::copy(&current_canon, &tmp_bin).with_context(|| {
                format!(
                    "failed copying {} to {}",
                    current_canon.display(),
                    tmp_bin.display()
                )
            })?;
            fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))
                .context("failed setting 0755 permissions on installed binary")?;
            fs::rename(&tmp_bin, target_bin)
                .with_context(|| format!("failed installing binary to {}", target_bin.display()))?;
        }
    }

    if !target_bin.exists() {
        bail!("target binary {} does not exist", target_bin.display());
    }

    let unit_content = render_systemd_unit(target_bin, allowed_uid, allowed_gid, socket_path);
    fs::write(SYSTEMD_UNIT_PATH, unit_content)
        .with_context(|| format!("failed writing {SYSTEMD_UNIT_PATH}"))?;
    fs::set_permissions(SYSTEMD_UNIT_PATH, fs::Permissions::from_mode(0o644))
        .with_context(|| format!("failed setting 0644 permissions on {SYSTEMD_UNIT_PATH}"))?;

    run_systemctl(&["daemon-reload"])?;
    // Restart if already running with older binary/unit, then ensure enabled & started
    let _ = Command::new("systemctl")
        .args(["stop", SYSTEMD_UNIT_NAME])
        .output();
    run_systemctl(&["enable", "--now", SYSTEMD_UNIT_NAME])?;

    let sock = Path::new(socket_path);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sock.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    bail!(
        "systemd started {SYSTEMD_UNIT_NAME}, but control socket {} did not appear within 3s (check `journalctl -u {SYSTEMD_UNIT_NAME}`)",
        sock.display()
    )
}

#[cfg(target_os = "linux")]
pub fn uninstall_daemon() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient uninstall-daemon` requires root privileges (use `sudo rusty-vpnclient uninstall-daemon`)");
    }

    let _ = Command::new("systemctl")
        .args(["disable", "--now", SYSTEMD_UNIT_NAME])
        .output();

    if Path::new(SYSTEMD_UNIT_PATH).exists() {
        fs::remove_file(SYSTEMD_UNIT_PATH)
            .with_context(|| format!("failed removing {SYSTEMD_UNIT_PATH}"))?;
    }

    run_systemctl(&["daemon-reload"])?;
    Ok(())
}

/// Installs the binary, persistent root daemon (`rusty-vpnclient.service`), desktop UI launcher,
/// top-bar tray autostart entry, and starts/restarts the tray widget in the user's session.
#[cfg(target_os = "linux")]
pub fn install_all(
    target_bin: &Path,
    copy_binary: bool,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> Result<FullInstallReport> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient install` requires root privileges (use `sudo rusty-vpnclient install`)");
    }

    install_daemon(
        target_bin,
        copy_binary,
        allowed_uid,
        allowed_gid,
        socket_path,
    )?;

    let home = user_home_for_uid(allowed_uid)
        .or_else(|| invoking_user_identity().2)
        .context("could not resolve target user's home directory")?;

    let (desktop_entry, icon_path) =
        install_desktop_entry_for(&home, allowed_uid, allowed_gid, target_bin)?;
    let tray_autostart = install_tray_autostart_for(&home, allowed_uid, allowed_gid, target_bin)?;
    let tray_started =
        restart_user_tray_session(target_bin, allowed_uid, allowed_gid, &home).unwrap_or(false);

    Ok(FullInstallReport {
        binary: target_bin.to_path_buf(),
        socket_path: socket_path.to_string(),
        allowed_uid,
        desktop_entry,
        icon_path,
        tray_autostart,
        tray_started,
    })
}

/// Uninstalls the daemon, top-bar tray session/autostart, desktop UI launcher, and optional binary.
#[cfg(target_os = "linux")]
pub fn uninstall_all(
    target_bin: &Path,
    remove_binary: bool,
    allowed_uid: u32,
    allowed_gid: u32,
) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient uninstall` requires root privileges (use `sudo rusty-vpnclient uninstall`)");
    }

    uninstall_daemon()?;

    if let Some(home) = user_home_for_uid(allowed_uid).or_else(|| invoking_user_identity().2) {
        stop_user_tray_session(allowed_uid, allowed_gid, &home);
        let _ = uninstall_tray_autostart_for(&home);
        let _ = uninstall_desktop_entry_for(&home);
    }

    if remove_binary && target_bin.exists() {
        fs::remove_file(target_bin).with_context(|| {
            format!("failed removing installed binary {}", target_bin.display())
        })?;
    }

    Ok(())
}

#[cfg(windows)]
mod win_service {
    use std::ffi::OsString;
    use std::sync::OnceLock;

    use anyhow::{bail, Context};
    use tokio::sync::watch;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    use super::*;
    use crate::config::{invoking_user_identity, DEFAULT_SOCKET_PATH};
    use crate::ipc::{send_ipc_request, IpcRequest, IpcResponse};
    use crate::platform::is_elevated;
    use crate::service::{run_persistent_daemon_with_shutdown, ServiceOptions};
    use crate::ui::desktop::{
        install_desktop_entry_for, install_tray_autostart_for, restart_user_tray_session,
        stop_user_tray_session, uninstall_desktop_entry_for, uninstall_tray_autostart_for,
    };

    static DISPATCH_OPTS: OnceLock<ServiceOptions> = OnceLock::new();

    define_windows_service!(ffi_service_main, windows_service_main);

    fn windows_service_main(_args: Vec<OsString>) {
        let opts = DISPATCH_OPTS.get().cloned().unwrap_or(ServiceOptions {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            allowed_uid: 0,
            allowed_gid: 0,
        });
        let _ = run_service_inner(opts);
    }

    fn run_service_inner(opts: ServiceOptions) -> windows_service::Result<()> {
        let (stop_tx, stop_rx) = watch::channel(false);
        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = stop_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(WINDOWS_SERVICE_NAME, event_handler)?;

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        });

        let rt = match tokio::runtime::Runtime::new() {
            Ok(r) => r,
            Err(_) => {
                let _ = status_handle.set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::Stopped,
                    controls_accepted: ServiceControlAccept::empty(),
                    exit_code: ServiceExitCode::Win32(1),
                    checkpoint: 0,
                    wait_hint: Duration::default(),
                    process_id: None,
                });
                return Ok(());
            }
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let run_res = rt.block_on(run_persistent_daemon_with_shutdown(opts, Some(stop_rx)));
        let exit_code = if run_res.is_ok() {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::Win32(1)
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        Ok(())
    }

    pub fn run_windows_service_dispatcher(opts: ServiceOptions) -> Result<()> {
        let _ = DISPATCH_OPTS.set(opts);
        service_dispatcher::start(WINDOWS_SERVICE_NAME, ffi_service_main)
            .context("failed starting Windows Service Control Manager dispatcher")
    }

    pub fn is_windows_service_installed() -> bool {
        let Ok(mgr) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        else {
            return false;
        };
        mgr.open_service(WINDOWS_SERVICE_NAME, ServiceAccess::QUERY_STATUS)
            .is_ok()
    }

    fn stop_service_and_wait(service: &windows_service::service::Service) {
        if let Ok(st) = service.query_status() {
            if st.current_state != ServiceState::Stopped {
                let _ = service.stop();
                let deadline = Instant::now() + Duration::from_secs(8);
                while Instant::now() < deadline {
                    if let Ok(cur) = service.query_status() {
                        if cur.current_state == ServiceState::Stopped {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
        }
    }

    fn wait_for_pipe_pong(socket_path: &str) -> Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("failed creating runtime to verify Windows service pipe")?;
        let sock = Path::new(socket_path);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Ok(IpcResponse::Pong { persistent: true })) = rt.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(400),
                    send_ipc_request(sock, &IpcRequest::Ping),
                )
                .await
            }) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        bail!(
            "Windows service {WINDOWS_SERVICE_NAME} started, but Named Pipe {socket_path} did not respond within 5s"
        )
    }

    pub fn install_daemon(
        target_bin: &Path,
        copy_binary: bool,
        _allowed_uid: u32,
        _allowed_gid: u32,
        socket_path: &str,
    ) -> Result<()> {
        if !is_elevated() {
            bail!("`rusty-vpnclient install-daemon` requires Administrator privileges");
        }

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .context("failed opening Windows Service Control Manager")?;

        // Stop existing service before replacing executable
        if let Ok(existing) = manager.open_service(
            WINDOWS_SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
        ) {
            stop_service_and_wait(&existing);
        }

        if copy_binary {
            let current =
                std::env::current_exe().context("failed locating current rusty-vpnclient.exe")?;
            let current_canon = fs::canonicalize(&current).unwrap_or(current);
            let target_canon = fs::canonicalize(target_bin).ok();

            if let Some(parent) = target_bin.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed creating {}", parent.display()))?;
                // Copy sibling wintun.dll if present next to running executable
                if let Some(src_dir) = current_canon.parent() {
                    let src_dll = src_dir.join("wintun.dll");
                    let dst_dll = parent.join("wintun.dll");
                    if src_dll.is_file() && src_dll != dst_dll {
                        let _ = fs::copy(&src_dll, &dst_dll);
                    }
                }
            }

            if target_canon.as_ref() != Some(&current_canon) {
                let old_tmp = target_bin.with_extension("exe.old");
                let _ = fs::remove_file(&old_tmp);
                if target_bin.exists() {
                    let _ = fs::rename(target_bin, &old_tmp);
                }
                fs::copy(&current_canon, target_bin).with_context(|| {
                    format!(
                        "failed copying {} to {}",
                        current_canon.display(),
                        target_bin.display()
                    )
                })?;
                let _ = fs::remove_file(&old_tmp);
            }
        }

        if !target_bin.exists() {
            bail!("target binary {} does not exist", target_bin.display());
        }

        let service_info = ServiceInfo {
            name: OsString::from(WINDOWS_SERVICE_NAME),
            display_name: OsString::from("Rusty VPNClient Service"),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: target_bin.to_path_buf(),
            launch_arguments: vec![
                OsString::from("daemon"),
                OsString::from("--windows-service"),
            ],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };

        let service = match manager.open_service(
            WINDOWS_SERVICE_NAME,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(svc) => {
                svc.change_config(&service_info)
                    .context("failed updating RustyVPNClient Windows service config")?;
                svc
            }
            Err(_) => {
                let svc = manager
                    .create_service(
                        &service_info,
                        ServiceAccess::CHANGE_CONFIG
                            | ServiceAccess::START
                            | ServiceAccess::QUERY_STATUS,
                    )
                    .context("failed creating RustyVPNClient Windows service")?;
                svc
            }
        };

        let _ = service.set_description(
            "Pure-Rust multi-provider VPN background service (Wintun + IP Helper)",
        );
        service
            .start(&[] as &[&str])
            .context("failed starting RustyVPNClient Windows service")?;

        wait_for_pipe_pong(socket_path)
    }

    pub fn uninstall_daemon() -> Result<()> {
        if !is_elevated() {
            bail!("`rusty-vpnclient uninstall-daemon` requires Administrator privileges");
        }
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .context("failed opening Windows Service Control Manager")?;
        if let Ok(service) = manager.open_service(
            WINDOWS_SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        ) {
            stop_service_and_wait(&service);
            service
                .delete()
                .context("failed deleting RustyVPNClient Windows service")?;
        }
        Ok(())
    }

    pub fn install_all(
        target_bin: &Path,
        copy_binary: bool,
        allowed_uid: u32,
        allowed_gid: u32,
        socket_path: &str,
    ) -> Result<FullInstallReport> {
        install_daemon(
            target_bin,
            copy_binary,
            allowed_uid,
            allowed_gid,
            socket_path,
        )?;

        let home = invoking_user_identity()
            .2
            .unwrap_or_else(|| PathBuf::from(r"C:\Users\Default"));
        let (desktop_entry, icon_path) =
            install_desktop_entry_for(&home, allowed_uid, allowed_gid, target_bin)?;
        let tray_autostart =
            install_tray_autostart_for(&home, allowed_uid, allowed_gid, target_bin)?;
        let tray_started =
            restart_user_tray_session(target_bin, allowed_uid, allowed_gid, &home).unwrap_or(false);

        Ok(FullInstallReport {
            binary: target_bin.to_path_buf(),
            socket_path: socket_path.to_string(),
            allowed_uid,
            desktop_entry,
            icon_path,
            tray_autostart,
            tray_started,
        })
    }

    pub fn uninstall_all(
        target_bin: &Path,
        remove_binary: bool,
        allowed_uid: u32,
        allowed_gid: u32,
    ) -> Result<()> {
        uninstall_daemon()?;
        if let Some(home) = invoking_user_identity().2 {
            stop_user_tray_session(allowed_uid, allowed_gid, &home);
            let _ = uninstall_tray_autostart_for(&home);
            let _ = uninstall_desktop_entry_for(&home);
        }
        if remove_binary && target_bin.exists() {
            let _ = fs::remove_file(target_bin);
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win_service::{
    install_all, install_daemon, is_windows_service_installed, run_windows_service_dispatcher,
    uninstall_all, uninstall_daemon,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_systemd_unit() {
        let unit = render_systemd_unit(
            Path::new("/usr/local/bin/rusty-vpnclient"),
            1000,
            1000,
            "/run/rusty-vpnclient/control.sock",
        );
        assert!(unit.contains("ExecStart=/usr/local/bin/rusty-vpnclient daemon --allowed-uid 1000 --allowed-gid 1000 --socket /run/rusty-vpnclient/control.sock"));
        assert!(unit.contains("KillMode=process"));
        assert!(unit.contains("RuntimeDirectory=rusty-vpnclient"));
        assert!(unit.contains("After=network-online.target"));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }
}
