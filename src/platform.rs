#[cfg(windows)]
use std::path::Path;

use anyhow::Result;

#[cfg(unix)]
pub fn is_elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(unix)]
pub fn current_user_uid_gid() -> (u32, u32) {
    (unsafe { libc::getuid() }, unsafe { libc::getgid() })
}

#[cfg(windows)]
pub fn current_user_uid_gid() -> (u32, u32) {
    (0, 0)
}

#[cfg(unix)]
pub async fn wait_for_shutdown_signal() -> Result<&'static str> {
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = sigint.recv() => Ok("SIGINT"),
        _ = sigterm.recv() => Ok("SIGTERM"),
    }
}

#[cfg(windows)]
pub async fn wait_for_shutdown_signal() -> Result<&'static str> {
    tokio::signal::ctrl_c().await?;
    Ok("Ctrl-C")
}

/// Quotes an argument according to Microsoft `CommandLineToArgvW` rules.
pub fn quote_windows_cmdline_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"', '\n', '\r']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            c => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn join_windows_cmdline(args: &[String]) -> String {
    args.iter()
        .map(|a| quote_windows_cmdline_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(windows)]
pub fn to_wide_nul(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
pub fn run_elevated_and_wait(exe: &Path, args: &[String]) -> Result<i32> {
    use anyhow::{bail, Context};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb = to_wide_nul("runas");
    let file = to_wide_nul(&exe.to_string_lossy());
    let params_str = join_windows_cmdline(args);
    let params = to_wide_nul(&params_str);

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: if params_str.is_empty() {
            std::ptr::null()
        } else {
            params.as_ptr()
        },
        nShow: SW_HIDE,
        ..Default::default()
    };

    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            bail!("Administrator authentication (UAC) was cancelled or denied.");
        }
        return Err(err).context("failed launching elevated helper via UAC");
    }

    if info.hProcess.is_null() {
        return Ok(0);
    }

    let wait_rc = unsafe { WaitForSingleObject(info.hProcess, INFINITE) };
    let mut exit_code: u32 = 1;
    let got_code = unsafe { GetExitCodeProcess(info.hProcess, &mut exit_code) };
    unsafe {
        let _ = CloseHandle(info.hProcess);
    }
    if wait_rc != WAIT_OBJECT_0 || got_code == 0 {
        bail!("failed retrieving exit status from elevated helper");
    }
    Ok(exit_code as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quote_windows_cmdline_arg() {
        assert_eq!(quote_windows_cmdline_arg("daemon"), "daemon");
        assert_eq!(
            quote_windows_cmdline_arg(r"C:\Program Files\Rusty VPNClient\rusty-vpnclient.exe"),
            r#""C:\Program Files\Rusty VPNClient\rusty-vpnclient.exe""#
        );
        assert_eq!(
            quote_windows_cmdline_arg(r#"say "hi" \end\"#),
            r#""say \"hi\" \end\\""#
        );
        assert_eq!(quote_windows_cmdline_arg(""), "\"\"");
    }
}
