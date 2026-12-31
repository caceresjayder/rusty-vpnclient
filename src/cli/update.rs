use std::io::{IsTerminal, Write};

use anyhow::{bail, Context, Result};

use rusty_vpnclient::updater::{
    apply_staged_update_with_options, apply_staged_with_privilege, check_for_updates,
    check_for_updates_with, default_target_user_ids, detect_install_method,
    stage_update_with_options, validate_tag_name, ApplyOptions, ArchTarget, ElevationMethod,
    InstallMethod, SemVer, StageOptions, UpdaterEndpoints, CURRENT_VERSION,
};

use crate::cli::{resolve_target_user, CheckUpdateArgs, SelfUpdateArgs};

pub async fn run_check_update(args: &CheckUpdateArgs) -> Result<()> {
    let res = check_for_updates().await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }
    println!("Current version : v{}", res.current_version);
    println!(
        "Latest version  : v{} ({})",
        res.latest_version, res.latest_tag
    );
    println!(
        "Install method  : {} ({})",
        res.install_method_label, res.binary_path
    );
    println!("Release asset   : {} ({})", res.asset_name, res.arch);
    println!("Release URL     : {}", res.release_url);
    if res.update_available {
        println!();
        println!(
            "Update available: v{} -> v{}",
            res.current_version, res.latest_version
        );
        if let Some(ref notes) = res.release_notes {
            println!();
            println!("Release notes:");
            println!("{notes}");
        }
        println!();
        println!("Run `rusty-vpnclient self-update` to download, verify, and install.");
    } else {
        println!();
        println!("rusty-vpnclient is up to date.");
    }
    Ok(())
}

pub async fn run_self_update(args: &SelfUpdateArgs) -> Result<()> {
    if let Some(ref staged_path) = args.apply_staged {
        let expected_sha256 = args
            .expected_sha256
            .as_deref()
            .context("--expected-sha256 is required with --apply-staged")?;
        let method_slug = args
            .install_method
            .as_deref()
            .context("--install-method is required with --apply-staged")?;
        let target_bin = args
            .target_bin
            .clone()
            .context("--target-bin is required with --apply-staged")?;
        let install_method = InstallMethod::from_cli_slug(method_slug, target_bin)?;
        let (uid, gid) = resolve_target_user(args.user.as_deref())?;
        let report = apply_staged_update_with_options(
            staged_path,
            expected_sha256,
            &install_method,
            uid,
            gid,
            &ApplyOptions {
                allow_downgrade: args.allow_downgrade,
            },
        )?;
        println!(
            "Applied update to {} (daemon restarted: {}, tray restarted: {}).",
            install_method.binary_path().display(),
            report.restarted_daemon,
            report.restarted_tray
        );
        return Ok(());
    }

    let mut install_method = detect_install_method()?;
    if args.bin_only {
        let bin_path = install_method.binary_path().to_path_buf();
        install_method = if install_method.needs_root() {
            InstallMethod::SystemInstall {
                binary_path: bin_path,
                daemon_installed: false,
            }
        } else {
            InstallMethod::UserBinary {
                binary_path: bin_path,
            }
        };
    }

    let arch = ArchTarget::current()?;
    let endpoints = UpdaterEndpoints::github_default();
    let current_sv = SemVer::parse(CURRENT_VERSION)?;

    let target_tag = if let Some(ref requested) = args.version {
        let tag = validate_tag_name(requested)?;
        let target_sv = SemVer::parse(&tag)?;
        if target_sv == current_sv && !args.force {
            println!(
                "rusty-vpnclient is already on v{} (pass --force to reinstall).",
                CURRENT_VERSION
            );
            return Ok(());
        }
        tag
    } else {
        let check = check_for_updates_with(&endpoints, install_method.clone(), arch).await?;
        if !check.update_available && !args.force {
            println!(
                "rusty-vpnclient v{} is already up to date (latest: {}).",
                check.current_version, check.latest_tag
            );
            return Ok(());
        }
        check.latest_tag
    };

    let target_sv = SemVer::parse(&target_tag)?;
    let asset_name = install_method.asset_name(arch, &target_sv.to_string());
    println!("Update plan:");
    println!("  Version        : v{CURRENT_VERSION} -> v{target_sv} ({target_tag})");
    println!(
        "  Install method : {} ({})",
        install_method.display_label(),
        install_method.binary_path().display()
    );
    println!("  Asset          : {asset_name}");
    if args.allow_unsigned {
        println!("  Warning        : --allow-unsigned enabled (skipping missing signature/attestation requirement)");
    }
    if args.allow_downgrade {
        println!("  Warning        : --allow-downgrade enabled");
    }
    if matches!(
        install_method,
        InstallMethod::SystemInstall {
            daemon_installed: true,
            ..
        } | InstallMethod::DebianPackage { .. }
    ) {
        println!("  Note           : Active VPN sessions will disconnect while the daemon restarts.");
    }

    if !args.yes {
        if !std::io::stdin().is_terminal() {
            bail!("confirmation required for self-update in non-interactive mode (pass --yes)");
        }
        print!("Proceed with download and installation? [y/N] ");
        std::io::stdout().flush().ok();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        let ans = answer.trim().to_ascii_lowercase();
        if ans != "y" && ans != "yes" {
            println!("Self-update cancelled.");
            return Ok(());
        }
    }

    println!("Downloading {asset_name} and verifying integrity...");
    let stage_opts = StageOptions {
        allow_unsigned: args.allow_unsigned,
        allow_downgrade: args.allow_downgrade,
        ..Default::default()
    };
    let staged = stage_update_with_options(
        &endpoints,
        &target_tag,
        install_method.clone(),
        arch,
        &stage_opts,
    )
    .await?;
    println!("Verified SHA-256: {}", staged.sha256);

    let is_root = unsafe { libc::geteuid() } == 0;
    let elevation = if !install_method.needs_root() || is_root {
        ElevationMethod::Direct
    } else if args.pkexec {
        ElevationMethod::Pkexec
    } else {
        ElevationMethod::Sudo
    };
    let (uid, gid) = default_target_user_ids();

    if elevation != ElevationMethod::Direct
        && args.allow_downgrade
        && matches!(staged.install_method, InstallMethod::DebianPackage { .. })
    {
        bail!(
            "privileged .deb downgrade requires running directly as root: re-run with `sudo rusty-vpnclient self-update --version {target_tag} --allow-downgrade`"
        );
    }

    let report = if elevation == ElevationMethod::Direct {
        apply_staged_update_with_options(
            &staged.staged_path,
            &staged.sha256,
            &staged.install_method,
            uid,
            gid,
            &ApplyOptions {
                allow_downgrade: args.allow_downgrade,
            },
        )?
    } else {
        apply_staged_with_privilege(&staged, elevation, uid, gid)?
    };
    println!(
        "Updated rusty-vpnclient to v{} ({})! daemon restarted: {}, tray restarted: {}.",
        staged.version,
        install_method.display_label(),
        report.restarted_daemon,
        report.restarted_tray
    );
    Ok(())
}
