use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::sync::{watch, Notify};
use zeroize::Zeroizing;

use crate::config::{
    canonicalize_mapped_cidrs, normalize_cert_fingerprint, parse_host_port, validate_cgroup_name,
    validate_fwmark, validate_iface_name, validate_routing_table, VpnProvider,
};
use crate::ipc::{
    attach_pid_checked, attach_scope_checked, detach_pid_checked, join_cgroup_checked,
    ConnectionPhase, DaemonMetrics, IpcRequest, IpcResponse, PeerCred,
};
use crate::net::cgroup::{collect_process_tree, list_procs, pid_tgid};
use crate::net::cleanup_stale_network;
use crate::net::routing::{inspect_table_routes, is_tun_interface, TableRouteOwnership};
use crate::providers::tls::TlsVerifyMode;
use crate::secret::SecretString;
use crate::service::session::{run_managed_session, ManagedSessionConfig, SessionSecrets};
use crate::service::{is_cgroup_isolation_active, ActiveSession, ServiceManager};

fn request_blocked_during_shutdown(req: &IpcRequest) -> bool {
    !matches!(
        req,
        IpcRequest::Ping | IpcRequest::DaemonState | IpcRequest::Status | IpcRequest::ListProcs | IpcRequest::Shutdown
    )
}

pub(crate) async fn dispatch_service_request(
    req: IpcRequest,
    cred: PeerCred,
    mgr: &Arc<ServiceManager>,
) -> IpcResponse {
    if mgr.is_shutting_down() && request_blocked_during_shutdown(&req) {
        return IpcResponse::Error {
            message: "daemon is shutting down".to_string(),
        };
    }

    let mut req = req;
    match &mut req {
        IpcRequest::Ping => IpcResponse::Pong { persistent: true },
        IpcRequest::DaemonState => IpcResponse::DaemonState(mgr.snapshot().await),
        IpcRequest::Connect {
            profile_name,
            profile,
            password,
            otp,
            cookie,
            wg_private_key,
            wg_preshared_key,
            auto_reconnect,
        } => {
            let profile_name = std::mem::take(profile_name);
            let mut profile = (**profile).clone();
            let auto_reconnect = *auto_reconnect;
            let raw_password = password.take();
            let raw_otp = otp.take();
            let raw_cookie = cookie.take();
            let raw_wg_priv = wg_private_key.take();
            let raw_wg_psk = wg_preshared_key.take();

            if let Err(e) = profile.validate() {
                return IpcResponse::Error {
                    message: format!("{e:#}"),
                };
            }
            if let Err(e) = canonicalize_mapped_cidrs(&profile.mapped_cidrs) {
                return IpcResponse::Error {
                    message: format!("{e:#}"),
                };
            }
            let raw_host = match profile
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(h) => h.to_string(),
                None => {
                    return IpcResponse::Error {
                        message: "VPN gateway host / endpoint is required".to_string(),
                    };
                }
            };
            let (host, port) = match parse_host_port(&raw_host, profile.port) {
                Ok(hp) => hp,
                Err(e) => {
                    return IpcResponse::Error {
                        message: format!("{e:#}"),
                    };
                }
            };
            let tls_mode = if profile.insecure {
                TlsVerifyMode::Insecure
            } else if let Some(ref fp_str) = profile.trusted_cert {
                match normalize_cert_fingerprint(fp_str) {
                    Ok(fp) => TlsVerifyMode::PinnedSha256(fp),
                    Err(e) => {
                        return IpcResponse::Error {
                            message: format!("{e:#}"),
                        };
                    }
                }
            } else {
                TlsVerifyMode::SystemRoots
            };

            let pre_cookie = raw_cookie
                .filter(|c| !c.trim().is_empty())
                .map(SecretString::from);
            let username = profile.username.clone().unwrap_or_default();
            let pw = SecretString::from(
                raw_password
                    .or_else(|| profile.password.take())
                    .unwrap_or_default(),
            );
            let wg_priv = raw_wg_priv
                .or_else(|| profile.wireguard.private_key.take())
                .filter(|k| !k.trim().is_empty())
                .map(SecretString::from);
            let wg_psk = raw_wg_psk
                .or_else(|| profile.wireguard.preshared_key.take())
                .filter(|k| !k.trim().is_empty())
                .map(SecretString::from);
            let initial_otp = raw_otp.map(Zeroizing::new);

            if profile.provider == VpnProvider::WireGuard {
                if wg_priv.is_none() {
                    return IpcResponse::Error {
                        message: "WireGuard private key is required to connect".to_string(),
                    };
                }
                if profile
                    .wireguard
                    .peer_public_key
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return IpcResponse::Error {
                        message: "WireGuard peer public key is required".to_string(),
                    };
                }
                if profile
                    .wireguard
                    .address
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return IpcResponse::Error {
                        message: "WireGuard interface IPv4 address is required".to_string(),
                    };
                }
            } else if pre_cookie.is_none()
                && (username.trim().is_empty() || pw.expose_secret().is_empty())
            {
                return IpcResponse::Error {
                    message: "Username and password are required to connect".to_string(),
                };
            }

            let _lc = mgr.lifecycle_lock.lock().await;
            if mgr.is_shutting_down() {
                return IpcResponse::Error {
                    message: "daemon is shutting down".to_string(),
                };
            }
            mgr.stop_active_session().await;

            let (disc_tx, disc_rx) = watch::channel(false);
            let reconnect_now = Arc::new(Notify::new());
            let metrics = Arc::new(DaemonMetrics::default());

            let mut guard = mgr.state.lock().await;
            let session_id = guard.next_session_id;
            guard.next_session_id = guard.next_session_id.wrapping_add(1);
            guard.reconnect_count = 0;
            guard.phase = ConnectionPhase::Connecting {
                profile_name: profile_name.clone(),
                gateway: format!("{host}:{port}"),
            };

            let active_cgroup = profile.cgroup.clone();
            let mgr_c = Arc::clone(mgr);
            let task = tokio::spawn(run_managed_session(
                mgr_c,
                session_id,
                ManagedSessionConfig {
                    profile_name,
                    profile,
                    host,
                    port,
                    tls_mode,
                    username,
                    secrets: SessionSecrets {
                        password: pw,
                        last_cookie: pre_cookie,
                        wg_private_key: wg_priv,
                        wg_preshared_key: wg_psk,
                    },
                    initial_otp,
                    auto_reconnect,
                    metrics: Arc::clone(&metrics),
                    disconnect_rx: disc_rx,
                    reconnect_now: Arc::clone(&reconnect_now),
                },
            ));

            // NOTE: managed_cgroups/managed_ifaces/managed_tables/managed_fwmarks are registered
            // only in `run_managed_session` once the profile opens a real TUN device.
            guard.active_session = Some(ActiveSession {
                session_id,
                reconnect_at: None,
                cgroup: active_cgroup,
                cgroup_ino: None,
                auto_reconnect,
                metrics,
                session_task: Some(task),
                disconnect_tx: disc_tx,
                reconnect_now,
                pending_otp: None,
            });
            IpcResponse::Ok
        }
        IpcRequest::SubmitOtp { code } => {
            let otp_code = std::mem::take(code);
            let tx = mgr
                .state
                .lock()
                .await
                .active_session
                .as_mut()
                .and_then(|s| s.pending_otp.take());
            match tx {
                Some(sender) => {
                    let _ = sender.send(Some(SecretString::from(otp_code)));
                    IpcResponse::Ok
                }
                None => {
                    let mut scrubbed = otp_code;
                    zeroize::Zeroize::zeroize(&mut scrubbed);
                    IpcResponse::Error {
                        message: "no 2FA challenge is currently awaiting input".to_string(),
                    }
                }
            }
        }
        IpcRequest::CancelAuth => {
            let _lc = mgr.lifecycle_lock.lock().await;
            mgr.stop_active_session().await;
            mgr.set_phase(ConnectionPhase::Idle).await;
            IpcResponse::Ok
        }
        IpcRequest::ReconnectNow => {
            let notify = {
                let guard = mgr.state.lock().await;
                if matches!(guard.phase, ConnectionPhase::Reconnecting { .. }) {
                    guard
                        .active_session
                        .as_ref()
                        .map(|s| Arc::clone(&s.reconnect_now))
                } else {
                    None
                }
            };
            if let Some(n) = notify {
                n.notify_one();
                IpcResponse::Ok
            } else {
                IpcResponse::Error {
                    message: "VPN is not currently reconnecting".to_string(),
                }
            }
        }
        IpcRequest::Disconnect => {
            let _lc = mgr.lifecycle_lock.lock().await;
            mgr.stop_active_session().await;
            mgr.set_phase(ConnectionPhase::Idle).await;
            IpcResponse::Ok
        }
        IpcRequest::Cleanup {
            iface,
            cgroup,
            table,
            fwmark,
        } => {
            let iface = iface.clone();
            let cgroup = cgroup.clone();
            let table = *table;
            let fwmark = *fwmark;

            if let Err(e) = validate_iface_name(&iface)
                .and_then(|()| validate_cgroup_name(&cgroup))
                .and_then(|()| validate_routing_table(table))
                .and_then(|()| validate_fwmark(fwmark))
            {
                return IpcResponse::Error {
                    message: format!("{e:#}"),
                };
            }

            let _lc = mgr.lifecycle_lock.lock().await;
            if mgr.is_shutting_down() {
                return IpcResponse::Error {
                    message: "daemon is shutting down".to_string(),
                };
            }

            let (phase, cgroup_managed, iface_managed, table_managed, fwmark_managed) = {
                let guard = mgr.state.lock().await;
                (
                    guard.phase.clone(),
                    guard.managed_cgroups.contains(&cgroup),
                    guard.managed_ifaces.contains(&iface),
                    guard.managed_tables.contains(&table),
                    guard.managed_fwmarks.contains(&fwmark),
                )
            };
            if !matches!(
                phase,
                ConnectionPhase::Idle
                    | ConnectionPhase::Error { .. }
                    | ConnectionPhase::CertUntrusted { .. }
            ) {
                return IpcResponse::Error {
                    message: "disconnect the active VPN session before running cleanup".to_string(),
                };
            }

            if cred.uid != 0 {
                if !cgroup_managed {
                    return IpcResponse::Error {
                        message: format!(
                            "permission denied: cgroup '{cgroup}' is not managed by rusty-vpnclient"
                        ),
                    };
                }
                if !iface_managed {
                    return IpcResponse::Error {
                        message: format!(
                            "permission denied: interface '{iface}' is not managed by rusty-vpnclient"
                        ),
                    };
                }
                if !table_managed {
                    return IpcResponse::Error {
                        message: format!(
                            "permission denied: routing table {table} is not managed by rusty-vpnclient"
                        ),
                    };
                }
                if !fwmark_managed {
                    return IpcResponse::Error {
                        message: format!(
                            "permission denied: fwmark 0x{fwmark:x} is not managed by rusty-vpnclient"
                        ),
                    };
                }
                let iface_check = iface.clone();
                let table_check = table;
                let check_res = tokio::task::spawn_blocking(move || {
                    if Path::new(&format!("/sys/class/net/{iface_check}")).exists()
                        && !is_tun_interface(&iface_check)
                    {
                        return Err(format!(
                            "permission denied: interface '{iface_check}' is not a managed TUN interface"
                        ));
                    }
                    if let TableRouteOwnership::ForeignDevice(other) =
                        inspect_table_routes(table_check, &iface_check)
                    {
                        return Err(format!(
                            "permission denied: routing table {table_check} contains routes for '{other}'"
                        ));
                    }
                    Ok(())
                })
                .await;
                match check_res {
                    Ok(Ok(())) => {}
                    Ok(Err(message)) => return IpcResponse::Error { message },
                    Err(e) => {
                        return IpcResponse::Error {
                            message: format!("cleanup validation task failed: {e}"),
                        };
                    }
                }
            }

            let allowed_uid = mgr.allowed_uid;
            let iface_c = iface.clone();
            let cgroup_c = cgroup.clone();
            let cleanup_res = tokio::task::spawn_blocking(move || {
                cleanup_stale_network(&iface_c, &cgroup_c, table, fwmark, allowed_uid)
            })
            .await;

            match cleanup_res {
                Ok(Ok(())) => {
                    mgr.clear_tracked_cgroup(&cgroup).await;
                    mgr.set_phase(ConnectionPhase::Idle).await;
                    IpcResponse::Ok
                }
                Ok(Err(e)) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
                Err(e) => IpcResponse::Error {
                    message: format!("cleanup task failed: {e}"),
                },
            }
        }
        IpcRequest::JoinCgroup => {
            let Some((cgroup, expected_ino)) = mgr.active_cgroup_if_isolated().await else {
                return IpcResponse::Error {
                    message: "VPN is not connected; connect a VPN profile before isolating apps"
                        .to_string(),
                };
            };
            let allow = mgr.allow_cgroup_ops;
            let cg = cgroup.clone();
            let resp = tokio::task::spawn_blocking(move || {
                join_cgroup_checked(&cg, expected_ino, cred, allow)
            })
            .await
            .unwrap_or_else(|e| IpcResponse::Error {
                message: format!("join cgroup task failed: {e}"),
            });
            if matches!(resp, IpcResponse::Ok) {
                mgr.snapshot_and_remember_cgroup(&cgroup).await;
            }
            resp
        }
        IpcRequest::Attach { pid, tree } => {
            let pid = *pid;
            let tree = *tree;
            let Some((cgroup, expected_ino)) = mgr.active_cgroup_if_isolated().await else {
                return IpcResponse::Error {
                    message:
                        "VPN is not connected; connect a VPN profile before attaching processes"
                            .to_string(),
                };
            };
            let allow = mgr.allow_cgroup_ops;
            let cg = cgroup.clone();
            let resp = tokio::task::spawn_blocking(move || {
                attach_pid_checked(&cg, expected_ino, cred, pid, tree, allow)
            })
            .await
            .unwrap_or_else(|e| IpcResponse::Error {
                message: format!("attach task failed: {e}"),
            });
            if matches!(resp, IpcResponse::Ok) {
                mgr.snapshot_and_remember_cgroup(&cgroup).await;
            }
            resp
        }
        IpcRequest::AttachScope { scope_cgroup } => {
            let scope_cgroup = scope_cgroup.clone();
            let Some((cgroup, expected_ino)) = mgr.active_cgroup_if_isolated().await else {
                return IpcResponse::Error {
                    message:
                        "VPN is not connected; connect a VPN profile before attaching app scopes"
                            .to_string(),
                };
            };
            let allow = mgr.allow_cgroup_ops;
            let cg = cgroup.clone();
            let resp = tokio::task::spawn_blocking(move || {
                attach_scope_checked(&cg, expected_ino, cred, &scope_cgroup, allow)
            })
            .await
            .unwrap_or_else(|e| IpcResponse::Error {
                message: format!("attach scope task failed: {e}"),
            });
            if matches!(resp, IpcResponse::Ok) {
                mgr.snapshot_and_remember_cgroup(&cgroup).await;
            }
            resp
        }
        IpcRequest::Detach {
            pid,
            tree,
            target_cgroup,
        } => {
            let pid = *pid;
            let tree = *tree;
            let target_cgroup = target_cgroup.clone();
            let (cgroup, active) = {
                let guard = mgr.state.lock().await;
                let cg = guard.current_cgroup();
                let active = is_cgroup_isolation_active(&guard.phase);
                (cg, active)
            };
            let fallback = mgr.fallback_cgroup.clone();
            let allowed_uid = mgr.allowed_uid;
            let allow = mgr.allow_cgroup_ops;
            let cg = cgroup.clone();
            let res = tokio::task::spawn_blocking(move || {
                let detached_pids = if tree {
                    collect_process_tree(pid)
                } else {
                    vec![pid_tgid(pid).unwrap_or(pid)]
                };
                let resp = detach_pid_checked(
                    &cg,
                    cred,
                    pid,
                    tree,
                    &target_cgroup,
                    fallback.as_deref(),
                    allowed_uid,
                    allow,
                );
                (resp, detached_pids)
            })
            .await;

            match res {
                Ok((resp, detached_pids)) => {
                    if matches!(resp, IpcResponse::Ok) {
                        if active {
                            mgr.snapshot_and_remember_cgroup(&cgroup).await;
                        } else {
                            mgr.untrack_pids(&cgroup, &detached_pids).await;
                        }
                    }
                    resp
                }
                Err(e) => IpcResponse::Error {
                    message: format!("detach task failed: {e}"),
                },
            }
        }
        IpcRequest::Status => match mgr.status_info().await {
            Ok(s) => IpcResponse::Status(s),
            Err(other) => IpcResponse::Error {
                message: format!("VPN is not connected (current state: {other:?})"),
            },
        },
        IpcRequest::ListProcs => {
            if !mgr.allow_cgroup_ops {
                return IpcResponse::Procs { procs: Vec::new() };
            }
            let Some((cgroup, _)) = mgr.active_cgroup_if_isolated().await else {
                return IpcResponse::Procs { procs: Vec::new() };
            };
            tokio::task::spawn_blocking(move || match list_procs(&cgroup) {
                Ok(procs) => IpcResponse::Procs { procs },
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            })
            .await
            .unwrap_or_else(|e| IpcResponse::Error {
                message: format!("list_procs task failed: {e}"),
            })
        }
        IpcRequest::Shutdown => {
            mgr.shutting_down.store(true, Ordering::Release);
            let _ = mgr.daemon_shutdown_tx.send(true);
            IpcResponse::Ok
        }
    }
}
