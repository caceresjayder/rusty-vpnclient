use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

use crate::ipc::cgroup_auth::{
    attach_pid_checked, attach_scope_checked, detach_pid_checked, join_cgroup_checked,
};
use crate::ipc::protocol::{
    ConnectionPhase, DaemonStateSnapshot, IpcRequest, IpcResponse, IpcServerContext, PeerCred,
    StatusInfo, IPC_UNAUTH_WRITE_TIMEOUT, MAX_CONCURRENT_IPC_CLIENTS,
};
use crate::ipc::transport::{
    get_peer_cred, read_ipc_request_line, write_ipc_response, write_ipc_response_with_timeout,
};
use crate::net::cgroup::{list_pids, list_procs};

/// Shared Unix-socket accept loop used by both foreground and persistent daemons.
/// Enforces `SO_PEERCRED`, caps concurrency via a semaphore, fast-drops unauthorized peers,
/// reads bounded zeroized request lines, and drains in-flight client tasks on shutdown.
/// Lifecycle handlers (`Connect`/`Disconnect`/`CancelAuth`) run in tracked tasks decoupled
/// from the 3s socket-client abort so session teardown is never orphaned.
pub async fn run_unix_ipc_loop<F, Fut>(
    listener: UnixListener,
    allowed_uid: u32,
    mut shutdown_rx: watch::Receiver<bool>,
    label: &'static str,
    handler: F,
) where
    F: Fn(IpcRequest, PeerCred) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send + 'static,
{
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
    let handler = Arc::new(handler);
    let lifecycle_tasks: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let mut clients: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            debug!("{label} IPC client limit reached ({MAX_CONCURRENT_IPC_CLIENTS}); dropping connection");
                            drop(stream);
                            continue;
                        };
                        let handler_c = Arc::clone(&handler);
                        let lifecycle_c = Arc::clone(&lifecycle_tasks);
                        clients.spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_unix_client(stream, allowed_uid, handler_c, lifecycle_c).await {
                                debug!("{label} IPC client closed: {e:#}");
                            }
                        });
                    }
                    Err(e) => {
                        warn!("{label} IPC accept error: {e}");
                    }
                }
            }
        }
    }

    if !clients.is_empty() {
        let drain = tokio::time::timeout(Duration::from_secs(3), async {
            while clients.join_next().await.is_some() {}
        })
        .await;
        if drain.is_err() {
            warn!(
                "{label} IPC shutdown timed out waiting for {} client task(s); aborting remaining",
                clients.len()
            );
            clients.abort_all();
            while clients.join_next().await.is_some() {}
        }
    }

    // Finish draining decoupled lifecycle handlers outside the 3s socket client abort window.
    let pending: Vec<JoinHandle<()>> = {
        let mut guard = lifecycle_tasks.lock().unwrap_or_else(|e| e.into_inner());
        guard.drain(..).filter(|h| !h.is_finished()).collect()
    };
    if !pending.is_empty() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        for handle in pending {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() || tokio::time::timeout(rem, handle).await.is_err() {
                warn!("{label} IPC lifecycle task did not complete within 12s during shutdown");
                break;
            }
        }
    }
}

async fn handle_unix_client<F, Fut>(
    stream: UnixStream,
    allowed_uid: u32,
    handler: Arc<F>,
    lifecycle_tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
) -> Result<()>
where
    F: Fn(IpcRequest, PeerCred) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send + 'static,
{
    let cred = get_peer_cred(&stream)?;
    let (read_half, mut write_half) = stream.into_split();

    if cred.uid != allowed_uid && cred.uid != 0 {
        let resp = IpcResponse::Error {
            message: format!(
                "permission denied: UID {} is not authorized (allowed UID: {allowed_uid} or 0)",
                cred.uid
            ),
        };
        // Fast-drop stalled unauthorized peers so they cannot hold semaphore permits for 5s.
        let _ =
            write_ipc_response_with_timeout(&mut write_half, &resp, IPC_UNAUTH_WRITE_TIMEOUT).await;
        return Ok(());
    }

    let line = match read_ipc_request_line(read_half).await {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(e) => {
            let resp = IpcResponse::Error {
                message: format!("{e:#}"),
            };
            let _ = write_ipc_response(&mut write_half, &resp).await;
            return Ok(());
        }
    };

    let resp = match serde_json::from_str::<IpcRequest>(&line) {
        Ok(req) => {
            drop(line);
            let is_lifecycle = matches!(
                req,
                IpcRequest::Connect { .. } | IpcRequest::Disconnect | IpcRequest::CancelAuth
            );
            if is_lifecycle {
                let (tx, rx) = oneshot::channel();
                let fut = handler(req, cred);
                let handle = tokio::spawn(async move {
                    let r = fut.await;
                    let _ = tx.send(r);
                });
                {
                    let mut guard = lifecycle_tasks.lock().unwrap_or_else(|e| e.into_inner());
                    guard.retain(|h| !h.is_finished());
                    guard.push(handle);
                }
                rx.await.unwrap_or_else(|_| IpcResponse::Error {
                    message: "IPC lifecycle handler failed".to_string(),
                })
            } else {
                handler(req, cred).await
            }
        }
        Err(e) => {
            drop(line);
            IpcResponse::Error {
                message: format!("invalid IPC request: {e}"),
            }
        }
    };

    write_ipc_response(&mut write_half, &resp).await
}

pub async fn run_ipc_server(
    listener: UnixListener,
    ctx: IpcServerContext,
    shutdown_rx: watch::Receiver<bool>,
) {
    let allowed_uid = ctx.allowed_uid;
    run_unix_ipc_loop(
        listener,
        allowed_uid,
        shutdown_rx,
        "IPC",
        move |req, cred| {
            let ctx_c = ctx.clone();
            async move { dispatch_foreground_request(req, cred, ctx_c).await }
        },
    )
    .await;
}

async fn dispatch_foreground_request(
    req: IpcRequest,
    cred: PeerCred,
    ctx: IpcServerContext,
) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Pong { persistent: false },
        IpcRequest::Disconnect | IpcRequest::Shutdown => {
            let _ = ctx.shutdown_tx.send(true);
            IpcResponse::Ok
        }
        IpcRequest::Connect { .. }
        | IpcRequest::SubmitOtp { .. }
        | IpcRequest::CancelAuth
        | IpcRequest::ReconnectNow
        | IpcRequest::Cleanup { .. } => IpcResponse::Error {
            message: "foreground daemon does not support persistent control commands".to_string(),
        },
        other => tokio::task::spawn_blocking(move || dispatch_blocking(other, cred, &ctx))
            .await
            .unwrap_or_else(|e| IpcResponse::Error {
                message: format!("IPC worker failed: {e}"),
            }),
    }
}

fn dispatch_blocking(req: IpcRequest, cred: PeerCred, ctx: &IpcServerContext) -> IpcResponse {
    match req {
        IpcRequest::DaemonState => {
            let status = build_foreground_status(ctx);
            let procs = if ctx.allow_cgroup_ops {
                list_procs(&ctx.cgroup).unwrap_or_default()
            } else {
                Vec::new()
            };
            IpcResponse::DaemonState(DaemonStateSnapshot {
                persistent: false,
                phase: ConnectionPhase::Connected(status),
                auto_reconnect: false,
                reconnect_count: 0,
                procs,
                recent_logs: Vec::new(),
            })
        }
        IpcRequest::JoinCgroup => {
            join_cgroup_checked(&ctx.cgroup, ctx.cgroup_ino, cred, ctx.allow_cgroup_ops)
        }
        IpcRequest::Attach { pid, tree } => attach_pid_checked(
            &ctx.cgroup,
            ctx.cgroup_ino,
            cred,
            pid,
            tree,
            ctx.allow_cgroup_ops,
        ),
        IpcRequest::AttachScope { ref scope_cgroup } => attach_scope_checked(
            &ctx.cgroup,
            ctx.cgroup_ino,
            cred,
            scope_cgroup,
            ctx.allow_cgroup_ops,
        ),
        IpcRequest::Detach {
            pid,
            tree,
            ref target_cgroup,
        } => detach_pid_checked(
            &ctx.cgroup,
            ctx.cgroup_ino,
            cred,
            pid,
            tree,
            target_cgroup,
            ctx.fallback_cgroup.as_deref(),
            ctx.allowed_uid,
            ctx.allow_cgroup_ops,
        ),
        IpcRequest::Status => IpcResponse::Status(build_foreground_status(ctx)),
        IpcRequest::ListProcs => {
            if !ctx.allow_cgroup_ops {
                return IpcResponse::Procs { procs: Vec::new() };
            }
            match list_procs(&ctx.cgroup) {
                Ok(procs) => IpcResponse::Procs { procs },
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        _ => unreachable!(),
    }
}

fn build_foreground_status(ctx: &IpcServerContext) -> StatusInfo {
    let proc_count = if ctx.allow_cgroup_ops {
        list_pids(&ctx.cgroup).map(|v| v.len()).unwrap_or(0)
    } else {
        0
    };
    StatusInfo {
        profile_name: ctx.profile_name.clone(),
        provider: ctx.provider.clone(),
        gateway: ctx.gateway.clone(),
        iface: ctx.iface.clone(),
        local_ip: ctx.local_ip.clone(),
        peer_ip: ctx.peer_ip.clone(),
        mtu: ctx.mtu,
        dns_servers: ctx.dns_servers.clone(),
        dns_port: ctx.dns_port,
        cgroup: ctx.cgroup.clone(),
        mode: ctx.mode.clone(),
        route_all_host: ctx.route_all_host,
        mapped_cidrs: ctx.mapped_cidrs.clone(),
        dns_capture: ctx.dns_capture.clone(),
        split_tunnel: ctx.split_tunnel,
        allow_ipv6: ctx.allow_ipv6,
        uptime_secs: ctx.metrics.started_at.elapsed().as_secs(),
        tx_bytes: ctx.metrics.tx_bytes.load(Ordering::Relaxed),
        rx_bytes: ctx.metrics.rx_bytes.load(Ordering::Relaxed),
        tx_packets: ctx.metrics.tx_packets.load(Ordering::Relaxed),
        rx_packets: ctx.metrics.rx_packets.load(Ordering::Relaxed),
        proc_count,
    }
}
