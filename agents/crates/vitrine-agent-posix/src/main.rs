//! Unified POSIX Native Agent (Linux desktop/headless & macOS Universal).
//!
//! Features:
//! - CLI flags: `--version`, `--headless`, `--config <path>`, `--install-dir <path>`, `--self-test`
//! - Protocol v3 over `rustls` WSS + SPKI SHA-256 pinning + HTTP fallback
//! - Exponential backoff reconnects, `SeenTasksCache`, SIGINT/SIGTERM handling
//! - Ed25519 OTA watchdog + clean `exec` restart on verified swap
//! - Desktop media subsystem gated behind `#[cfg(feature = "desktop")]`

#[cfg(feature = "desktop")]
mod media;
mod pty;
mod tasks;
mod telemetry;

use std::collections::{HashSet, VecDeque};
use std::env;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};
use vitrine_core::config::{
    load_config_from_file, load_identity_from_file, AgentIdentity, CompanionConfig,
};
use vitrine_core::ota::{OtaStartupOutcome, OtaStateMachine, DEFAULT_MAX_STARTUP_ATTEMPTS};
use vitrine_core::protocol::{
    AgentToServerMessage, CheckinAck, HelloMessage, PingPongMessage, ServerToAgentMessage,
    TelemetryEnvelope, PROTOCOL_VERSION,
};
use vitrine_core::transport::{
    BackoffPolicy, HttpFallbackClient, TlsPolicy, WssClient, WssInbound,
};

use crate::pty::PtyManager;
use crate::tasks::{
    execute_task, handle_fs_list, handle_fs_op, handle_rpc_exec, TaskContext, VftWorker,
};
use crate::telemetry::{
    collect_checkin_payload, HostInfoCache, TelemetrySampler, AGENT_VERSION,
};

#[derive(Debug, Clone)]
struct CliArgs {
    show_version: bool,
    headless: bool,
    self_test: bool,
    config_path: Option<PathBuf>,
    install_dir: Option<PathBuf>,
}

fn parse_args() -> CliArgs {
    let mut args = CliArgs {
        show_version: false,
        headless: !cfg!(feature = "desktop"),
        self_test: false,
        config_path: None,
        install_dir: None,
    };
    let mut iter = env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--version" | "-v" => args.show_version = true,
            "--headless" => args.headless = true,
            "--self-test" => args.self_test = true,
            "--config" => {
                if let Some(p) = iter.next() {
                    args.config_path = Some(PathBuf::from(p));
                }
            }
            "--install-dir" => {
                if let Some(p) = iter.next() {
                    args.install_dir = Some(PathBuf::from(p));
                }
            }
            _ => {
                if let Some(p) = arg.strip_prefix("--config=") {
                    args.config_path = Some(PathBuf::from(p));
                } else if let Some(p) = arg.strip_prefix("--install-dir=") {
                    args.install_dir = Some(PathBuf::from(p));
                }
            }
        }
    }
    args
}

struct SeenTasksCache {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl SeenTasksCache {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    fn seen_or_add(&mut self, id: &str) -> bool {
        if id.is_empty() {
            return false;
        }
        if self.set.contains(id) {
            return true;
        }
        self.order.push_back(id.to_string());
        self.set.insert(id.to_string());
        if self.order.len() > 128 {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        false
    }
}

fn resolve_base_dir(cli: &CliArgs, current_exe: &Path) -> PathBuf {
    if let Some(dir) = &cli.install_dir {
        return dir.clone();
    }
    if let Some(cfg) = &cli.config_path {
        if let Some(parent) = cfg.parent() {
            if !parent.as_os_str().is_empty() {
                return parent.to_path_buf();
            }
        }
    }
    current_exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn build_tls_policy(cfg: &CompanionConfig) -> Result<TlsPolicy, String> {
    let custom_ca_pem = if let Some(pem) = &cfg.custom_ca_pem {
        Some(pem.as_bytes().to_vec())
    } else if let Some(path) = &cfg.custom_ca_path {
        if path.trim().is_empty() {
            None
        } else {
            Some(
                fs::read(path)
                    .map_err(|e| format!("failed to read custom CA file '{path}': {e}"))?,
            )
        }
    } else {
        None
    };

    TlsPolicy {
        allow_self_signed: cfg.allow_self_signed_tls,
        custom_ca_pem,
        pinned_spki_sha256: Vec::new(),
    }
    .with_pin_strings(&cfg.pinned_spki_sha256)
    .map_err(|e| format!("invalid TLS SPKI pin configuration: {e}"))
}

fn build_capabilities(headless: bool) -> Vec<String> {
    let mut caps = vec![
        "vft1".to_string(),
        "pty".to_string(),
        "rpc_exec".to_string(),
        "fs_list".to_string(),
        "fs_op".to_string(),
        "ota_ed25519".to_string(),
        "wol_relay".to_string(),
        "jit_sudoers".to_string(),
    ];
    if !headless && cfg!(feature = "desktop") {
        caps.push("desktop_media".to_string());
        caps.push("ghost_desktop".to_string());
        caps.push("jpeg".to_string());
    }
    caps
}

fn run_self_test(headless: bool) -> i32 {
    let host = HostInfoCache::gather(headless);
    let mut sampler = TelemetrySampler::new();
    let payload = collect_checkin_payload(
        "self-test-device",
        &host,
        &mut sampler,
        false,
        &[],
        &[],
        None,
        None,
    );
    match serde_json::to_string_pretty(&payload) {
        Ok(json) => {
            println!(
                "vitrine-agent-posix {} ({}) protocol=v{} self-test OK",
                AGENT_VERSION, host.agent_variant, PROTOCOL_VERSION
            );
            println!("{json}");
            0
        }
        Err(e) => {
            eprintln!("self-test serialization failed: {e}");
            1
        }
    }
}

fn perform_clean_exec_restart(current_exe: &Path) {
    let args: Vec<String> = env::args().skip(1).collect();
    let err = std::process::Command::new(current_exe)
        .args(&args)
        .exec();
    warn!("exec restart failed: {err}");
}

#[tokio::main]
async fn main() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let cli = parse_args();
    if cli.show_version {
        let variant = if cli.headless { "headless" } else { "desktop" };
        println!("vitrine-agent-posix {AGENT_VERSION} ({variant}, protocol v{PROTOCOL_VERSION})");
        return;
    }
    if cli.self_test {
        std::process::exit(run_self_test(cli.headless));
    }

    let current_exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("vitrine-agent-posix"));
    let base_dir = resolve_base_dir(&cli, &current_exe);
    let cfg_path = cli
        .config_path
        .clone()
        .unwrap_or_else(|| base_dir.join("companion-config.json"));
    let id_path = base_dir.join("agent-identity.json");
    let tray_dir = base_dir.join("tray");

    // OTA startup watchdog check
    let ota = OtaStateMachine::new(&current_exe, &base_dir, None);
    let mut ota_status: Option<String> = None;
    let mut ota_rollback_reason: Option<String> = None;
    match ota.on_startup_watchdog(DEFAULT_MAX_STARTUP_ATTEMPTS) {
        Ok(OtaStartupOutcome::RolledBack(rep)) => {
            warn!("OTA watchdog rolled back: {}", rep.reason);
            ota_status = Some(rep.status);
            ota_rollback_reason = Some(rep.reason);
        }
        Ok(OtaStartupOutcome::WatchdogActive(st)) => {
            info!(
                "OTA watchdog active for {} (attempt {})",
                st.target_version, st.attempts
            );
        }
        Ok(OtaStartupOutcome::Idle) => {
            if let Some(rep) = ota.read_rollback_report() {
                ota_status = Some(rep.status);
                ota_rollback_reason = Some(rep.reason);
            }
        }
        Err(e) => warn!("OTA watchdog check error: {e}"),
    }

    let mut cfg = load_config_from_file(&cfg_path).unwrap_or_default();
    let identity: AgentIdentity = match load_identity_from_file(&id_path) {
        Ok(id) => id,
        Err(e) => {
            warn!("failed to load identity from {}: {e}", id_path.display());
            std::process::exit(2);
        }
    };

    let server_url = match cfg
        .validated_server_url()
        .or_else(|_| identity.validated_server_url())
    {
        Ok(u) => u,
        Err(e) => {
            warn!("invalid or missing server URL: {e}");
            std::process::exit(2);
        }
    };

    let effective_headless = cli.headless || cfg.headless || !cfg!(feature = "desktop");
    let host = HostInfoCache::gather(effective_headless);
    let mut sampler = TelemetrySampler::new();
    let tls_policy = match build_tls_policy(&cfg) {
        Ok(p) => p,
        Err(e) => {
            warn!("TLS policy error (failing closed): {e}");
            std::process::exit(2);
        }
    };
    let backoff_policy = BackoffPolicy::default();

    let http = match HttpFallbackClient::new(
        server_url.clone(),
        &identity.device_id,
        &identity.agent_token,
        &tls_policy,
        backoff_policy,
        Duration::from_secs(20),
    ) {
        Ok(c) => c,
        Err(e) => {
            warn!("HTTP client init failed: {e}");
            std::process::exit(2);
        }
    };

    let wss_client = match WssClient::new(
        server_url.clone(),
        &identity.device_id,
        &identity.agent_token,
        Some(host.agent_variant.clone()),
        &tls_policy,
        backoff_policy,
    ) {
        Ok(c) => c,
        Err(e) => {
            warn!("WSS client init failed: {e}");
            std::process::exit(2);
        }
    };

    let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<AgentToServerMessage>();
    let (outbound_bin_tx, mut outbound_bin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let pinned_update_key = Arc::new(RwLock::new(cfg.update_signing_public_key.clone()));
    let wss_connected = Arc::new(AtomicBool::new(false));

    let task_ctx = TaskContext {
        base_dir: base_dir.clone(),
        tray_dir,
        service_slug: if cfg.service_name.is_empty() {
            "vitrine-agent".to_string()
        } else {
            cfg.service_name.clone()
        },
        device_id: identity.device_id.clone(),
        current_exe: current_exe.clone(),
        headless: effective_headless,
        allow_downgrade: false,
        pinned_update_key: Arc::clone(&pinned_update_key),
        http: http.clone(),
        outbound_tx: outbound_tx.clone(),
        wss_connected: Arc::clone(&wss_connected),
        tray_seq: Arc::new(AtomicU64::new(0)),
        vft_root: PathBuf::from("/"),
    };
    let _ = task_ctx.ensure_tray_ipc_dirs();

    #[cfg(feature = "desktop")]
    let mut media_mgr = if !effective_headless {
        media::maybe_bootstrap_linux_ffmpeg_async(base_dir.clone());
        Some(media::MediaManager::new(
            base_dir.clone(),
            outbound_tx.clone(),
        ))
    } else {
        None
    };

    let mut pty_mgr = PtyManager::new(outbound_tx.clone());
    let mut vft_worker = VftWorker::new(task_ctx.vft_root.clone());
    let mut seen_tasks = SeenTasksCache::new();
    let mut backoff = wss_client.backoff();
    let mut restart_requested = false;
    let mut keep_running = true;

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("register SIGTERM handler");
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .expect("register SIGINT handler");

    let telemetry_interval = Duration::from_secs(cfg.clamped_telemetry_interval_sec());
    let inventory_interval_sec = cfg.clamped_inventory_interval_sec();
    let mut tray_poll_timer = tokio::time::interval(Duration::from_millis(500));

    info!(
        "vitrine-agent-posix {} started (device={}, variant={}, headless={})",
        AGENT_VERSION, identity.device_id, host.agent_variant, effective_headless
    );

    'outer: while keep_running && !restart_requested {
        #[cfg(feature = "desktop")]
        let (video_encoders, video_decoders) = match &media_mgr {
            Some(m) => (m.video_encoders().to_vec(), m.video_decoders().to_vec()),
            None => (Vec::new(), Vec::new()),
        };
        #[cfg(not(feature = "desktop"))]
        let (video_encoders, video_decoders) = (Vec::new(), Vec::new());

        match wss_client.connect_once().await {
            Ok(mut conn) => {
                backoff.reset();
                wss_connected.store(true, Ordering::Release);
                info!("WSS connected");

                let hello = AgentToServerMessage::Hello(HelloMessage {
                    variant: Some(host.agent_variant.clone()),
                    agent_variant: Some(host.agent_variant.clone()),
                    os_type: Some(host.os_type.clone()),
                    version: Some(AGENT_VERSION.to_string()),
                    tray_version: None,
                    protocol_version: PROTOCOL_VERSION,
                    cpu_cores: Some(host.cpu_cores),
                    capabilities: build_capabilities(effective_headless),
                    video_encoders: video_encoders.clone(),
                    video_decoders: video_decoders.clone(),
                });
                let _ = conn.send_json(&hello).await;

                // Send initial check-in / deep inventory on connect.
                // Do NOT call ota.mark_verified() until CheckinAck { success: true } arrives.
                let include_deep = sampler.should_run_deep_inventory(inventory_interval_sec);
                let init_payload = collect_checkin_payload(
                    &identity.device_id,
                    &host,
                    &mut sampler,
                    include_deep,
                    &video_encoders,
                    &video_decoders,
                    ota_status.clone(),
                    ota_rollback_reason.clone(),
                );
                let _ = conn
                    .send_json(&AgentToServerMessage::Telemetry(Box::new(
                        TelemetryEnvelope {
                            payload: init_payload,
                        },
                    )))
                    .await;

                let mut telemetry_timer = tokio::time::interval(telemetry_interval);
                telemetry_timer.tick().await; // consume immediate tick

                loop {
                    tokio::select! {
                        _ = sigterm.recv() => {
                            info!("SIGTERM received; shutting down");
                            let _ = conn.close().await;
                            break 'outer;
                        }
                        _ = sigint.recv() => {
                            info!("SIGINT received; shutting down");
                            let _ = conn.close().await;
                            break 'outer;
                        }
                        _ = telemetry_timer.tick() => {
                            let deep = sampler.should_run_deep_inventory(inventory_interval_sec);
                            let payload = collect_checkin_payload(
                                &identity.device_id,
                                &host,
                                &mut sampler,
                                deep,
                                &video_encoders,
                                &video_decoders,
                                None,
                                None,
                            );
                            if conn.send_json(&AgentToServerMessage::Telemetry(Box::new(TelemetryEnvelope { payload }))).await.is_err() {
                                break;
                            }
                        }
                        _ = tray_poll_timer.tick() => {
                            task_ctx.drain_tray_outbox().await;
                            pty_mgr.reap_exited();
                        }
                        Some(msg) = outbound_rx.recv() => {
                            if conn.send_json(&msg).await.is_err() {
                                break;
                            }
                        }
                        Some(bin) = outbound_bin_rx.recv() => {
                            if conn.send_binary(bin).await.is_err() {
                                break;
                            }
                        }
                        inbound = conn.recv() => {
                            match inbound {
                                Ok(Some(WssInbound::Text(text))) => {
                                    if let Ok(srv_msg) = serde_json::from_str::<ServerToAgentMessage>(&text) {
                                        handle_server_message(
                                            srv_msg,
                                            &task_ctx,
                                            &ota,
                                            &mut ota_status,
                                            &mut ota_rollback_reason,
                                            &mut cfg,
                                            &cfg_path,
                                            &mut pty_mgr,
                                            &mut vft_worker,
                                            #[cfg(feature = "desktop")]
                                            media_mgr.as_mut(),
                                            &outbound_tx,
                                            &outbound_bin_tx,
                                            &mut seen_tasks,
                                            &mut keep_running,
                                            &mut restart_requested,
                                        ).await;
                                        if !keep_running || restart_requested {
                                            wss_connected.store(false, Ordering::Release);
                                            let _ = conn.close().await;
                                            break 'outer;
                                        }
                                    }
                                }
                                Ok(Some(WssInbound::Binary(bytes))) => {
                                    if bytes.starts_with(b"VFT1") {
                                        if let Some(reply) = vft_worker.handle_binary_vft1(&bytes) {
                                            let _ = outbound_tx.send(reply);
                                        }
                                    }
                                }
                                Ok(Some(WssInbound::Ping(p))) => {
                                    let _ = conn.send_pong(p).await;
                                }
                                Ok(Some(WssInbound::Pong(_))) => {}
                                Ok(Some(WssInbound::Close)) | Ok(None) => {
                                    info!("WSS connection closed by server");
                                    break;
                                }
                                Err(e) => {
                                    warn!("WSS recv error: {e}");
                                    break;
                                }
                            }
                        }
                    }
                }
                wss_connected.store(false, Ordering::Release);
            }
            Err(e) => {
                wss_connected.store(false, Ordering::Release);
                warn!("WSS connect failed ({e}); falling back to HTTP check-in");
                let deep = sampler.should_run_deep_inventory(inventory_interval_sec);
                let payload = collect_checkin_payload(
                    &identity.device_id,
                    &host,
                    &mut sampler,
                    deep,
                    &video_encoders,
                    &video_decoders,
                    ota_status.clone(),
                    ota_rollback_reason.clone(),
                );
                if let Ok(ack) = http.post_checkin(&payload).await {
                    apply_checkin_ack(
                        *Box::new(ack),
                        &task_ctx,
                        &ota,
                        &mut ota_status,
                        &mut ota_rollback_reason,
                        &mut cfg,
                        &cfg_path,
                        &mut seen_tasks,
                        &mut keep_running,
                        &mut restart_requested,
                    )
                    .await;
                }
                let delay = backoff.next_delay();
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = sigterm.recv() => { break 'outer; }
                    _ = sigint.recv() => { break 'outer; }
                }
            }
        }
    }

    pty_mgr.close_all();
    if restart_requested {
        info!("restarting via exec after OTA swap");
        perform_clean_exec_restart(&current_exe);
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_checkin_ack(
    ack: CheckinAck,
    ctx: &TaskContext,
    ota: &OtaStateMachine,
    ota_status: &mut Option<String>,
    ota_rollback_reason: &mut Option<String>,
    cfg: &mut CompanionConfig,
    cfg_path: &Path,
    seen_tasks: &mut SeenTasksCache,
    keep_running: &mut bool,
    restart_requested: &mut bool,
) {
    if ack.success {
        *ota_status = None;
        *ota_rollback_reason = None;
        let _ = ota.mark_verified();
        let _ = ota.clear_rollback_report();
    }
    if let Some(tc) = &ack.tray_config {
        ctx.sync_tray_config(tc, cfg, cfg_path);
    }
    if let Some(key) = ack.update_signing_key {
        let mut guard = ctx.pinned_update_key.write().await;
        if guard.is_none() && !key.trim().is_empty() {
            *guard = Some(key);
        }
    }
    for ch in &ack.unread_chats {
        ctx.forward_inbound_chat(ch);
    }
    for task in ack.tasks {
        if seen_tasks.seen_or_add(&task.id) {
            continue;
        }
        let (cont, restart) = execute_task(ctx, task).await;
        if !cont {
            *keep_running = false;
            break;
        }
        if restart {
            *restart_requested = true;
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_message(
    msg: ServerToAgentMessage,
    ctx: &TaskContext,
    ota: &OtaStateMachine,
    ota_status: &mut Option<String>,
    ota_rollback_reason: &mut Option<String>,
    cfg: &mut CompanionConfig,
    cfg_path: &Path,
    pty_mgr: &mut PtyManager,
    vft_worker: &mut VftWorker,
    #[cfg(feature = "desktop")] media_mgr: Option<&mut media::MediaManager>,
    outbound_tx: &mpsc::UnboundedSender<AgentToServerMessage>,
    outbound_bin_tx: &mpsc::UnboundedSender<Vec<u8>>,
    seen_tasks: &mut SeenTasksCache,
    keep_running: &mut bool,
    restart_requested: &mut bool,
) {
    match msg {
        ServerToAgentMessage::Welcome(w) => {
            info!(
                "welcome from server {} (protocol v{})",
                w.server_version, w.protocol_version
            );
        }
        ServerToAgentMessage::CheckinAck(ack) => {
            apply_checkin_ack(
                *ack,
                ctx,
                ota,
                ota_status,
                ota_rollback_reason,
                cfg,
                cfg_path,
                seen_tasks,
                keep_running,
                restart_requested,
            )
            .await;
        }
        ServerToAgentMessage::Task(tm) => {
            if !seen_tasks.seen_or_add(&tm.task.id) {
                let (cont, restart) = execute_task(ctx, tm.task).await;
                if !cont {
                    *keep_running = false;
                }
                if restart {
                    *restart_requested = true;
                }
            }
        }
        ServerToAgentMessage::RpcExec(req) => {
            let tx = outbound_tx.clone();
            tokio::spawn(async move {
                let resp = handle_rpc_exec(req).await;
                let _ = tx.send(AgentToServerMessage::RpcResponse(resp));
            });
        }
        ServerToAgentMessage::TrayConfig(tc) => {
            ctx.sync_tray_config(&tc.tray_config, cfg, cfg_path);
        }
        ServerToAgentMessage::Chat(ch) => {
            ctx.forward_inbound_chat(&ch);
        }
        ServerToAgentMessage::RemoteConsentPrompt(p) => {
            ctx.forward_consent_prompt(&p);
        }
        ServerToAgentMessage::RemoteConsentDismiss(d) => {
            ctx.forward_consent_dismiss(&d);
        }
        ServerToAgentMessage::BannerNotice(b) => {
            ctx.forward_banner_notice(&b);
        }
        ServerToAgentMessage::PtyOpen(p) => {
            pty_mgr.open(&p.pty_id, p.shell.as_deref(), p.run_as.as_deref(), p.cols, p.rows);
        }
        ServerToAgentMessage::PtyInput(p) => {
            pty_mgr.write_input(&p.pty_id, p.data_b64.as_deref(), p.data.as_deref());
        }
        ServerToAgentMessage::PtyResize(p) => {
            pty_mgr.resize(&p.pty_id, p.cols, p.rows);
        }
        ServerToAgentMessage::PtyClose(p) => {
            pty_mgr.close(&p.pty_id);
        }
        ServerToAgentMessage::FsList(req) => {
            let resp = handle_fs_list(&ctx.vft_root, &req);
            let _ = outbound_tx.send(AgentToServerMessage::FsListRes(resp));
        }
        ServerToAgentMessage::FsOp(req) => {
            let resp = handle_fs_op(&ctx.vft_root, &req);
            let _ = outbound_tx.send(AgentToServerMessage::FsOpRes(resp));
        }
        ServerToAgentMessage::FtOpenWrite(m) => {
            let ack = vft_worker.open_write(&m);
            let _ = outbound_tx.send(ack);
        }
        ServerToAgentMessage::FtOpenRead(m) => {
            let (meta, frames, trailing) = vft_worker.open_read(&m);
            let _ = outbound_tx.send(meta);
            for f in frames {
                let _ = outbound_bin_tx.send(f);
            }
            if let Some(done) = trailing {
                let _ = outbound_tx.send(done);
            }
        }
        ServerToAgentMessage::FtCredit(m) => {
            let (frames, trailing) = vft_worker.grant_credit(&m);
            for f in frames {
                let _ = outbound_bin_tx.send(f);
            }
            if let Some(done) = trailing {
                let _ = outbound_tx.send(done);
            }
        }
        ServerToAgentMessage::FtFinish(m) => {
            let done = vft_worker.finish(&m);
            let _ = outbound_tx.send(done);
        }
        ServerToAgentMessage::FtCancel(m) => {
            vft_worker.cancel(&m.transfer_id);
        }
        ServerToAgentMessage::Ping(p) => {
            let _ = outbound_tx.send(AgentToServerMessage::Pong(PingPongMessage { ts: p.ts }));
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::MediaStart(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_start(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::MediaStop(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_stop(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::MediaInput(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_input(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::MediaClipboard(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_clipboard(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::SetQuality(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_set_quality(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::SetCodec(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_set_codec(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::RequestKeyframe(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_request_keyframe(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::SelectMonitor(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_select_monitor(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::SetCursorOptions(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_set_cursor_options(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::SetPrivacyMode(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_set_privacy_mode(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::SendSas(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_send_sas(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::SendCombo(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_send_combo(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::GhostLaunch(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_ghost_launch(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::GhostFocusWindow(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_ghost_focus_window(m);
            }
        }
        #[cfg(feature = "desktop")]
        ServerToAgentMessage::GhostCloseWindow(m) => {
            if let Some(mm) = media_mgr {
                mm.handle_ghost_close_window(m);
            }
        }
        _ => {}
    }
}
