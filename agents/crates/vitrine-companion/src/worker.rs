//! Main async companion runtime built on `tokio` + `vitrine-core`:
//! - Protocol v3 `hello` handshake + persistent rustls WSS (SPKI pin, custom CA, `allowSelfSigned`)
//! - Automatic HTTP fallback check-in (`HttpFallbackClient`) with exponential backoff
//! - Startup `.ota.prev` watchdog & Ed25519 verified OTA updates
//! - Live dispatch for `task`, `rpc_exec`, `chat`, `remote_consent_*`, `banner_notice`,
//!   `media_*`, `pty_*`, `fs_*`, `ft_*`, and binary `VFT1` frames
//! - `tray\inbox` / `tray\outbox` IPC & JIT grant expiration sweeping

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::sync::mpsc;
use tracing::{info, warn};
use vitrine_core::config::{
    load_config_from_file, load_identity_from_file, AgentIdentity, CompanionConfig,
};
use vitrine_core::ota::{OtaStartupOutcome, OtaStateMachine, DEFAULT_MAX_STARTUP_ATTEMPTS};
use vitrine_core::protocol::{
    AgentToServerMessage, HelloMessage, PingPongMessage, ServerToAgentMessage, TelemetryEnvelope,
    PROTOCOL_VERSION,
};
use vitrine_core::transport::{
    BackoffPolicy, HttpFallbackClient, TlsPolicy, WssClient, WssInbound,
};
use vitrine_core::vft1::decode_vft1_frame;
use vitrine_win_common::path_util::sanitize_identifier;
use vitrine_win_common::rcdata::load_embedded_companion_config;
use vitrine_win_common::sysinfo::logical_cpu_cores;

use crate::codecs::{enum_windows_video_decoders, enum_windows_video_encoders};
use crate::fs_vft::{handle_fs_list, handle_fs_op, VftOutbound, WinVftManager};
use crate::media::{MediaOutbound, WinMediaSessionManager};
use crate::ota_update::{
    load_pinned_update_signing_key, perform_windows_ota_update, pin_update_signing_key_if_unset,
    trigger_windows_service_restart,
};
use crate::pty::{decode_pty_input, WinPtyManager};
use crate::tasks::{execute_agent_task, handle_rpc_exec, perform_self_uninstall, sweep_expired_jit_grants};
use crate::telemetry::WindowsTelemetrySampler;
use crate::tray_ipc::{
    append_chat_history_entry, enqueue_tray_inbox_item, flush_tray_outbox, write_agent_status_file,
    write_tech_typing_state, HardenedTrayPaths,
};

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Builds a fail-closed `vitrine_core::transport::TlsPolicy` from `CompanionConfig`.
/// Rejects unreadable `custom_ca_path` or malformed SPKI pins rather than silently weakening TLS.
pub fn build_tls_policy(cfg: &CompanionConfig) -> Result<TlsPolicy, String> {
    let custom_ca_pem = if let Some(pem) = &cfg.custom_ca_pem {
        Some(pem.as_bytes().to_vec())
    } else if let Some(path) = cfg.custom_ca_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("Failed reading custom CA file '{path}': {e}"))?;
        Some(bytes)
    } else {
        None
    };
    let base = TlsPolicy {
        allow_self_signed: cfg.allow_self_signed_tls,
        custom_ca_pem,
        pinned_spki_sha256: Vec::new(),
    };
    base.with_pin_strings(&cfg.pinned_spki_sha256)
        .map_err(|e| format!("Invalid TLS SPKI pin configuration: {e}"))
}

/// Loads `CompanionConfig` preferring `<session_dir>/companion-config.json`, falling back
/// to embedded PE `RT_RCDATA` ID 101.
#[must_use]
pub fn load_effective_config(session_dir: &Path) -> CompanionConfig {
    let disk_path = session_dir.join("companion-config.json");
    if let Ok(cfg) = load_config_from_file(&disk_path) {
        return cfg;
    }
    load_embedded_companion_config().unwrap_or_default()
}

/// Loads `AgentIdentity` from `<session_dir>/agent-identity.json`.
#[must_use]
pub fn load_effective_identity(session_dir: &Path) -> Option<AgentIdentity> {
    load_identity_from_file(&session_dir.join("agent-identity.json")).ok()
}

/// Main asynchronous companion service / user-mode worker loop.
pub async fn run_worker_loop(
    self_dir: PathBuf,
    session_dir: PathBuf,
    current_exe: PathBuf,
    is_user_mode: bool,
    stop_flag: Arc<AtomicBool>,
) {
    let ota = OtaStateMachine::new(&current_exe, &self_dir, Some(self_dir.join("vitrine-tray.exe")));
    if !is_user_mode {
        match ota.on_startup_watchdog(DEFAULT_MAX_STARTUP_ATTEMPTS) {
            Ok(OtaStartupOutcome::RolledBack(report)) => {
                warn!("OTA startup watchdog rolled back binary: {}", report.reason);
                let cfg = load_effective_config(&session_dir);
                let svc = sanitize_identifier(&cfg.service_name, "VitrineAgent", 40);
                trigger_windows_service_restart(&svc);
                return;
            }
            Ok(OtaStartupOutcome::WatchdogActive(st)) => {
                info!(
                    "OTA startup watchdog active (attempt {} -> {})",
                    st.attempts, st.target_version
                );
            }
            _ => {}
        }
    }

    let encoders = enum_windows_video_encoders(&self_dir);
    let decoders = enum_windows_video_decoders(&self_dir);
    let mut sampler = WindowsTelemetrySampler::new();
    let tray_seq = AtomicU64::new(0);
    let mut last_deep_inv = Instant::now() - Duration::from_secs(86_400);
    let mut last_ok_epoch = 0u64;

    let pty_mgr = Arc::new(WinPtyManager::new());
    let media_mgr = Arc::new(WinMediaSessionManager::new());

    while !stop_flag.load(Ordering::Relaxed) {
        let cfg = load_effective_config(&session_dir);
        let svc_name = sanitize_identifier(&cfg.service_name, "VitrineAgent", 40);
        let interval_sec = cfg.clamped_telemetry_interval_sec();
        let inv_interval_sec = cfg.clamped_inventory_interval_sec();
        let tray_paths = HardenedTrayPaths::init(&session_dir, &svc_name, is_user_mode);

        let Some(identity) = load_effective_identity(&session_dir) else {
            if let Some(tp) = &tray_paths {
                write_agent_status_file(tp, false, last_ok_epoch, now_epoch(), interval_sec, 0);
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        };

        let server_url = match identity
            .validated_server_url()
            .or_else(|_| cfg.validated_server_url())
        {
            Ok(u) => u,
            Err(e) => {
                warn!("Invalid Vitrine server URL: {e}");
                tokio::time::sleep(Duration::from_secs(10)).await;
                continue;
            }
        };

        let tls_policy = match build_tls_policy(&cfg) {
            Ok(p) => p,
            Err(e) => {
                warn!("TLS policy error (failing closed): {e}");
                tokio::time::sleep(Duration::from_secs(10)).await;
                continue;
            }
        };
        let backoff_policy = BackoffPolicy::default();
        let Ok(http_client) = HttpFallbackClient::new(
            server_url.clone(),
            identity.device_id.clone(),
            identity.agent_token.clone(),
            &tls_policy,
            backoff_policy,
            Duration::from_secs(20),
        ) else {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        };

        let wss_client = WssClient::new(
            server_url.clone(),
            identity.device_id.clone(),
            identity.agent_token.clone(),
            Some("windows-native".to_string()),
            &tls_policy,
            backoff_policy,
        );

        let mut wss_connected_ok = false;
        if let Ok(wss) = wss_client {
            if let Ok(mut conn) = wss.connect_once().await {
                wss_connected_ok = true;
                let hello = AgentToServerMessage::Hello(HelloMessage {
                    variant: Some("windows-native".to_string()),
                    agent_variant: Some("windows-native".to_string()),
                    os_type: Some("windows".to_string()),
                    version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    tray_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    protocol_version: PROTOCOL_VERSION,
                    cpu_cores: Some(logical_cpu_cores()),
                    capabilities: vec![
                        "vft1".into(),
                        "h264".into(),
                        "vp9".into(),
                        "av1".into(),
                        "conpty".into(),
                        "ghost_desktop".into(),
                        "privacy_mode".into(),
                    ],
                    video_encoders: encoders.clone(),
                    video_decoders: decoders.clone(),
                });
                let _ = conn.send_json(&hello).await;

                let (out_json_tx, mut out_json_rx) = mpsc::unbounded_channel::<AgentToServerMessage>();
                let (media_tx, mut media_rx) = mpsc::unbounded_channel::<MediaOutbound>();
                let mut vft_mgr = WinVftManager::new();
                let mut telemetry_tick = tokio::time::interval(Duration::from_secs(interval_sec));
                let mut tray_tick = tokio::time::interval(Duration::from_secs(2));

                while !stop_flag.load(Ordering::Relaxed) {
                    tokio::select! {
                        _ = telemetry_tick.tick() => {
                            let _ = sweep_expired_jit_grants(&self_dir);
                            let include_deep = last_deep_inv.elapsed() >= Duration::from_secs(inv_interval_sec);
                            if include_deep {
                                last_deep_inv = Instant::now();
                            }
                            let rb = ota.read_rollback_report();
                            let payload = sampler.sample(
                                &identity.device_id,
                                include_deep,
                                &encoders,
                                &decoders,
                                rb.as_ref().map(|r| r.status.clone()),
                                rb.as_ref().map(|r| r.reason.clone()),
                            );
                            if conn.send_json(&AgentToServerMessage::Telemetry(Box::new(TelemetryEnvelope { payload }))).await.is_err() {
                                break;
                            }
                        }
                        _ = tray_tick.tick() => {
                            if let Some(tp) = &tray_paths {
                                let flushed = flush_tray_outbox(tp, &identity.device_id);
                                for prev in flushed.typing_previews {
                                    let _ = conn.send_json(&AgentToServerMessage::ChatTypingPreview(prev)).await;
                                }
                                for chat in flushed.chat_messages {
                                    let _ = conn.send_json(&AgentToServerMessage::Chat(chat)).await;
                                }
                                for ack in flushed.banner_acks {
                                    let _ = conn.send_json(&AgentToServerMessage::BannerAck(ack)).await;
                                }
                                for cr in flushed.consent_responses {
                                    let _ = conn.send_json(&AgentToServerMessage::ConsentResponse(cr)).await;
                                }
                            }
                        }
                        Some(msg) = out_json_rx.recv() => {
                            if conn.send_json(&msg).await.is_err() {
                                break;
                            }
                        }
                        Some(m_out) = media_rx.recv() => {
                            let send_res = match m_out {
                                MediaOutbound::Binary(b) => conn.send_binary(b).await,
                                MediaOutbound::Json(j) => conn.send_json(&j).await,
                            };
                            if send_res.is_err() {
                                break;
                            }
                        }
                        inbound = conn.recv() => {
                            match inbound {
                                Ok(Some(WssInbound::Ping(p))) => {
                                    let _ = conn.send_pong(p).await;
                                }
                                Ok(Some(WssInbound::Binary(bin))) => {
                                    if let Ok(frame) = decode_vft1_frame(&bin) {
                                        for item in vft_mgr.on_vft1_frame(&frame) {
                                            match item {
                                                VftOutbound::Json(j) => { let _ = conn.send_json(&j).await; }
                                                VftOutbound::Binary(b) => { let _ = conn.send_binary(b).await; }
                                            }
                                        }
                                    }
                                }
                                Ok(Some(WssInbound::Text(text))) => {
                                    let Ok(srv_msg) = serde_json::from_str::<ServerToAgentMessage>(&text) else {
                                        continue;
                                    };
                                    match srv_msg {
                                        ServerToAgentMessage::Welcome(_) => {
                                            last_ok_epoch = now_epoch();
                                            if let Some(tp) = &tray_paths {
                                                write_agent_status_file(tp, true, last_ok_epoch, last_ok_epoch, interval_sec, 200);
                                            }
                                        }
                                        ServerToAgentMessage::CheckinAck(ack) => {
                                            last_ok_epoch = now_epoch();
                                            if ack.success {
                                                let _ = ota.mark_verified();
                                                let _ = ota.clear_rollback_report();
                                            }
                                            if let Some(tp) = &tray_paths {
                                                write_agent_status_file(tp, ack.success, last_ok_epoch, last_ok_epoch, interval_sec, if ack.success { 200 } else { 500 });
                                            }
                                            if let Some(key) = &ack.update_signing_key {
                                                pin_update_signing_key_if_unset(&self_dir, key);
                                            }
                                            if !is_user_mode {
                                                if let Some(ota_ann) = &ack.ota_update {
                                                    if ota_ann.available {
                                                        let pinned = load_pinned_update_signing_key(&self_dir);
                                                        if perform_windows_ota_update(
                                                            &http_client,
                                                            &self_dir,
                                                            &current_exe,
                                                            env!("CARGO_PKG_VERSION"),
                                                            &svc_name,
                                                            ota_ann,
                                                            pinned.as_deref(),
                                                            cfg.strict_authenticode_verify,
                                                            false,
                                                        ).await.is_ok() {
                                                            stop_flag.store(true, Ordering::SeqCst);
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                            for task in ack.tasks {
                                                let sd = self_dir.clone();
                                                let tx = out_json_tx.clone();
                                                tokio::task::spawn_blocking(move || {
                                                    let res = execute_agent_task(&sd, &task);
                                                    let _ = tx.send(AgentToServerMessage::TaskResult(res));
                                                });
                                            }
                                        }
                                        ServerToAgentMessage::Task(tm) => {
                                            let ttype = tm.task.effective_type();
                                            if matches!(ttype, "tray_notify" | "show_notice" | "reboot_prompt") {
                                                if let Some(tp) = &tray_paths {
                                                    if let Ok(v) = serde_json::to_value(&tm.task) {
                                                        let _ = enqueue_tray_inbox_item(tp, &tray_seq, &v);
                                                    }
                                                }
                                            } else if ttype == "self_uninstall" {
                                                perform_self_uninstall(&self_dir, &svc_name, false);
                                                stop_flag.store(true, Ordering::SeqCst);
                                                break;
                                            } else {
                                                let sd = self_dir.clone();
                                                let tx = out_json_tx.clone();
                                                let task = tm.task;
                                                tokio::task::spawn_blocking(move || {
                                                    let res = execute_agent_task(&sd, &task);
                                                    let _ = tx.send(AgentToServerMessage::TaskResult(res));
                                                });
                                            }
                                        }
                                        ServerToAgentMessage::RpcExec(req) => {
                                            let tx = out_json_tx.clone();
                                            tokio::task::spawn_blocking(move || {
                                                let resp = handle_rpc_exec(&req);
                                                let _ = tx.send(AgentToServerMessage::RpcResponse(resp));
                                            });
                                        }
                                        ServerToAgentMessage::Chat(c) => {
                                            if let Some(tp) = &tray_paths {
                                                if let Ok(v) = serde_json::to_value(&c) {
                                                    append_chat_history_entry(tp, v.clone());
                                                    let _ = enqueue_tray_inbox_item(tp, &tray_seq, &v);
                                                }
                                            }
                                        }
                                        ServerToAgentMessage::ChatTyping(ct) => {
                                            if let Some(tp) = &tray_paths {
                                                let active = ct.is_typing.or(ct.active).unwrap_or(false);
                                                let sender = ct.sender.as_deref().unwrap_or("Technician");
                                                write_tech_typing_state(tp, active, sender);
                                            }
                                        }
                                        ServerToAgentMessage::RemoteConsentPrompt(p) => {
                                            if let Some(tp) = &tray_paths {
                                                let _ = enqueue_tray_inbox_item(
                                                    tp,
                                                    &tray_seq,
                                                    &json!({"type": "remote_consent_prompt", "payload": p}),
                                                );
                                            }
                                        }
                                        ServerToAgentMessage::RemoteConsentDismiss(d) => {
                                            if let Some(tp) = &tray_paths {
                                                let _ = enqueue_tray_inbox_item(
                                                    tp,
                                                    &tray_seq,
                                                    &json!({"type": "remote_consent_dismiss", "payload": d}),
                                                );
                                            }
                                        }
                                        ServerToAgentMessage::BannerNotice(b) => {
                                            if let Some(tp) = &tray_paths {
                                                let _ = enqueue_tray_inbox_item(
                                                    tp,
                                                    &tray_seq,
                                                    &json!({"type": "banner_notice", "payload": b}),
                                                );
                                            }
                                        }
                                        ServerToAgentMessage::MediaStart(ms) => {
                                            media_mgr.start(&ms, media_tx.clone());
                                        }
                                        ServerToAgentMessage::MediaStop(_) => {
                                            media_mgr.stop();
                                        }
                                        ServerToAgentMessage::MediaInput(_)
                                        | ServerToAgentMessage::MediaClipboard(_)
                                        | ServerToAgentMessage::SetQuality(_)
                                        | ServerToAgentMessage::SetCodec(_)
                                        | ServerToAgentMessage::RequestKeyframe(_)
                                        | ServerToAgentMessage::SelectMonitor(_)
                                        | ServerToAgentMessage::SetCursorOptions(_)
                                        | ServerToAgentMessage::SetPrivacyMode(_)
                                        | ServerToAgentMessage::SendSas(_)
                                        | ServerToAgentMessage::SendCombo(_)
                                        | ServerToAgentMessage::GhostLaunch(_)
                                        | ServerToAgentMessage::GhostFocusWindow(_)
                                        | ServerToAgentMessage::GhostCloseWindow(_) => {
                                            if let Ok(raw_v) = serde_json::from_str::<serde_json::Value>(&text) {
                                                media_mgr.forward_control_json(&raw_v);
                                            }
                                        }
                                        ServerToAgentMessage::PtyOpen(po) => {
                                            pty_mgr.open(&po.pty_id, po.shell.as_deref(), po.cols, po.rows, out_json_tx.clone());
                                        }
                                        ServerToAgentMessage::PtyInput(pi) => {
                                            let bytes = decode_pty_input(pi.data_b64.as_deref(), pi.data.as_deref());
                                            pty_mgr.write_input(&pi.pty_id, &bytes);
                                        }
                                        ServerToAgentMessage::PtyResize(pr) => {
                                            pty_mgr.resize(&pr.pty_id, pr.cols, pr.rows);
                                        }
                                        ServerToAgentMessage::PtyClose(pc) => {
                                            pty_mgr.close(&pc.pty_id);
                                        }
                                        ServerToAgentMessage::FsList(req) => {
                                            let res = handle_fs_list(&req);
                                            let _ = conn.send_json(&AgentToServerMessage::FsListRes(res)).await;
                                        }
                                        ServerToAgentMessage::FsOp(req) => {
                                            let res = handle_fs_op(&req);
                                            let _ = conn.send_json(&AgentToServerMessage::FsOpRes(res)).await;
                                        }
                                        ServerToAgentMessage::FtOpenWrite(m) => {
                                            for item in vft_mgr.open_write(&m) {
                                                match item {
                                                    VftOutbound::Json(j) => { let _ = conn.send_json(&j).await; }
                                                    VftOutbound::Binary(b) => { let _ = conn.send_binary(b).await; }
                                                }
                                            }
                                        }
                                        ServerToAgentMessage::FtOpenRead(m) => {
                                            for item in vft_mgr.open_read(&m) {
                                                match item {
                                                    VftOutbound::Json(j) => { let _ = conn.send_json(&j).await; }
                                                    VftOutbound::Binary(b) => { let _ = conn.send_binary(b).await; }
                                                }
                                            }
                                        }
                                        ServerToAgentMessage::FtCredit(m) => {
                                            for item in vft_mgr.on_credit(&m) {
                                                match item {
                                                    VftOutbound::Json(j) => { let _ = conn.send_json(&j).await; }
                                                    VftOutbound::Binary(b) => { let _ = conn.send_binary(b).await; }
                                                }
                                            }
                                        }
                                        ServerToAgentMessage::FtFinish(m) => {
                                            for item in vft_mgr.finish_write(&m) {
                                                match item {
                                                    VftOutbound::Json(j) => { let _ = conn.send_json(&j).await; }
                                                    VftOutbound::Binary(b) => { let _ = conn.send_binary(b).await; }
                                                }
                                            }
                                        }
                                        ServerToAgentMessage::FtCancel(m) => {
                                            vft_mgr.cancel(&m.transfer_id);
                                        }
                                        ServerToAgentMessage::Ping(p) => {
                                            let _ = conn.send_json(&AgentToServerMessage::Pong(PingPongMessage { ts: p.ts })).await;
                                        }
                                        ServerToAgentMessage::Pong(_)
                                        | ServerToAgentMessage::TrayConfig(_)
                                        | ServerToAgentMessage::ChatAck(_)
                                        | ServerToAgentMessage::Error(_) => {}
                                    }
                                }
                                Ok(Some(WssInbound::Pong(_))) => {}
                                Ok(Some(WssInbound::Close)) | Ok(None) | Err(_) => break,
                            }
                        }
                    }
                }
                media_mgr.stop();
                pty_mgr.close_all();
            }
        }

        // HTTP fallback check-in whenever WSS is disconnected
        if !stop_flag.load(Ordering::Relaxed) && !wss_connected_ok {
            let include_deep = last_deep_inv.elapsed() >= Duration::from_secs(inv_interval_sec);
            let rb = ota.read_rollback_report();
            let payload = sampler.sample(
                &identity.device_id,
                include_deep,
                &encoders,
                &decoders,
                rb.as_ref().map(|r| r.status.clone()),
                rb.as_ref().map(|r| r.reason.clone()),
            );
            match http_client.post_checkin(&payload).await {
                Ok(ack) => {
                    if include_deep {
                        last_deep_inv = Instant::now();
                    }
                    last_ok_epoch = now_epoch();
                    if ack.success {
                        let _ = ota.mark_verified();
                        let _ = ota.clear_rollback_report();
                    }
                    if let Some(tp) = &tray_paths {
                        write_agent_status_file(tp, ack.success, last_ok_epoch, last_ok_epoch, interval_sec, if ack.success { 200 } else { 500 });
                    }
                    for task in ack.tasks {
                        let res = execute_agent_task(&self_dir, &task);
                        let _ = http_client.post_task_result(&task.id, &res).await;
                    }
                }
                Err(_) => {
                    if let Some(tp) = &tray_paths {
                        write_agent_status_file(tp, false, last_ok_epoch, now_epoch(), interval_sec, 0);
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(interval_sec.min(15))).await;
        }
    }
}
