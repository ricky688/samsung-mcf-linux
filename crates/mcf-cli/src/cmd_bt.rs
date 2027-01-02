use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use mcf_clipboard::{
    build_get_clip_metadata_request, send_clip_command, step_connection_with_adv, ClipboardAction,
    ClipboardBackend, ClipboardEngine,
};
use mcf_cloud::CloudKeyBundle;
use mcf_transport::{
    connect_rfcomm_and_auth, format_bluer_addr, AuthConfig, BleMcfMonitor, McfConnection,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{info, warn};

/// Passively listens for hardware-filtered Samsung `0x0075` BLE advertisements matching
/// the local Samsung Account's 12-hour `AccountHash` window (0% active BLE scan).
pub async fn run_bt_scan(keys_path: &Path, timeout_secs: u64) -> Result<()> {
    let bundle = CloudKeyBundle::load_from_file(keys_path)
        .with_context(|| format!("failed to load key bundle from {}", keys_path.display()))?;
    let mut monitor = BleMcfMonitor::start(bundle.user_fingerprint.clone()).await?;
    println!(
        "Watching hardware-offloaded Samsung 0x0075 BLE advertisements for {}s (0% active scan)...",
        timeout_secs
    );

    let deadline = tokio::time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(deadline);
    let mut count = 0usize;

    loop {
        tokio::select! {
            _ = &mut deadline => break,
            _ = tokio::signal::ctrl_c() => break,
            ev = monitor.recv() => {
                let Some(ev) = ev else { break; };
                count += 1;
                println!(
                    "  [{}] BLE={} devType=0x{:X} macHint={:?} copyPaste={} seq={:?}",
                    count,
                    format_bluer_addr(ev.address),
                    ev.device_type,
                    ev.bt_mac_hint.map(|h| format!("{:02X}:{:02X}", h[0], h[1])),
                    ev.has_copy_paste_ltv,
                    ev.copy_paste_seq,
                );
            }
        }
    }
    println!("Observed {count} matching Samsung MCF BLE event(s).");
    Ok(())
}

/// Runs an idle-bounded clipboard session over any authenticated `McfConnection` (TCP or RFCOMM).
/// Returns `(served_local_clip, applied_remote_clip)`.
#[allow(clippy::too_many_arguments)]
pub async fn serve_authenticated_session<B, S>(
    engine: &mut ClipboardEngine<B>,
    conn: &mut McfConnection<S>,
    peer_label: &str,
    idle_secs: u64,
    user_fingerprint: Option<&str>,
    auth_config: AuthConfig,
    log_actions: fn(&[ClipboardAction]),
) -> (bool, bool)
where
    B: ClipboardBackend,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut next_seq = 1i32;
    let mut served_local_clip = false;
    let mut applied_remote_clip = false;
    loop {
        let local_is_image = engine
            .current_local_clip()
            .is_some_and(|c| c.image_payload.is_some());
        let wait_secs = if applied_remote_clip || (served_local_clip && !local_is_image) {
            1
        } else {
            idle_secs
        };
        match tokio::time::timeout(
            Duration::from_secs(wait_secs),
            step_connection_with_adv(engine, conn, &mut next_seq, user_fingerprint),
        )
        .await
        {
            Ok(Ok(actions)) => {
                log_actions(&actions);
                for a in &actions {
                    match a {
                        ClipboardAction::SendCommand(_) => served_local_clip = true,
                        ClipboardAction::RemoteClipApplied { .. } => applied_remote_clip = true,
                        ClipboardAction::RemoteImageAvailable { clip_id, contract } => {
                            match crate::cmd_clip_media::download_remote_image(
                                engine,
                                conn,
                                &mut next_seq,
                                *clip_id,
                                contract,
                                auth_config.clone(),
                            )
                            .await
                            {
                                Ok(()) => applied_remote_clip = true,
                                Err(e) => warn!(peer = %peer_label, error = %e, "Remote image download failed"),
                            }
                        }
                        ClipboardAction::OpenChannelRequested { clip_id } => {
                            match crate::cmd_clip_media::upload_local_image(
                                engine,
                                conn,
                                &mut next_seq,
                                *clip_id,
                                auth_config.clone(),
                            )
                            .await
                            {
                                Ok(()) => served_local_clip = true,
                                Err(e) => warn!(peer = %peer_label, error = %e, "Local image upload failed"),
                            }
                        }
                        _ => {}
                    }
                }
            }
            Ok(Err(e)) => {
                info!(peer = %peer_label, error = %e, "Peer session closed");
                break;
            }
            Err(_) => {
                info!(peer = %peer_label, wait_secs, "Closing idle MCF session to save battery");
                break;
            }
        }
    }
    conn.shutdown().await;
    (served_local_clip, applied_remote_clip)
}

/// On-demand RFCOMM pull triggered when `BleMcfMonitor` detects a remote `CopyPasteHandler` LTV,
/// reusing the daemon's already-registered `McfRfcommServer` profile (no duplicate UUID error).
#[allow(clippy::too_many_arguments)]
pub async fn pull_remote_clip_via_rfcomm<B: ClipboardBackend>(
    rf_srv: &mut mcf_transport::McfRfcommServer,
    peer_mac: &str,
    clip_seq: u8,
    config: AuthConfig,
    user_fingerprint: &str,
    allowed_peer: impl Fn(&[u8; 6]) -> bool,
    engine: &mut ClipboardEngine<B>,
    log_actions: fn(&[ClipboardAction]),
) -> bool {
    if engine.last_remote_sequence() == Some(clip_seq) {
        return false;
    }
    info!(peer = %peer_mac, clip_seq, "BLE CopyPaste event detected -> opening on-demand RFCOMM");
    let mut conn = match rf_srv.connect_and_auth(peer_mac, config.clone(), allowed_peer).await {
        Ok(c) => c,
        Err(e) => {
            warn!(peer = %peer_mac, error = %e, "On-demand RFCOMM connect/auth failed");
            return false;
        }
    };
    let req = build_get_clip_metadata_request(clip_seq);
    if let Err(e) = send_clip_command(&mut conn, 1, &req).await {
        warn!(peer = %peer_mac, error = %e, "Failed to send GET_CLIP_METADATA over RFCOMM");
        conn.shutdown().await;
        drop(conn);
        rf_srv.disconnect_peer(peer_mac).await;
        return false;
    }
    let mut seq = 1i32;
    let applied = match tokio::time::timeout(
        Duration::from_secs(4),
        step_connection_with_adv(engine, &mut conn, &mut seq, Some(user_fingerprint)),
    )
    .await
    {
        Ok(Ok(actions)) => {
            log_actions(&actions);
            let mut ok = actions
                .iter()
                .any(|a| matches!(a, ClipboardAction::RemoteClipApplied { .. }));
            for a in &actions {
                if let ClipboardAction::RemoteImageAvailable { clip_id, contract } = a {
                    match crate::cmd_clip_media::download_remote_image(
                        engine,
                        &mut conn,
                        &mut seq,
                        *clip_id,
                        contract,
                        config.clone(),
                    )
                    .await
                    {
                        Ok(()) => ok = true,
                        Err(e) => warn!(peer = %peer_mac, error = %e, "Remote image download failed"),
                    }
                }
            }
            ok
        }
        Ok(Err(e)) => {
            warn!(peer = %peer_mac, error = %e, "RFCOMM pull failed");
            false
        }
        Err(_) => {
            warn!(peer = %peer_mac, "Timed out waiting for GET_CLIP_METADATA reply");
            false
        }
    };
    if applied {
        engine.mark_remote_sequence(clip_seq);
    }
    conn.shutdown().await;
    drop(conn);
    rf_srv.disconnect_peer(peer_mac).await;
    applied
}

/// Connects to a paired Galaxy peer over BT RFCOMM and sends `GET_CLIP_METADATA(clip_id)`
/// to verify post-auth AES-256-CBC framing and pull a remote clip directly into the Linux clipboard.
pub async fn run_pull_clip(keys_path: &Path, bt_peer: &str, clip_id: u8) -> Result<()> {
    let bundle = CloudKeyBundle::load_from_file(keys_path)
        .with_context(|| format!("failed to load key bundle from {}", keys_path.display()))?;
    let local_mac_str = bundle
        .this_device_bt_mac
        .as_deref()
        .context("key bundle missing this_device_bt_mac")?;
    let local_mac = mcf_transport::parse_bt_mac(local_mac_str)?;
    let config = AuthConfig::from_bundle(&bundle, local_mac)?;

    let mut conn = connect_rfcomm_and_auth(bt_peer, config, |_| true).await?;
    let req = build_get_clip_metadata_request(clip_id);
    send_clip_command(&mut conn, 1, &req).await?;
    println!("Sent GET_CLIP_METADATA(clip_id={clip_id}) to {bt_peer}, waiting for reply...");

    match tokio::time::timeout(Duration::from_secs(8), conn.recv_command()).await {
        Ok(Ok((pkt, cmd))) => {
            println!(
                "Received CommandPacket! handler_id={} seq={} cmd_id={} type={} payload_len={} payload_hex={} adv_len={}\n  adv_hex={}",
                pkt.handler_id,
                pkt.seq_number,
                cmd.command_id,
                cmd.cmd_type,
                cmd.payload.len(),
                hex::encode_upper(&cmd.payload),
                pkt.adv_payload.len(),
                hex::encode_upper(&pkt.adv_payload),
            );
            if let Ok(ltvs) =
                mcf_transport::decode_command_adv_ltvs(&bundle.user_fingerprint, &pkt.adv_payload)
            {
                for ltv in &ltvs {
                    if ltv.data_type == 0x02 && ltv.value.len() >= 4 && ltv.value[0] == 0x02 {
                        println!(
                            "  Decoded peer CopyPaste LTV: clip_id={} (0x{:02X}) type=0x{:02X} flag=0x{:02X}",
                            ltv.value[1], ltv.value[1], ltv.value[2], ltv.value[3]
                        );
                    }
                }
            }
            let backend = mcf_clipboard::SystemClipboardBackend::detect();
            let mut engine = ClipboardEngine::new(mcf_transport::format_bt_mac(&local_mac), backend);
            if let Ok(actions) = engine.handle_command(&cmd) {
                for a in actions {
                    println!("  Action: {a:?}");
                }
            }
        }
        Ok(Err(e)) => println!("Peer error/close: {e}"),
        Err(_) => println!("Timed out waiting for GET_CLIP_METADATA response."),
    }
    Ok(())
}
