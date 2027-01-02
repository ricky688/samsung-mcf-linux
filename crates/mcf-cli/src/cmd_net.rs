use anyhow::{bail, Context, Result};
use mcf_clipboard::{
    copy_paste_ltv_entry, send_clip_command_with_adv, step_connection, ClipboardAction,
    ClipboardBackend, ClipboardContent, ClipboardEngine, ClipboardWatcher, SystemClipboardBackend,
};
use mcf_cloud::{generate_account_hash, CloudKeyBundle};
use mcf_transport::{
    connect_rfcomm_and_auth, format_bluer_addr, format_bt_mac, parse_bt_mac, AuthConfig,
    BleExtAdvBurst, BleMcfMonitor, McfConnection, McfMdnsAdvertiser, McfRfcommServer, McfTcpServer,
    DEFAULT_ADV_BURST_SECS, DEFAULT_RFCOMM_IDLE_SECS,
};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tracing::{info, warn};

use crate::cmd_bt::{pull_remote_clip_via_rfcomm, serve_authenticated_session};
use crate::cmd_keys::now_epoch_ms;
use crate::TransportMode;

fn load_auth_context(keys_path: &Path) -> Result<(CloudKeyBundle, [u8; 6], AuthConfig)> {
    let bundle = CloudKeyBundle::load_from_file(keys_path)
        .with_context(|| format!("failed to load key bundle from {}", keys_path.display()))?;
    let mac_str = bundle
        .this_device_bt_mac
        .as_deref()
        .context("key bundle missing `this_device_bt_mac` (set via `import-keys --bt-mac`)")?;
    let local_mac = parse_bt_mac(mac_str)?;
    let config = AuthConfig::from_bundle(&bundle, local_mac)?;
    Ok((bundle, local_mac, config))
}

fn peer_allowed(bundle: &CloudKeyBundle, allow_any_peer: bool) -> impl Fn(&[u8; 6]) -> bool + '_ {
    move |mac: &[u8; 6]| {
        allow_any_peer
            || bundle.device_info_list.is_empty()
            || bundle.is_my_device(&format_bt_mac(mac))
    }
}

pub async fn run_auth_test(
    keys_path: &Path,
    peer: Option<String>,
    listen: Option<String>,
    bt_peer: Option<String>,
    bt_listen: bool,
    allow_any_peer: bool,
) -> Result<()> {
    let (bundle, _local_mac, config) = load_auth_context(keys_path)?;

    let (status, peer_mac, cp_key) = match (peer, listen, bt_peer, bt_listen) {
        (Some(peer_str), None, None, false) => {
            let addr: SocketAddr = peer_str.parse().context("invalid --peer socket address")?;
            info!(%addr, "Connecting to MCF peer over TCP for 3-way ECDH auth");
            let conn = McfConnection::connect_and_auth(
                addr,
                config,
                peer_allowed(&bundle, allow_any_peer),
            )
            .await?;
            (
                conn.auth().status(),
                conn.auth().peer_bt_mac(),
                conn.auth().app_session_key(2).ok(),
            )
        }
        (None, Some(bind_addr), None, false) => {
            let server = McfTcpServer::bind(&bind_addr).await?;
            println!(
                "Listening for MCF auth initiator on {}...",
                server.local_addr()?
            );
            let (stream, remote) = server.accept().await?;
            info!(%remote, "Accepted TCP connection, running AuthHandler");
            let conn = McfConnection::accept_and_auth(
                stream,
                config,
                peer_allowed(&bundle, allow_any_peer),
            )
            .await?;
            (
                conn.auth().status(),
                conn.auth().peer_bt_mac(),
                conn.auth().app_session_key(2).ok(),
            )
        }
        (None, None, Some(mac), false) => {
            info!(%mac, "Connecting to paired Galaxy peer over BT RFCOMM");
            let conn = connect_rfcomm_and_auth(&mac, config, peer_allowed(&bundle, allow_any_peer))
                .await?;
            (
                conn.auth().status(),
                conn.auth().peer_bt_mac(),
                conn.auth().app_session_key(2).ok(),
            )
        }
        (None, None, None, true) => {
            let mut server = McfRfcommServer::bind().await?;
            println!("Listening for MCF auth initiator over BT RFCOMM (3A622E58-...)...");
            let (stream, remote) = server.accept().await?;
            info!(peer = %format_bluer_addr(remote), "Accepted RFCOMM connection");
            let conn = McfConnection::accept_with_stream(
                stream,
                config,
                peer_allowed(&bundle, allow_any_peer),
            )
            .await?;
            (
                conn.auth().status(),
                conn.auth().peer_bt_mac(),
                conn.auth().app_session_key(2).ok(),
            )
        }
        _ => bail!("specify exactly one of --peer, --listen, --bt-peer, or --bt-listen"),
    };

    let peer_mac_str = peer_mac
        .map(|m| format_bt_mac(&m))
        .unwrap_or_else(|| "<unknown>".into());
    println!("Authentication succeeded: status={status:?}");
    println!("  Peer BT MAC:          {peer_mac_str}");
    if let Some(cp_key) = cp_key {
        println!(
            "  CopyPaste key prefix: {}",
            hex::encode_upper(&cp_key[..8])
        );
    }
    Ok(())
}

pub async fn run_clipboard_daemon(
    keys_path: &Path,
    transport: TransportMode,
    bt_peers: Vec<String>,
    bind: &str,
    host_name: &str,
    allow_any_peer: bool,
) -> Result<()> {
    let (bundle, local_mac, config) = load_auth_context(keys_path)?;
    let active_key = bundle.active_aes256_key()?;
    let local_mac_str = format_bt_mac(&local_mac);

    let want_lan = matches!(transport, TransportMode::Hybrid | TransportMode::Lan);
    let want_bt = matches!(transport, TransportMode::Hybrid | TransportMode::Bt);

    let (tcp_server, mdns_adv) = if want_lan {
        match McfTcpServer::bind(bind).await {
            Ok(srv) => {
                let port = srv.local_port()?;
                let adv = match McfMdnsAdvertiser::start(&active_key, &local_mac, port, host_name) {
                    Ok(a) => Some(a),
                    Err(e) => {
                        warn!(error = %e, "mDNS unavailable (restricted Wi-Fi?); continuing without mDNS");
                        None
                    }
                };
                info!(addr = %srv.local_addr()?, "LAN TCP listener ready");
                (Some(srv), adv)
            }
            Err(e) if want_bt => {
                warn!(error = %e, "LAN TCP bind failed; continuing in Bluetooth mode");
                (None, None)
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        (None, None)
    };

    let mut rfcomm_server = if want_bt {
        match McfRfcommServer::bind().await {
            Ok(srv) => {
                info!("BT Classic RFCOMM server ready (3A622E58-C035-4A26-928C-5601DDE7C657)");
                Some(srv)
            }
            Err(e) if want_lan => {
                warn!(error = %e, "RFCOMM bind failed; continuing in LAN-only mode");
                None
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        None
    };

    let mut ble_monitor = if want_bt {
        match BleMcfMonitor::start(bundle.user_fingerprint.clone()).await {
            Ok(mon) => {
                info!("Hardware-offloaded BLE 0x0075 monitor active (0% idle CPU)");
                Some(mon)
            }
            Err(e) if want_lan => {
                warn!(error = %e, "BLE monitor failed; continuing without BLE wake");
                None
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        None
    };

    let backend = SystemClipboardBackend::detect();
    let is_wayland = matches!(backend, SystemClipboardBackend::Wayland(_));
    let mut watcher = ClipboardWatcher::spawn(is_wayland);
    info!(
        mode = ?transport,
        backend = backend.name(),
        local_mac = %local_mac_str,
        "MCF clipboard daemon started"
    );

    let init_seq = ((now_epoch_ms() / 1000) % 250) as u8 + 1;
    let ipc_listener = match crate::ipc::bind_ipc_listener() {
        Ok((l, p)) => {
            info!(socket = %p.display(), "Listening for local Storage Share IPC requests");
            Some((l, p))
        }
        Err(e) => {
            warn!(error = %e, "Failed to bind local IPC socket; Storage Share will require standalone RFCOMM");
            None
        }
    };
    let local_id_for_ipc = local_mac_str.clone();
    let mut engine = ClipboardEngine::with_initial_sequence(local_mac_str, backend, init_seq);
    let mut last_clip: Option<ClipboardContent> = None;
    let mut active_ble_burst: Option<BleExtAdvBurst> = None;
    let mut known_bt_peers: Vec<String> = bt_peers;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Shutting down clipboard daemon");
                if let Some(burst) = active_ble_burst.take() {
                    burst.stop();
                }
                if let Some(adv) = mdns_adv {
                    let _ = adv.stop();
                }
                if let Some((_, ref p)) = ipc_listener {
                    let _ = std::fs::remove_file(p);
                }
                break;
            }
            ipc_accepted = async {
                match &ipc_listener {
                    Some((l, _)) => l.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                match ipc_accepted {
                    Ok((stream, _)) => {
                        if let Some(ref mut rf_srv) = rfcomm_server {
                            crate::ipc::handle_ipc_storage_request(
                                stream,
                                rf_srv,
                                local_id_for_ipc.clone(),
                                config.clone(),
                            )
                            .await;
                        } else {
                            warn!("Received Storage Share IPC request but RFCOMM server is not active");
                        }
                    }
                    Err(e) => warn!(error = %e, "IPC socket accept failed"),
                }
            }
            accepted = async {
                match &tcp_server {
                    Some(srv) => srv.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let (stream, remote) = accepted?;
                info!(%remote, "Incoming MCF TCP connection");
                match McfConnection::accept_and_auth(
                    stream,
                    config.clone(),
                    peer_allowed(&bundle, allow_any_peer),
                ).await {
                    Ok(mut conn) => {
                        let (fetched, applied) = serve_authenticated_session(
                            &mut engine,
                            &mut conn,
                            &remote.to_string(),
                            DEFAULT_RFCOMM_IDLE_SECS,
                            Some(&bundle.user_fingerprint),
                            config.clone(),
                            log_actions,
                        )
                        .await;
                        if applied {
                            last_clip = engine.backend().get_content().ok().flatten();
                        }
                        if fetched {
                            if let Some(burst) = active_ble_burst.take() {
                                burst.stop();
                            }
                        }
                    }
                    Err(e) => warn!(%remote, error = %e, "TCP peer authentication failed"),
                }
            }
            rf_accepted = async {
                match &mut rfcomm_server {
                    Some(srv) => srv.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                match rf_accepted {
                    Ok((stream, remote)) => {
                        let label = format_bluer_addr(remote);
                        info!(peer = %label, "Incoming MCF BT RFCOMM connection");
                        match McfConnection::accept_with_stream(
                            stream,
                            config.clone(),
                            peer_allowed(&bundle, allow_any_peer),
                        ).await {
                            Ok(mut conn) => {
                                if !known_bt_peers.iter().any(|p| p.eq_ignore_ascii_case(&label)) {
                                    known_bt_peers.push(label.clone());
                                }
                                let (fetched, applied) = serve_authenticated_session(
                                    &mut engine,
                                    &mut conn,
                                    &label,
                                    DEFAULT_RFCOMM_IDLE_SECS,
                                    Some(&bundle.user_fingerprint),
                                    config.clone(),
                                    log_actions,
                                )
                                .await;
                                if applied {
                                    last_clip = engine.backend().get_content().ok().flatten();
                                }
                                if fetched {
                                    if let Some(burst) = active_ble_burst.take() {
                                        burst.stop();
                                    }
                                }
                            }
                            Err(e) => warn!(peer = %label, error = %e, "RFCOMM authentication failed"),
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "RFCOMM accept closed; disabling RFCOMM listener");
                        rfcomm_server = None;
                    }
                }
            }
            ble_ev = async {
                match &mut ble_monitor {
                    Some(mon) => mon.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match ble_ev {
                    Some(mut ev) => {
                        // Drain any newer queued BLE CopyPaste events so we always pull the latest clip_seq.
                        if let Some(ref mut mon) = ble_monitor {
                            while let Some(newer) = mon.try_recv() {
                                if newer.has_copy_paste_ltv {
                                    ev = newer;
                                }
                            }
                        }
                        if ev.has_copy_paste_ltv {
                            let resolved_mac = resolve_bt_peer_mac(&ev, &known_bt_peers);
                            if let (Some(peer_mac), Some(ref mut rf_srv)) =
                                (resolved_mac, &mut rfcomm_server)
                            {
                                let seq = ev.copy_paste_seq.unwrap_or(0);
                                let applied = pull_remote_clip_via_rfcomm(
                                    rf_srv,
                                    &peer_mac,
                                    seq,
                                    config.clone(),
                                    &bundle.user_fingerprint,
                                    peer_allowed(&bundle, allow_any_peer),
                                    &mut engine,
                                    log_actions,
                                )
                                .await;
                                if applied {
                                    last_clip = engine.backend().get_content().ok().flatten();
                                }
                            }
                        }
                    }
                    None => {
                        warn!("BLE monitor stream closed; disabling BLE monitor");
                        ble_monitor = None;
                    }
                }
            }
            ev = watcher.changed() => {
                if ev.is_none() {
                    break;
                }
                if let Ok(Some(content)) = engine.backend().get_content() {
                    if last_clip.as_ref() != Some(&content) {
                        last_clip = Some(content.clone());
                        if let Ok((handler, notify_cmd)) = engine.on_local_copy(content) {
                            let bloom = generate_account_hash(&bundle.user_fingerprint, now_epoch_ms());
                            let copy_ltv = copy_paste_ltv_entry(&handler);
                            if let Ok(adv_bytes) = mcf_transport::build_command_adv_payload(
                                &bundle.user_fingerprint,
                                &bloom.legacy_account_hash,
                                &local_mac,
                                handler.sequence_number,
                                &[copy_ltv],
                            ) {
                                info!(
                                    clip_seq = handler.sequence_number,
                                    ble_adv = %hex::encode_upper(&adv_bytes),
                                    "Local clipboard updated"
                                );
                                if want_bt {
                                    let mut pushed = false;
                                    if let Some(ref mut rf_srv) = rfcomm_server {
                                        for peer_mac in &known_bt_peers {
                                            match rf_srv
                                                .connect_and_auth(
                                                    peer_mac,
                                                    config.clone(),
                                                    peer_allowed(&bundle, allow_any_peer),
                                                )
                                                .await
                                            {
                                                Ok(mut conn) => {
                                                    if send_clip_command_with_adv(
                                                        &mut conn,
                                                        1,
                                                        &notify_cmd,
                                                        adv_bytes.clone(),
                                                    )
                                                    .await
                                                    .is_ok()
                                                    {
                                                        let (served, applied) =
                                                            serve_authenticated_session(
                                                                &mut engine,
                                                                &mut conn,
                                                                peer_mac,
                                                                5,
                                                                Some(&bundle.user_fingerprint),
                                                                config.clone(),
                                                                log_actions,
                                                            )
                                                            .await;
                                                        if applied {
                                                            last_clip = engine
                                                                .backend()
                                                                .get_content()
                                                                .ok()
                                                                .flatten();
                                                        }
                                                        pushed |= served;
                                                    }
                                                    drop(conn);
                                                    rf_srv.disconnect_peer(peer_mac).await;
                                                }
                                                Err(e) => warn!(
                                                    peer = %peer_mac,
                                                    error = %e,
                                                    "On-demand RFCOMM notify failed"
                                                ),
                                            }
                                        }
                                    }
                                    if !pushed {
                                        if let Some(old) = active_ble_burst.take() {
                                            old.stop();
                                        }
                                        match BleExtAdvBurst::start(
                                            adv_bytes,
                                            Duration::from_secs(DEFAULT_ADV_BURST_SECS),
                                        )
                                        .await
                                        {
                                            Ok(burst) => active_ble_burst = Some(burst),
                                            Err(e) => warn!(error = %e, "BLE burst advertise failed"),
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn run_send_clip(
    keys_path: &Path,
    peer: Option<String>,
    bt_peer: Option<String>,
    text: Option<String>,
    html: Option<String>,
    timeout_secs: u64,
    allow_any_peer: bool,
) -> Result<()> {
    let (bundle, local_mac, config) = load_auth_context(keys_path)?;
    let backend = SystemClipboardBackend::detect();
    let content = match (text, html) {
        (Some(t), Some(h)) => ClipboardContent::Html { text: t, html: h },
        (Some(t), None) => ClipboardContent::Text(t),
        (None, Some(h)) => ClipboardContent::Html {
            text: String::new(),
            html: h,
        },
        (None, None) => backend
            .get_content()?
            .context("system clipboard is empty and neither --text nor --html was provided")?,
    };

    let init_seq = ((now_epoch_ms() / 1000) % 250) as u8 + 1;
    let mut engine =
        ClipboardEngine::with_initial_sequence(format_bt_mac(&local_mac), backend, init_seq);
    let (handler, notify_cmd) = engine.on_local_copy(content)?;
    // Encoded `CommandPacket.adv_payload` verified against live S24 Ultra ContinuityBleAdv:
    // `02 18 65 A1 <5B account_hash> <XOR-encoded: BaseContext(5B) + CopyPaste(42 02 seq type flag) + Trailer(34 seq mac4 mac5)>`
    let bloom = generate_account_hash(&bundle.user_fingerprint, now_epoch_ms());
    let copy_ltv = mcf_clipboard::copy_paste_ltv_entry(&handler);
    let ltv_adv = mcf_transport::build_command_adv_payload(
        &bundle.user_fingerprint,
        &bloom.legacy_account_hash,
        &local_mac,
        handler.sequence_number,
        &[copy_ltv],
    )?;
    let mut seq = 1i32;

    match (peer, bt_peer) {
        (Some(peer_str), None) => {
            let addr: SocketAddr = peer_str.parse().context("invalid --peer socket address")?;
            let mut conn =
                McfConnection::connect_and_auth(addr, config, peer_allowed(&bundle, allow_any_peer))
                    .await?;
            send_clip_command_with_adv(&mut conn, seq, &notify_cmd, ltv_adv).await?;
            println!(
                "Sent CopyPaste NOTIFY (seq={}, ltv={}) to {} over TCP, waiting up to {}s...",
                handler.sequence_number,
                hex::encode_upper(handler.encode_ltv_record()),
                addr,
                timeout_secs
            );
            wait_clip_reply(&mut engine, &mut conn, &mut seq, timeout_secs).await;
        }
        (None, Some(mac)) => {
            let mut conn =
                connect_rfcomm_and_auth(&mac, config, peer_allowed(&bundle, allow_any_peer)).await?;
            send_clip_command_with_adv(&mut conn, seq, &notify_cmd, ltv_adv).await?;
            println!(
                "Sent CopyPaste NOTIFY (seq={}, ltv={}) to {} over BT RFCOMM, waiting up to {}s...",
                handler.sequence_number,
                hex::encode_upper(handler.encode_ltv_record()),
                mac,
                timeout_secs
            );
            wait_clip_reply(&mut engine, &mut conn, &mut seq, timeout_secs).await;
        }
        _ => bail!("specify exactly one of --peer <ip:port> or --bt-peer <AA:BB:CC:DD:EE:FF>"),
    }
    Ok(())
}

async fn wait_clip_reply<B, S>(
    engine: &mut ClipboardEngine<B>,
    conn: &mut McfConnection<S>,
    seq: &mut i32,
    timeout_secs: u64,
) where
    B: ClipboardBackend,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let result = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        step_connection(engine, conn, seq),
    )
    .await;

    match result {
        Ok(Ok(actions)) => {
            log_actions(&actions);
            println!("Clip metadata exchange completed.");
        }
        Ok(Err(e)) => warn!(error = %e, "Peer closed connection after NOTIFY"),
        Err(_) => println!("Timed out waiting for peer GET_CLIP_METADATA."),
    }
}

fn log_actions(actions: &[ClipboardAction]) {
    for action in actions {
        match action {
            ClipboardAction::SendCommand(cmd) => {
                info!(cmd_id = cmd.command_id, "Sent CopyPaste reply command");
            }
            ClipboardAction::RemoteClipApplied { clip_id, contract } => {
                info!(clip_id, clip_type = %contract.clip_type, "Applied remote clipboard");
            }
            ClipboardAction::RemoteNeedsDownload {
                clip_id,
                expected_size,
            } => {
                info!(
                    clip_id,
                    expected_size, "Remote clip exceeds 20 KiB inline limit (Phase 2 TCP_DATA)"
                );
            }
            ClipboardAction::RemoteImageAvailable { clip_id, contract } => {
                info!(
                    clip_id,
                    files = contract.files.len(),
                    "Remote image clip metadata received (initiating Phase 2 data channel)"
                );
            }
            ClipboardAction::OpenChannelRequested { clip_id } => {
                info!(clip_id, "Peer requested OpenChannel (6) for local image clip");
            }
            ClipboardAction::OpenChannelResponded { result } => {
                info!(?result, "Peer responded to OpenChannel (6)");
            }
        }
    }
}

/// Maps a BLE RPA event (`ev.bt_mac_hint` from TLV `0x34`) to a paired BT Classic MAC
/// in `known_bt_peers` (checking bytes `[3..5]` as used by One UI and `[4..6]` as fallback).
fn resolve_bt_peer_mac(
    ev: &mcf_transport::BleMcfEvent,
    known_bt_peers: &[String],
) -> Option<String> {
    if let Some(hint) = ev.bt_mac_hint {
        for peer in known_bt_peers {
            if let Ok(mac) = parse_bt_mac(peer) {
                if (mac[3] == hint[0] && mac[4] == hint[1])
                    || (mac[4] == hint[0] && mac[5] == hint[1])
                {
                    return Some(peer.clone());
                }
            }
        }
    }
    if known_bt_peers.len() == 1 {
        return Some(known_bt_peers[0].clone());
    }
    None
}
