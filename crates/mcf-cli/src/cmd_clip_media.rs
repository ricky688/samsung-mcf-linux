//! Phase 2 Copy & Paste screenshot/image transfer over Wi-Fi LAN or concurrent Wi-Fi Direct P2P.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use mcf_clipboard::{
    build_data_channel_request_command, build_open_channel_request, build_open_channel_response,
    download_file_over_data_channel, upload_file_over_data_channel, ClipboardBackend,
    ClipboardEngine, ClipboardSyncDataContract, CopyPasteCommand, CopyPasteResultCode,
    COMM_CMD_DATA_CHANNEL_REQUEST, COPY_PASTE_SESSION_APP_ID,
};
use mcf_proto::{Command, CommandType, HandlerId};
use mcf_storage::{
    build_client_connect_command_with_role, build_client_disconnect_command,
    build_create_network_response_command, build_p2p_offer_ap_info, detect_local_wifi_ap_info,
    ApInfo, CreateNetworkInfo, WpaGoP2pDriver, CLIENT_CMD_CONNECT, CLIENT_CMD_CREATE_NETWORK,
    NETWORK_ROLE_GROUP_CLIENT, NETWORK_ROLE_GROUP_OWNER, NETWORK_ROLE_STA, NETWORK_TOPOLOGY_MESH,
    NETWORK_TYPE_WIFI_LAN,
};
use mcf_transport::{AuthConfig, McfConnection, McfTcpServer};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{info, warn};

use crate::cmd_keys::now_epoch_ms;

fn build_client_connect_response(app_id: u8, net_type: u8, result_code: u8, extra: &str) -> Command {
    let extra_bytes = extra.as_bytes();
    let mut payload = Vec::with_capacity(3 + extra_bytes.len());
    payload.push(app_id);
    payload.push(net_type);
    payload.push(result_code);
    payload.extend_from_slice(extra_bytes);
    Command {
        command_id: CLIENT_CMD_CONNECT,
        cmd_type: CommandType::Response as i32,
        payload,
    }
}

async fn bind_data_tcp_server() -> Result<(McfTcpServer, u16)> {
    let srv = match McfTcpServer::bind("0.0.0.0:1764").await {
        Ok(s) => s,
        Err(_) => McfTcpServer::bind("0.0.0.0:0").await?,
    };
    let port = srv.local_port()?;
    Ok((srv, port))
}

fn same_subnet(a: &ApInfo, b: &ApInfo) -> bool {
    let a_sub = a
        .array
        .as_ref()
        .and_then(|v| v.first())
        .and_then(|n| n.subnet.as_deref());
    let b_sub = b
        .array
        .as_ref()
        .and_then(|v| v.first())
        .and_then(|n| n.subnet.as_deref());
    matches!((a_sub, b_sub), (Some(x), Some(y)) if !x.is_empty() && x == y)
}

/// Direction A (Galaxy -> Linux): negotiates `OpenChannel (6)` + Wi-Fi LAN / P2P +
/// `Communication::DATA_CHANNEL_REQUEST (2)` over the existing RFCOMM `conn`, downloads the
/// image over an authenticated TCP `ProtoData` data channel, and writes it to the Linux clipboard.
pub async fn download_remote_image<B, S>(
    engine: &mut ClipboardEngine<B>,
    conn: &mut McfConnection<S>,
    seq: &mut i32,
    clip_id: u8,
    contract: &ClipboardSyncDataContract,
    auth_config: AuthConfig,
) -> Result<()>
where
    B: ClipboardBackend,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let file = contract
        .files
        .first()
        .context("remote IMAGE contract has empty files[]")?;
    info!(
        clip_id,
        file_name = %file.file_name,
        file_length = file.file_length,
        uri = %file.original_uri,
        "Starting Phase 2 remote image download"
    );

    *seq = seq.wrapping_add(1);
    conn.send_command(
        HandlerId::CopyPaste,
        *seq,
        &build_open_channel_request(clip_id),
    )
    .await?;

    let (tcp_srv, tcp_port) = bind_data_tcp_server().await?;
    let mut local_ip = detect_local_wifi_ap_info(tcp_port, NETWORK_ROLE_STA as i32).ip;
    let mut started_p2p = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(35);

    let open_ok = loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            if started_p2p {
                WpaGoP2pDriver::stop_go();
            }
            bail!("timeout waiting for OpenChannel response from Galaxy phone");
        }
        let (pkt, cmd) = tokio::time::timeout(rem, conn.recv_command())
            .await
            .context("timeout waiting for OpenChannel/ClientConnect")??;

        if pkt.handler_id == HandlerId::Client as i32
            && cmd.command_id == CLIENT_CMD_CONNECT
            && cmd.cmd_type == CommandType::Request as i32
        {
            let app_id = cmd.payload.first().copied().unwrap_or(COPY_PASTE_SESSION_APP_ID);
            let nt = cmd.payload.get(1).copied().unwrap_or(NETWORK_TYPE_WIFI_LAN);
            let extra = if cmd.payload.len() > 4 {
                String::from_utf8_lossy(&cmd.payload[4..]).into_owned()
            } else {
                String::new()
            };
            let peer_ap = serde_json::from_str::<ApInfo>(&extra).ok();
            let lan_ap = detect_local_wifi_ap_info(tcp_port, NETWORK_ROLE_STA as i32);

            let reply_ap = match peer_ap.as_ref() {
                Some(peer) if lan_ap.ip.is_some() && same_subnet(&lan_ap, peer) => {
                    local_ip = lan_ap.ip.clone();
                    lan_ap
                }
                _ => {
                    let go = tokio::task::spawn_blocking(|| WpaGoP2pDriver::start_go(2437))
                        .await
                        .context("P2P GO task panicked")??;
                    started_p2p = true;
                    local_ip = Some(go.local_ip.clone());
                    let mut p2p_ap = build_p2p_offer_ap_info(tcp_port, NETWORK_ROLE_GROUP_OWNER as i32);
                    p2p_ap.ip = Some(go.local_ip);
                    if let Some(ref mac) = go.mac {
                        p2p_ap.id = Some(mac.clone());
                        if let Some(ref mut arr) = p2p_ap.net_array {
                            for n in arr.iter_mut() {
                                n.mac = Some(mac.clone());
                                n.id = Some(mac.clone());
                            }
                        }
                    }
                    p2p_ap
                }
            };
            let resp_json = serde_json::to_string(&reply_ap)?;
            *seq = seq.wrapping_add(1);
            conn.send_command(
                HandlerId::Client,
                *seq,
                &build_client_connect_response(app_id, nt, 1, &resp_json),
            )
            .await?;
        } else if pkt.handler_id == HandlerId::Client as i32
            && cmd.command_id == CLIENT_CMD_CREATE_NETWORK
            && cmd.cmd_type == CommandType::Request as i32
        {
            let go = tokio::task::spawn_blocking(|| WpaGoP2pDriver::start_go(2437))
                .await
                .context("P2P GO task panicked")??;
            started_p2p = true;
            local_ip = Some(go.local_ip.clone());
            let resp_info = CreateNetworkInfo {
                net_type: Some("p2p".into()),
                ip: Some(go.local_ip),
                subnet: Some(go.subnet),
                mac: go.mac,
                ssid: go.ssid,
                frq: 2437,
                role: Some(NETWORK_ROLE_GROUP_OWNER as i32),
                ..Default::default()
            };
            let resp_cmd = build_create_network_response_command(COPY_PASTE_SESSION_APP_ID, &resp_info)?;
            *seq = seq.wrapping_add(1);
            conn.send_command(HandlerId::Client, *seq, &resp_cmd).await?;
        } else if pkt.handler_id == HandlerId::CopyPaste as i32
            && cmd.command_id == CopyPasteCommand::OpenChannel as i32
            && cmd.cmd_type == CommandType::Response as i32
        {
            let code = cmd.payload.first().copied().unwrap_or(0);
            break code == CopyPasteResultCode::OpenChannelSuccess as u8;
        }
    };

    if !open_ok {
        if started_p2p {
            WpaGoP2pDriver::stop_go();
        }
        bail!("Galaxy phone rejected CopyPaste OpenChannel request");
    }

    let ip_str = local_ip.unwrap_or_else(|| "192.168.49.1".to_string());
    let channel_name = format!("CH_{}", now_epoch_ms());
    let mut dc_ap = detect_local_wifi_ap_info(tcp_port, NETWORK_ROLE_STA as i32);
    dc_ap.ip = Some(ip_str.clone());
    dc_ap.pt = tcp_port;
    dc_ap.channel_name = Some(channel_name.clone());
    dc_ap.handler_id = Some(HandlerId::CopyPaste as i32);
    dc_ap.net_array = None;
    let dc_json = serde_json::to_string(&dc_ap)?;
    info!(ip = %ip_str, port = tcp_port, channel = %channel_name, "Sending DATA_CHANNEL_REQUEST for image download");
    *seq = seq.wrapping_add(1);
    conn.send_command(
        HandlerId::Communication,
        *seq,
        &build_data_channel_request_command(&dc_json),
    )
    .await?;

    let result = async {
        let (stream, remote) = tokio::time::timeout(Duration::from_secs(20), tcp_srv.accept())
            .await
            .context("timeout waiting for Galaxy phone to connect to image data channel")??;
        info!(%remote, "Galaxy phone connected to image data channel");
        let mut data_conn = McfConnection::accept_and_auth(stream, auth_config, |_| true).await?;
        let bytes = download_file_over_data_channel(
            &mut data_conn,
            clip_id,
            &file.original_uri,
            file.file_length.max(0) as usize,
        )
        .await?;
        data_conn.shutdown().await;
        engine.apply_remote_image(&file.file_name, bytes.clone())?;
        info!(
            clip_id,
            file_name = %file.file_name,
            bytes = bytes.len(),
            "Applied remote Galaxy image/screenshot to Linux clipboard"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;

    *seq = seq.wrapping_add(1);
    let _ = conn
        .send_command(
            HandlerId::Client,
            *seq,
            &build_client_disconnect_command(COPY_PASTE_SESSION_APP_ID),
        )
        .await;
    if started_p2p {
        WpaGoP2pDriver::stop_go();
    }
    result
}

/// Direction B (Linux -> Galaxy): when the Galaxy phone sends `OpenChannel (6)` Request for
/// our cached local image clip, coordinates Wi-Fi LAN / P2P (`ClientConnect(appId=102)`),
/// replies `OpenChannelSuccess (10)`, waits for the phone's `DATA_CHANNEL_REQUEST (2)`,
/// connects to the phone's TCP data channel, and streams encrypted 512 KiB image chunks.
pub async fn upload_local_image<B, S>(
    engine: &ClipboardEngine<B>,
    conn: &mut McfConnection<S>,
    seq: &mut i32,
    clip_id: u8,
    auth_config: AuthConfig,
) -> Result<()>
where
    B: ClipboardBackend,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(entry) = engine.current_local_clip() else {
        *seq = seq.wrapping_add(1);
        let _ = conn
            .send_command(
                HandlerId::CopyPaste,
                *seq,
                &build_open_channel_response(CopyPasteResultCode::OpenChannelFail),
            )
            .await;
        bail!("no local clip available for OpenChannel({clip_id})");
    };
    let Some((ref uri, ref file_name, ref bytes)) = entry.image_payload else {
        *seq = seq.wrapping_add(1);
        let _ = conn
            .send_command(
                HandlerId::CopyPaste,
                *seq,
                &build_open_channel_response(CopyPasteResultCode::OpenChannelFail),
            )
            .await;
        bail!("local clip {clip_id} is not an image");
    };
    info!(
        clip_id,
        file_name = %file_name,
        bytes = bytes.len(),
        "Serving local Linux screenshot/image to Galaxy phone"
    );

    // Bind a local TCP listener BEFORE sending ClientConnect(appId=102) so the Galaxy phone's
    // TcpConnectionVerifier reachability probe succeeds instead of getting Connection Refused.
    let (_probe_srv, probe_port) = bind_data_tcp_server().await?;
    let mut started_p2p = false;
    let lan_ap = detect_local_wifi_ap_info(probe_port, NETWORK_ROLE_GROUP_CLIENT as i32);
    let ap_info = if lan_ap.ip.is_some() {
        lan_ap
    } else {
        let go = tokio::task::spawn_blocking(|| WpaGoP2pDriver::start_go(2437))
            .await
            .context("P2P GO task panicked")??;
        started_p2p = true;
        let mut p2p = build_p2p_offer_ap_info(probe_port, NETWORK_ROLE_GROUP_OWNER as i32);
        p2p.ip = Some(go.local_ip);
        if let Some(ref mac) = go.mac {
            p2p.id = Some(mac.clone());
            if let Some(ref mut arr) = p2p.net_array {
                for n in arr.iter_mut() {
                    n.mac = Some(mac.clone());
                    n.id = Some(mac.clone());
                }
            }
        }
        p2p
    };
    let ap_json = serde_json::to_string(&ap_info)?;
    *seq = seq.wrapping_add(1);
    conn.send_command(
        HandlerId::Client,
        *seq,
        &build_client_connect_command_with_role(
            COPY_PASTE_SESSION_APP_ID,
            NETWORK_TYPE_WIFI_LAN,
            NETWORK_ROLE_GROUP_CLIENT,
            NETWORK_TOPOLOGY_MESH,
            &ap_json,
        ),
    )
    .await?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(35);
    let mut connected = false;
    let mut peer_dc_ap: Option<ApInfo> = None;

    while peer_dc_ap.is_none() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            if started_p2p {
                WpaGoP2pDriver::stop_go();
            }
            bail!("timeout waiting for ClientConnect/DATA_CHANNEL_REQUEST from Galaxy phone");
        }
        let (pkt, cmd) = tokio::time::timeout(rem, conn.recv_command())
            .await
            .context("timeout waiting for image upload channel setup")??;

        if pkt.handler_id == HandlerId::Client as i32
            && cmd.command_id == CLIENT_CMD_CREATE_NETWORK
            && cmd.cmd_type == CommandType::Request as i32
        {
            let go = tokio::task::spawn_blocking(|| WpaGoP2pDriver::start_go(2437))
                .await
                .context("P2P GO task panicked")??;
            started_p2p = true;
            let resp_info = CreateNetworkInfo {
                net_type: Some("p2p".into()),
                ip: Some(go.local_ip),
                subnet: Some(go.subnet),
                mac: go.mac,
                ssid: go.ssid,
                frq: 2437,
                role: Some(NETWORK_ROLE_GROUP_OWNER as i32),
                ..Default::default()
            };
            let resp_cmd =
                build_create_network_response_command(COPY_PASTE_SESSION_APP_ID, &resp_info)?;
            *seq = seq.wrapping_add(1);
            conn.send_command(HandlerId::Client, *seq, &resp_cmd).await?;
        } else if pkt.handler_id == HandlerId::Client as i32
            && cmd.command_id == CLIENT_CMD_CONNECT
            && cmd.cmd_type == CommandType::Response as i32
            && !connected
        {
            connected = true;
            *seq = seq.wrapping_add(1);
            conn.send_command(
                HandlerId::CopyPaste,
                *seq,
                &build_open_channel_response(CopyPasteResultCode::OpenChannelSuccess),
            )
            .await?;
            info!(clip_id, "Sent OpenChannelSuccess (10), awaiting peer DATA_CHANNEL_REQUEST");
        } else if pkt.handler_id == HandlerId::Communication as i32
            && cmd.command_id == COMM_CMD_DATA_CHANNEL_REQUEST
        {
            let raw = String::from_utf8_lossy(&cmd.payload);
            info!(raw = %raw, "Received peer DATA_CHANNEL_REQUEST for image upload");
            peer_dc_ap = serde_json::from_str::<ApInfo>(&raw).ok();
        }
    }

    let dc_ap = peer_dc_ap.context("peer DATA_CHANNEL_REQUEST missing valid APInfo JSON")?;
    let peer_ip = dc_ap
        .ip
        .or_else(|| {
            dc_ap
                .array
                .as_ref()
                .and_then(|a| a.first())
                .and_then(|n| n.ip.clone())
        })
        .context("peer DATA_CHANNEL_REQUEST missing IP")?;
    let peer_port = dc_ap.pt;
    let channel_name = dc_ap
        .channel_name
        .unwrap_or_else(|| format!("CH_{}", now_epoch_ms()));
    let addr: SocketAddr = format!("{peer_ip}:{peer_port}")
        .parse()
        .with_context(|| format!("invalid peer data channel addr {peer_ip}:{peer_port}"))?;

    let result = async {
        info!(%addr, channel = %channel_name, "Connecting to Galaxy phone TCP data channel for image upload");
        let mut data_conn =
            McfConnection::connect_data_channel(addr, auth_config, channel_name, |_| true).await?;
        upload_file_over_data_channel(&mut data_conn, clip_id, uri, file_name, bytes).await?;
        data_conn.shutdown().await;
        Ok::<(), anyhow::Error>(())
    }
    .await;

    *seq = seq.wrapping_add(1);
    let _ = conn
        .send_command(
            HandlerId::Client,
            *seq,
            &build_client_disconnect_command(COPY_PASTE_SESSION_APP_ID),
        )
        .await;
    if started_p2p {
        WpaGoP2pDriver::stop_go();
    }
    if let Err(ref e) = result {
        warn!(clip_id, error = %e, "Local image upload failed");
    }
    result
}
