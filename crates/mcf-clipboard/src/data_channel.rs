//! Phase 2 Copy & Paste (`HandlerId = 2`) data-channel packet builders and
//! encrypted `ProtoData` (`CommandPacket` + `Chunk`) image upload/download engines.

use std::time::Duration;

use mcf_proto::{Command, CommandType, HandlerId, ProtoData};
use mcf_transport::McfConnection;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info, warn};

use crate::backend::MAX_IMAGE_BYTES;
use crate::contract::FileDataContract;
use crate::types::{
    ClipboardError, CopyPasteCommand, CopyPasteResultCode, COMM_CMD_DATA_CHANNEL_REQUEST,
    COMMON_RESULT_FILE_FOUND, COMMON_RESULT_SUCCESS,
};

/// 512 KiB chunk size matching `CopyPasteFileUploader.StartReaderAndEncryptionRunner` (`0x80000`).
pub const FILE_CHUNK_SIZE: usize = 0x80000;

/// Builds `CopyPasteCommand::OpenChannel (6)` Request (`[clip_id]`).
pub fn build_open_channel_request(clip_id: u8) -> Command {
    Command {
        command_id: CopyPasteCommand::OpenChannel as i32,
        cmd_type: CommandType::Request as i32,
        payload: vec![clip_id],
    }
}

/// Builds `CopyPasteCommand::OpenChannel (6)` Response (`[result_code]`).
pub fn build_open_channel_response(result: CopyPasteResultCode) -> Command {
    Command {
        command_id: CopyPasteCommand::OpenChannel as i32,
        cmd_type: CommandType::Response as i32,
        payload: vec![result as u8],
    }
}

/// Builds `CopyPasteCommand::SetFileUri (5)` Request (`utf8(uri)`).
pub fn build_set_file_uri_request(uri: &str) -> Command {
    Command {
        command_id: CopyPasteCommand::SetFileUri as i32,
        cmd_type: CommandType::Request as i32,
        payload: uri.as_bytes().to_vec(),
    }
}

/// Builds `CopyPasteCommand::SetFileUri (5)` Response (`[result, size_be_8bytes]`).
pub fn build_set_file_uri_response(result: u8, file_size: u64) -> Command {
    let mut payload = Vec::with_capacity(9);
    payload.push(result);
    payload.extend_from_slice(&file_size.to_be_bytes());
    Command {
        command_id: CopyPasteCommand::SetFileUri as i32,
        cmd_type: CommandType::Response as i32,
        payload,
    }
}

/// Builds `CopyPasteCommand::GetUriList (8)` Response (`[clip_id, result]`).
pub fn build_get_uri_list_response(clip_id: u8, result: u8) -> Command {
    Command {
        command_id: CopyPasteCommand::GetUriList as i32,
        cmd_type: CommandType::Response as i32,
        payload: vec![clip_id, result],
    }
}

/// Builds `CopyPasteCommand::DownloadFinish (3)` Request (`[clip_id, result]`).
pub fn build_download_finish_request(clip_id: u8, result: CopyPasteResultCode) -> Command {
    Command {
        command_id: CopyPasteCommand::DownloadFinish as i32,
        cmd_type: CommandType::Request as i32,
        payload: vec![clip_id, result as u8],
    }
}

/// Builds `CopyPasteCommand::DownloadFinish (3)` Response (`[clip_id]`).
pub fn build_download_finish_response(clip_id: u8) -> Command {
    Command {
        command_id: CopyPasteCommand::DownloadFinish as i32,
        cmd_type: CommandType::Response as i32,
        payload: vec![clip_id],
    }
}

/// Builds `Communication::DATA_CHANNEL_REQUEST (2)` on `HandlerId::Communication (100)`
/// (`ProtoDataHelper::MakeHanoverPacket`).
pub fn build_data_channel_request_command(ap_info_json: &str) -> Command {
    Command {
        command_id: COMM_CMD_DATA_CHANNEL_REQUEST,
        cmd_type: CommandType::Request as i32,
        payload: ap_info_json.as_bytes().to_vec(),
    }
}

async fn send_proto_command<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut McfConnection<S>,
    seq: &mut i32,
    cmd: &Command,
) -> Result<(), ClipboardError> {
    *seq = seq.wrapping_add(1);
    let pkt = conn
        .auth()
        .encrypt_command_packet(HandlerId::CopyPaste, *seq, cmd)?;
    conn.send_proto_data(&ProtoData {
        command: vec![pkt],
        chunk: Vec::new(),
    })
    .await?;
    Ok(())
}

/// Downloads a single image file over an authenticated MCF `ProtoData` TCP Data Channel
/// (`SetFileUri(5)` -> `SetFileUriResp(0x10, size)` -> encrypted `Chunk`s -> `SetFileUriResp(0x00)` -> `DownloadFinish(3)`).
pub async fn download_file_over_data_channel<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut McfConnection<S>,
    clip_id: u8,
    original_uri: &str,
    expected_size: usize,
) -> Result<Vec<u8>, ClipboardError> {
    let mut seq = 1i32;
    let uri_cmd = build_set_file_uri_request(original_uri);
    send_proto_command(conn, &mut seq, &uri_cmd).await?;
    info!(clip_id, uri = %original_uri, "Sent SET_FILE_URI over MCF data channel");

    let mut total_size = expected_size;
    let mut out = Vec::with_capacity(expected_size.min(MAX_IMAGE_BYTES));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);

    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(ClipboardError::Backend("data channel download timeout".into()));
        }
        let frame = tokio::time::timeout(rem, conn.recv_proto_data())
            .await
            .map_err(|_| ClipboardError::Backend("data channel recv timeout".into()))??;

        for chunk in &frame.chunk {
            let pt = conn.auth().decrypt_chunk(chunk)?;
            if out.len() + pt.len() > MAX_IMAGE_BYTES {
                return Err(ClipboardError::Backend("remote image exceeds 25 MiB limit".into()));
            }
            out.extend_from_slice(&pt);
            debug!(received = out.len(), total = total_size, "Received image chunk");
        }

        let mut finished = false;
        for pkt in &frame.command {
            if pkt.handler_id != HandlerId::CopyPaste as i32 {
                continue;
            }
            let cmd = conn.auth().decrypt_command_packet(pkt)?;
            if cmd.command_id == CopyPasteCommand::SetFileUri as i32
                && cmd.cmd_type == CommandType::Response as i32
            {
                let res = cmd.payload.first().copied().unwrap_or(0xFF);
                if res == COMMON_RESULT_FILE_FOUND && cmd.payload.len() >= 9 {
                    total_size = u64::from_be_bytes(cmd.payload[1..9].try_into().unwrap()) as usize;
                    info!(total_size, "Peer confirmed file found on data channel");
                } else if res == COMMON_RESULT_SUCCESS {
                    finished = true;
                } else {
                    return Err(ClipboardError::Backend(format!(
                        "peer SET_FILE_URI failed with code 0x{res:02X}"
                    )));
                }
            }
        }

        if finished || (total_size > 0 && out.len() >= total_size) {
            let fin = build_download_finish_request(clip_id, CopyPasteResultCode::Success);
            let _ = send_proto_command(conn, &mut seq, &fin).await;
            info!(clip_id, bytes = out.len(), "Completed image download over MCF data channel");
            return Ok(out);
        }
    }
}

/// Serves a local image clip over an authenticated MCF `ProtoData` TCP Data Channel
/// (`SetFileUri(5)` Request -> `SetFileUriResp(0x10, len)` -> encrypted 512 KiB `Chunk`s ->
/// `SetFileUriResp(0x00, 0)` -> `DownloadFinish(3)` Response).
pub async fn upload_file_over_data_channel<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut McfConnection<S>,
    clip_id: u8,
    expected_uri: &str,
    file_name: &str,
    data: &[u8],
) -> Result<(), ClipboardError> {
    let mut seq = 1i32;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);

    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(ClipboardError::Backend("data channel upload timeout".into()));
        }
        let frame = tokio::time::timeout(rem, conn.recv_proto_data())
            .await
            .map_err(|_| ClipboardError::Backend("data channel upload recv timeout".into()))??;

        for pkt in &frame.command {
            if pkt.handler_id != HandlerId::CopyPaste as i32 {
                continue;
            }
            let cmd = conn.auth().decrypt_command_packet(pkt)?;
            if cmd.command_id == CopyPasteCommand::GetUriList as i32
                && cmd.cmd_type == CommandType::Request as i32
            {
                let list = vec![FileDataContract {
                    uri: expected_uri.to_string(),
                    relative_path: file_name.to_string(),
                    is_folder: false,
                    size: data.len() as i64,
                }];
                let json = serde_json::to_string(&list)?;
                info!(clip_id, json = %json, "Serving GET_URI_LIST over data channel");
                let enc_chunk = conn.auth().encrypt_chunk(json.as_bytes())?;
                conn.send_proto_data(&ProtoData {
                    command: Vec::new(),
                    chunk: vec![enc_chunk],
                })
                .await?;
                let resp = build_get_uri_list_response(clip_id, COMMON_RESULT_SUCCESS);
                send_proto_command(conn, &mut seq, &resp).await?;
            } else if cmd.command_id == CopyPasteCommand::SetFileUri as i32
                && cmd.cmd_type == CommandType::Request as i32
            {
                let req_uri = String::from_utf8_lossy(&cmd.payload);
                info!(clip_id, req_uri = %req_uri, bytes = data.len(), "Peer requested image URI over data channel");
                if !expected_uri.is_empty() && req_uri != expected_uri {
                    warn!(expected = %expected_uri, got = %req_uri, "Serving cached local image despite URI mismatch");
                }
                let found = build_set_file_uri_response(COMMON_RESULT_FILE_FOUND, data.len() as u64);
                send_proto_command(conn, &mut seq, &found).await?;

                for piece in data.chunks(FILE_CHUNK_SIZE) {
                    let enc_chunk = conn.auth().encrypt_chunk(piece)?;
                    conn.send_proto_data(&ProtoData {
                        command: Vec::new(),
                        chunk: vec![enc_chunk],
                    })
                    .await?;
                }
                let done = build_set_file_uri_response(COMMON_RESULT_SUCCESS, 0);
                send_proto_command(conn, &mut seq, &done).await?;
                info!(clip_id, bytes = data.len(), "Finished streaming image chunks to peer");
                // Samsung Android may close the data channel immediately or send an optional DownloadFinish(3).
                if let Ok(Ok(fin_frame)) =
                    tokio::time::timeout(Duration::from_secs(1), conn.recv_proto_data()).await
                {
                    for fin_pkt in &fin_frame.command {
                        if fin_pkt.handler_id == HandlerId::CopyPaste as i32 {
                            if let Ok(fin_cmd) = conn.auth().decrypt_command_packet(fin_pkt) {
                                if fin_cmd.command_id == CopyPasteCommand::DownloadFinish as i32
                                    && fin_cmd.cmd_type == CommandType::Request as i32
                                {
                                    let ack = build_download_finish_response(clip_id);
                                    let _ = send_proto_command(conn, &mut seq, &ack).await;
                                }
                            }
                        }
                    }
                }
                return Ok(());
            } else if cmd.command_id == CopyPasteCommand::DownloadFinish as i32
                && cmd.cmd_type == CommandType::Request as i32
            {
                let ack = build_download_finish_response(clip_id);
                let _ = send_proto_command(conn, &mut seq, &ack).await;
                info!(clip_id, "Peer confirmed DownloadFinish on data channel");
                return Ok(());
            }
        }
    }
}
