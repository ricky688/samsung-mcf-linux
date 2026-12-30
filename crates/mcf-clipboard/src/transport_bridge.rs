use mcf_proto::{Command, HandlerId};
use mcf_transport::{build_ext_adv_payload, BleLtvEntry, McfConnection};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::backend::ClipboardBackend;
use crate::ble_ltv::CopyPasteHandler;
use crate::session::{ClipboardAction, ClipboardEngine};
use crate::types::{ClipboardError, EVENT_CONTEXT_DATA_TYPE};

/// Converts a `CopyPasteHandler` into an `mcf_transport::BleLtvEntry` (`DataType = 0x02`).
pub fn copy_paste_ltv_entry(handler: &CopyPasteHandler) -> BleLtvEntry {
    BleLtvEntry::new(
        EVENT_CONTEXT_DATA_TYPE,
        handler.encode_event_context().to_vec(),
    )
}

/// Builds a full Samsung `0x0075` BLE Extended Advertisement payload carrying a Copy & Paste event.
pub fn build_copy_paste_ext_adv(
    fp_checksum: u8,
    ex_account_hash: &[u8; 8],
    is_family: bool,
    handler: &CopyPasteHandler,
) -> Result<Vec<u8>, ClipboardError> {
    let entry = copy_paste_ltv_entry(handler);
    Ok(build_ext_adv_payload(
        fp_checksum,
        ex_account_hash,
        is_family,
        &[entry],
    )?)
}

/// Sends a `HandlerId::CopyPaste` command with optional raw BLE LTV `adv_payload`
/// (required on `CopyPasteCommand::Notify` so the peer learns `sequence_number`, `clip_type`, and `flag`).
pub async fn send_clip_command_with_adv<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut McfConnection<S>,
    seq: i32,
    cmd: &Command,
    adv_payload: Vec<u8>,
) -> Result<(), ClipboardError> {
    conn.send_command_with_adv(HandlerId::CopyPaste, seq, cmd, adv_payload)
        .await?;
    Ok(())
}

/// Sends a `HandlerId::CopyPaste` command over an authenticated `McfConnection` (TCP or RFCOMM).
pub async fn send_clip_command<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut McfConnection<S>,
    seq: i32,
    cmd: &Command,
) -> Result<(), ClipboardError> {
    send_clip_command_with_adv(conn, seq, cmd, Vec::new()).await
}

/// Receives one command from an authenticated `McfConnection` (TCP or RFCOMM), dispatches it
/// through `ClipboardEngine` if `handler_id == HandlerId::CopyPaste`, and sends any reply command.
pub async fn step_connection<B: ClipboardBackend, S: AsyncRead + AsyncWrite + Unpin>(
    engine: &mut ClipboardEngine<B>,
    conn: &mut McfConnection<S>,
    next_seq: &mut i32,
) -> Result<Vec<ClipboardAction>, ClipboardError> {
    step_connection_with_adv(engine, conn, next_seq, None).await
}

/// Same as `step_connection`, plus decodes `CommandPacket.adv_payload` using `user_fingerprint`
/// so incoming `CopyPasteCommand::Notify` packets automatically trigger `GET_CLIP_METADATA`.
pub async fn step_connection_with_adv<B: ClipboardBackend, S: AsyncRead + AsyncWrite + Unpin>(
    engine: &mut ClipboardEngine<B>,
    conn: &mut McfConnection<S>,
    next_seq: &mut i32,
    user_fingerprint: Option<&str>,
) -> Result<Vec<ClipboardAction>, ClipboardError> {
    let (pkt, cmd) = conn.recv_command().await?;
    if pkt.handler_id != HandlerId::CopyPaste as i32 {
        return Ok(Vec::new());
    }
    let mut actions = engine.handle_command(&cmd)?;

    if let Some(fp) = user_fingerprint {
        if !pkt.adv_payload.is_empty() {
            if let Ok(ltvs) = mcf_transport::decode_command_adv_ltvs(fp, &pkt.adv_payload) {
                for ltv in ltvs {
                    if ltv.data_type == EVENT_CONTEXT_DATA_TYPE {
                        if let Ok(handler) = CopyPasteHandler::decode_event_context(&ltv.value) {
                            if let Some(req) = engine.on_remote_ble_event(&handler) {
                                actions.push(ClipboardAction::SendCommand(req));
                            }
                        }
                    }
                }
            }
        }
    }

    for action in &actions {
        if let ClipboardAction::SendCommand(reply) = action {
            *next_seq = next_seq.wrapping_add(1);
            conn.send_command(HandlerId::CopyPaste, *next_seq, reply)
                .await?;
        }
    }
    Ok(actions)
}
