use std::time::{Duration, Instant};

use mcf_proto::{Command, CommandType};
use tracing::{debug, warn};

use crate::backend::{image_mime_for_file_name, ClipboardBackend, ClipboardContent};
use crate::ble_ltv::CopyPasteHandler;
use crate::contract::{ClipboardSyncDataContract, TYPE_HTML, TYPE_IMAGE, TYPE_TEXT};
use crate::types::{
    ClipboardError, CopyPasteClipDataType, CopyPasteCommand, CopyPasteFlag, CopyPasteResultCode,
    CLIP_VALIDITY_MS, EXCEED_THRESHOLD_BYTES,
};

/// Cached local clip waiting for peer `GET_CLIP_METADATA` requests.
#[derive(Debug, Clone)]
pub struct LocalClipEntry {
    pub sequence: u8,
    pub clip_type: CopyPasteClipDataType,
    pub contract: ClipboardSyncDataContract,
    pub gzip_metadata: Vec<u8>,
    /// Raw bytes for `CopyPasteClipDataType::Image` (`(original_uri, file_name, bytes)`).
    pub image_payload: Option<(String, String, Vec<u8>)>,
    pub created_at: Instant,
}

impl LocalClipEntry {
    pub fn is_expired(&self) -> bool {
        self.created_at.elapsed() >= Duration::from_millis(CLIP_VALIDITY_MS)
    }

    pub fn flag(&self) -> CopyPasteFlag {
        CopyPasteFlag::new(
            false,
            true,
            ClipboardSyncDataContract::exceeds_inline_limit(&self.gzip_metadata),
        )
    }

    pub fn ble_handler(&self) -> CopyPasteHandler {
        CopyPasteHandler::new(self.sequence, self.clip_type, self.flag())
    }
}

/// Output action produced by `ClipboardEngine`.
#[derive(Debug, Clone, PartialEq)]
pub enum ClipboardAction {
    /// Send an MCF `Command` on `HandlerId::CopyPaste (2)`.
    SendCommand(Command),
    /// Remote clip was fetched inline and applied to the local clipboard backend.
    RemoteClipApplied {
        clip_id: u8,
        contract: ClipboardSyncDataContract,
    },
    /// Remote clip metadata is `>= 20 KiB` and requires Phase 2 `OPEN_CHANNEL` / `TCP_DATA`.
    RemoteNeedsDownload { clip_id: u8, expected_size: u64 },
    /// Remote clip is `TYPE_IMAGE` and requires Phase 2 `OPEN_CHANNEL` + TCP Data Channel download.
    RemoteImageAvailable {
        clip_id: u8,
        contract: ClipboardSyncDataContract,
    },
    /// Peer requested `CopyPasteCommand::OpenChannel (6)` to download our local image clip.
    OpenChannelRequested { clip_id: u8 },
    /// Peer responded to our `CopyPasteCommand::OpenChannel (6)` request.
    OpenChannelResponded { result: CopyPasteResultCode },
}

/// Builds `CopyPasteCommand::Notify (0xFF)` (`ProtoDataHelper.MakeNotifyCopyPacket`).
pub fn build_notify_command() -> Command {
    Command {
        command_id: CopyPasteCommand::Notify as i32,
        cmd_type: CommandType::Notify as i32,
        payload: Vec::new(),
    }
}

/// Builds `CopyPasteCommand::GetClipMetadata (4)` Request (`[clip_id]`).
pub fn build_get_clip_metadata_request(clip_id: u8) -> Command {
    Command {
        command_id: CopyPasteCommand::GetClipMetadata as i32,
        cmd_type: CommandType::Request as i32,
        payload: vec![clip_id],
    }
}

/// Builds `CopyPasteCommand::GetClipMetadata (4)` Response (`[clip_id, result_code, body...]`).
pub fn build_get_clip_metadata_response(
    clip_id: u8,
    result: CopyPasteResultCode,
    body: &[u8],
) -> Command {
    let mut payload = Vec::with_capacity(2 + body.len());
    payload.push(clip_id);
    payload.push(result as u8);
    payload.extend_from_slice(body);
    Command {
        command_id: CopyPasteCommand::GetClipMetadata as i32,
        cmd_type: CommandType::Response as i32,
        payload,
    }
}

/// Phase 1 Copy & Paste (`HandlerId = 2`) state machine.
pub struct ClipboardEngine<B: ClipboardBackend> {
    local_bt_mac: String,
    backend: B,
    next_sequence: u8,
    current_local_clip: Option<LocalClipEntry>,
    last_remote_sequence: Option<u8>,
}

impl<B: ClipboardBackend> ClipboardEngine<B> {
    pub fn new(local_bt_mac: impl Into<String>, backend: B) -> Self {
        Self::with_initial_sequence(local_bt_mac, backend, 1)
    }

    /// Creates a `ClipboardEngine` starting at `initial_sequence` so restarting the daemon
    /// does not collide with a peer's deduplicated `(bt_mac, sequence)` cache.
    pub fn with_initial_sequence(
        local_bt_mac: impl Into<String>,
        backend: B,
        initial_sequence: u8,
    ) -> Self {
        Self {
            local_bt_mac: local_bt_mac.into(),
            backend,
            next_sequence: initial_sequence.max(1),
            current_local_clip: None,
            last_remote_sequence: None,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn current_local_clip(&self) -> Option<&LocalClipEntry> {
        self.current_local_clip.as_ref()
    }

    pub fn last_remote_sequence(&self) -> Option<u8> {
        self.last_remote_sequence
    }

    pub fn mark_remote_sequence(&mut self, seq: u8) {
        self.last_remote_sequence = Some(seq);
    }

    /// Registers a local clipboard update, returning the BLE LTV `CopyPasteHandler`
    /// and the MCF `NOTIFY (0xFF)` command for already-connected peers.
    pub fn on_local_copy(
        &mut self,
        content: ClipboardContent,
    ) -> Result<(CopyPasteHandler, Command), ClipboardError> {
        let (clip_type, contract, image_payload) = match content {
            ClipboardContent::Text(t) => (
                CopyPasteClipDataType::Text,
                ClipboardSyncDataContract::new_text(&self.local_bt_mac, t),
                None,
            ),
            ClipboardContent::Html { text, html } => (
                CopyPasteClipDataType::Html,
                ClipboardSyncDataContract::new_html(&self.local_bt_mac, text, html),
                None,
            ),
            ClipboardContent::Image {
                file_name, bytes, ..
            } => {
                let uri = format!("file:///linux-clip/{file_name}");
                let len = bytes.len() as i64;
                let contract = ClipboardSyncDataContract::new_image(
                    &self.local_bt_mac,
                    uri.clone(),
                    file_name.clone(),
                    len,
                );
                (
                    CopyPasteClipDataType::Uri,
                    contract,
                    Some((uri, file_name, bytes)),
                )
            }
        };
        let gzip_metadata = contract.to_gzip_bytes()?;
        let seq = self.next_sequence;
        self.next_sequence = if seq == u8::MAX { 1 } else { seq + 1 };

        let entry = LocalClipEntry {
            sequence: seq,
            clip_type,
            contract,
            gzip_metadata,
            image_payload,
            created_at: Instant::now(),
        };
        let ble_handler = entry.ble_handler();
        self.current_local_clip = Some(entry);
        Ok((ble_handler, build_notify_command()))
    }

    /// Applies a downloaded Phase 2 remote image directly to the local clipboard backend.
    pub fn apply_remote_image(
        &self,
        file_name: &str,
        bytes: Vec<u8>,
    ) -> Result<(), ClipboardError> {
        let mime = image_mime_for_file_name(file_name).to_string();
        self.backend.set_content(&ClipboardContent::Image {
            mime,
            file_name: file_name.to_string(),
            bytes,
        })
    }

    /// Mirrors `CopyPasteUtils.ProcessCopyEvent`: if a remote BLE `CopyPasteHandler`
    /// announces `TEXT`, `HTML`, or `IMAGE` (`!is_metadata_exceed`), returns a
    /// `GET_CLIP_METADATA` request `Command`.
    pub fn on_remote_ble_event(&mut self, handler: &CopyPasteHandler) -> Option<Command> {
        if self.last_remote_sequence == Some(handler.sequence_number) {
            return None;
        }
        if !handler.flag.is_metadata_exceed
            && matches!(
                handler.clip_data_type,
                CopyPasteClipDataType::Text
                    | CopyPasteClipDataType::Html
                    | CopyPasteClipDataType::Uri
                    | CopyPasteClipDataType::Image
                    | CopyPasteClipDataType::UriList
            )
        {
            self.last_remote_sequence = Some(handler.sequence_number);
            return Some(build_get_clip_metadata_request(handler.sequence_number));
        }
        None
    }

    /// Handles an incoming `HandlerId::CopyPaste (2)` `Command`.
    pub fn handle_command(&mut self, cmd: &Command) -> Result<Vec<ClipboardAction>, ClipboardError> {
        let cp_cmd = CopyPasteCommand::try_from(cmd.command_id)?;
        let cmd_type = CommandType::try_from(cmd.cmd_type)
            .map_err(|_| ClipboardError::InvalidPayload("unknown CommandType"))?;

        match (cp_cmd, cmd_type) {
            (CopyPasteCommand::GetClipMetadata, CommandType::Request) => {
                let clip_id = *cmd
                    .payload
                    .first()
                    .ok_or(ClipboardError::InvalidPayload("GET_CLIP_METADATA req missing clip_id"))?;
                Ok(vec![ClipboardAction::SendCommand(
                    self.build_metadata_response_for(clip_id),
                )])
            }
            (CopyPasteCommand::GetClipMetadata, CommandType::Response) => {
                self.handle_metadata_response(&cmd.payload)
            }
            (CopyPasteCommand::NotifyFamilyCopy, CommandType::Notify) => {
                if cmd.payload.len() >= 3 {
                    let handler = CopyPasteHandler::from_handler_bytes(cmd.payload[0], &cmd.payload[1..3])?;
                    if let Some(req) = self.on_remote_ble_event(&handler) {
                        return Ok(vec![ClipboardAction::SendCommand(req)]);
                    }
                }
                Ok(Vec::new())
            }
            (CopyPasteCommand::OpenChannel, CommandType::Request) => {
                let clip_id = *cmd
                    .payload
                    .first()
                    .ok_or(ClipboardError::InvalidPayload("OPEN_CHANNEL req missing clip_id"))?;
                Ok(vec![ClipboardAction::OpenChannelRequested { clip_id }])
            }
            (CopyPasteCommand::OpenChannel, CommandType::Response) => {
                let code = *cmd
                    .payload
                    .first()
                    .ok_or(ClipboardError::InvalidPayload("OPEN_CHANNEL resp missing result"))?;
                let result = CopyPasteResultCode::try_from(code)?;
                Ok(vec![ClipboardAction::OpenChannelResponded { result }])
            }
            (CopyPasteCommand::Notify, CommandType::Notify) => {
                debug!("received CopyPasteCommand::Notify (0xFF); awaiting BLE/adv sequence or clip_id");
                Ok(Vec::new())
            }
            _ => {
                warn!(command_id = cmd.command_id, cmd_type = cmd.cmd_type, "unhandled CopyPaste command in Phase 1");
                Ok(Vec::new())
            }
        }
    }

    fn build_metadata_response_for(&self, req_clip_id: u8) -> Command {
        let Some(entry) = self.current_local_clip.as_ref() else {
            return build_get_clip_metadata_response(
                req_clip_id,
                CopyPasteResultCode::InvalidClipId,
                &[],
            );
        };
        if entry.sequence != req_clip_id || entry.is_expired() {
            return build_get_clip_metadata_response(
                req_clip_id,
                CopyPasteResultCode::InvalidClipId,
                &[],
            );
        }
        if entry.gzip_metadata.len() >= EXCEED_THRESHOLD_BYTES {
            let size_be = (entry.gzip_metadata.len() as u64).to_be_bytes();
            build_get_clip_metadata_response(
                req_clip_id,
                CopyPasteResultCode::NeedDownload,
                &size_be,
            )
        } else {
            build_get_clip_metadata_response(
                req_clip_id,
                CopyPasteResultCode::MetadataSuccess,
                &entry.gzip_metadata,
            )
        }
    }

    fn handle_metadata_response(
        &mut self,
        payload: &[u8],
    ) -> Result<Vec<ClipboardAction>, ClipboardError> {
        if payload.len() < 2 {
            return Err(ClipboardError::InvalidPayload(
                "GET_CLIP_METADATA response shorter than 2 bytes",
            ));
        }
        let clip_id = payload[0];
        let result = CopyPasteResultCode::try_from(payload[1])?;
        let body = &payload[2..];

        match result {
            CopyPasteResultCode::MetadataSuccess => {
                let contract = ClipboardSyncDataContract::from_gzip_bytes(body)?;
                let is_image_file = contract.clip_type.eq_ignore_ascii_case(TYPE_IMAGE)
                    || (contract.clip_type.eq_ignore_ascii_case(crate::contract::TYPE_FILE)
                        && contract.files.first().is_some_and(|f| {
                            let n = f.file_name.to_ascii_lowercase();
                            n.ends_with(".png")
                                || n.ends_with(".jpg")
                                || n.ends_with(".jpeg")
                                || n.ends_with(".webp")
                                || n.ends_with(".gif")
                        }));
                if is_image_file {
                    return Ok(vec![ClipboardAction::RemoteImageAvailable {
                        clip_id,
                        contract,
                    }]);
                }
                let content = if contract.clip_type.eq_ignore_ascii_case(TYPE_HTML) {
                    ClipboardContent::Html {
                        text: contract.text.clone().unwrap_or_default(),
                        html: contract.html.clone(),
                    }
                } else if contract.clip_type.eq_ignore_ascii_case(TYPE_TEXT) {
                    ClipboardContent::Text(contract.text.clone().unwrap_or_default())
                } else {
                    warn!(clip_type = %contract.clip_type, "skipping unsupported clip type");
                    return Ok(Vec::new());
                };
                self.backend.set_content(&content)?;
                Ok(vec![ClipboardAction::RemoteClipApplied { clip_id, contract }])
            }
            CopyPasteResultCode::NeedDownload => {
                if body.len() < 8 {
                    return Err(ClipboardError::InvalidPayload(
                        "NEED_DOWNLOAD response missing 8-byte big-endian size",
                    ));
                }
                let expected_size = u64::from_be_bytes(body[..8].try_into().unwrap());
                Ok(vec![ClipboardAction::RemoteNeedsDownload {
                    clip_id,
                    expected_size,
                }])
            }
            other => {
                warn!(clip_id, ?other, "GET_CLIP_METADATA returned non-success result");
                Ok(Vec::new())
            }
        }
    }
}
