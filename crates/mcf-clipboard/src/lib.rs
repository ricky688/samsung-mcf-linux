//! Samsung Continue Apps — Copy & Paste (CDCP, `HandlerId = 2`) protocol and Linux clipboard backends.

pub mod backend;
pub mod ble_ltv;
pub mod contract;
pub mod data_channel;
pub mod session;
pub mod transport_bridge;
pub mod types;

pub use backend::{
    image_file_name_for_mime, image_mime_for_file_name, ClipboardBackend, ClipboardContent,
    ClipboardWatcher, MockClipboardBackend, SystemClipboardBackend, WaylandBackend, X11Backend,
    MAX_IMAGE_BYTES,
};
pub use ble_ltv::CopyPasteHandler;
pub use contract::{
    CdcpFileContract, ClipboardSyncDataContract, FileDataContract, TYPE_FILE, TYPE_HTML,
    TYPE_IMAGE, TYPE_TEXT,
};
pub use data_channel::{
    build_data_channel_request_command, build_download_finish_request,
    build_download_finish_response, build_open_channel_request, build_open_channel_response,
    build_set_file_uri_request, build_set_file_uri_response, download_file_over_data_channel,
    upload_file_over_data_channel, FILE_CHUNK_SIZE,
};
pub use session::{
    build_get_clip_metadata_request, build_get_clip_metadata_response, build_notify_command,
    ClipboardAction, ClipboardEngine, LocalClipEntry,
};
pub use transport_bridge::{
    build_copy_paste_ext_adv, copy_paste_ltv_entry, send_clip_command, send_clip_command_with_adv,
    step_connection, step_connection_with_adv,
};
pub use types::{
    ClipboardError, CopyPasteClipDataType, CopyPasteCommand, CopyPasteFlag, CopyPasteResultCode,
    CLIP_VALIDITY_MS, COMM_CMD_DATA_CHANNEL_REQUEST, COMMON_RESULT_FILE_FOUND,
    COMMON_RESULT_FILE_NOT_FOUND, COMMON_RESULT_SUCCESS, COPY_PASTE_HANDLER_ID,
    COPY_PASTE_SESSION_APP_ID, EVENT_CONTEXT_DATA_TYPE, EXCEED_THRESHOLD_BYTES,
};
