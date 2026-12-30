//! Samsung Continue Apps — Copy & Paste (CDCP, `HandlerId = 2`) protocol and Linux clipboard backends.

pub mod backend;
pub mod ble_ltv;
pub mod contract;
pub mod session;
pub mod transport_bridge;
pub mod types;

pub use backend::{
    ClipboardBackend, ClipboardContent, ClipboardWatcher, MockClipboardBackend,
    SystemClipboardBackend, WaylandBackend, X11Backend,
};
pub use ble_ltv::CopyPasteHandler;
pub use contract::{
    CdcpFileContract, ClipboardSyncDataContract, FileDataContract, TYPE_FILE, TYPE_HTML,
    TYPE_IMAGE, TYPE_TEXT,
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
    CLIP_VALIDITY_MS, COPY_PASTE_HANDLER_ID, EVENT_CONTEXT_DATA_TYPE, EXCEED_THRESHOLD_BYTES,
};
