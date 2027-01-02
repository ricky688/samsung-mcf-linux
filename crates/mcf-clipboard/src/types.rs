use thiserror::Error;

/// Maximum GZip-compressed `ClipboardSyncDataContract` size sent inline in
/// `GET_CLIP_METADATA` (`WindowsMCFCore.MCFCore.Model.MCFClipInfo.EXCEED = 0x5000`).
pub const EXCEED_THRESHOLD_BYTES: usize = 0x5000;

/// Clip validity window in milliseconds (`MCFClipInfo.CLIP_VALIDITY = 0x2BF20`, 3 minutes).
pub const CLIP_VALIDITY_MS: u64 = 0x2BF20;

/// BLE LTV `DataType.EVENT_CONTEXT = 0x02`.
pub const EVENT_CONTEXT_DATA_TYPE: u8 = 0x02;

/// `EventCxtHandlerId.COPY_PASTE = 0x02` (also `HandlerId::CopyPaste = 2`).
pub const COPY_PASTE_HANDLER_ID: u8 = 0x02;

/// `ClipboardSessionTask::get_SessionHandlerId() = 102` (`ClientConnect` appId for CopyPaste Wi-Fi/P2P data channel).
pub const COPY_PASTE_SESSION_APP_ID: u8 = 102;

/// `WindowsMCFCore.MCFCore.Connectivity.Common.Communication.DATA_CHANNEL_REQUEST = 2` (on `HandlerId::Communication = 100`).
pub const COMM_CMD_DATA_CHANNEL_REQUEST: i32 = 2;

/// `MCFCommons.Constants.Continuity.CopyPasteCommonResultCode`
pub const COMMON_RESULT_SUCCESS: u8 = 0x00;
pub const COMMON_RESULT_FILE_FOUND: u8 = 0x10;
pub const COMMON_RESULT_FILE_NOT_FOUND: u8 = 0x11;

#[derive(Debug, Error)]
pub enum ClipboardError {
    #[error("invalid CopyPasteCommand value: {0}")]
    InvalidCommand(i32),
    #[error("invalid CopyPasteResultCode value: {0}")]
    InvalidResultCode(u8),
    #[error("invalid CopyPasteClipDataType value: {0}")]
    InvalidClipDataType(u8),
    #[error("invalid BLE LTV frame: {0}")]
    InvalidLtv(&'static str),
    #[error("invalid command payload: {0}")]
    InvalidPayload(&'static str),
    #[error("gzip compression/decompression failed: {0}")]
    Gzip(#[from] std::io::Error),
    #[error("JSON serialization/deserialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("clipboard backend error: {0}")]
    Backend(String),
    #[error("transport error: {0}")]
    Transport(#[from] mcf_transport::TransportError),
}

/// `WindowsMCFCore.MCFCore.Connectivity.Common.CopyPasteCommand`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CopyPasteCommand {
    GetClip = 1,
    Download = 2,
    DownloadFinish = 3,
    GetClipMetadata = 4,
    SetFileUri = 5,
    OpenChannel = 6,
    MetadataUpdated = 7,
    GetUriList = 8,
    NotifyFamilyCopy = 9,
    Notify = 0xFF,
}

impl TryFrom<i32> for CopyPasteCommand {
    type Error = ClipboardError;
    fn try_from(v: i32) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::GetClip),
            2 => Ok(Self::Download),
            3 => Ok(Self::DownloadFinish),
            4 => Ok(Self::GetClipMetadata),
            5 => Ok(Self::SetFileUri),
            6 => Ok(Self::OpenChannel),
            7 => Ok(Self::MetadataUpdated),
            8 => Ok(Self::GetUriList),
            9 => Ok(Self::NotifyFamilyCopy),
            0xFF => Ok(Self::Notify),
            other => Err(ClipboardError::InvalidCommand(other)),
        }
    }
}

/// `MCFCommons.Constants.Continuity.CopyPasteResultCode`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CopyPasteResultCode {
    Success = 1,
    Fail = 2,
    InvalidCmdId = 3,
    InvalidClipId = 4,
    InvalidParam = 5,
    NotEnoughStorage = 6,
    NeedDownload = 7,
    MetadataSuccess = 8,
    MetadataFail = 9,
    OpenChannelSuccess = 10,
    OpenChannelFail = 11,
}

impl TryFrom<u8> for CopyPasteResultCode {
    type Error = ClipboardError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::Success),
            2 => Ok(Self::Fail),
            3 => Ok(Self::InvalidCmdId),
            4 => Ok(Self::InvalidClipId),
            5 => Ok(Self::InvalidParam),
            6 => Ok(Self::NotEnoughStorage),
            7 => Ok(Self::NeedDownload),
            8 => Ok(Self::MetadataSuccess),
            9 => Ok(Self::MetadataFail),
            10 => Ok(Self::OpenChannelSuccess),
            11 => Ok(Self::OpenChannelFail),
            other => Err(ClipboardError::InvalidResultCode(other)),
        }
    }
}

/// `MCFCommons.Models.LTV.EventContext.Handler.CopyPasteClipDataType`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CopyPasteClipDataType {
    Invalid = 0,
    Text = 1,
    Html = 2,
    Uri = 3,
    Image = 4,
    UriList = 5,
}

impl TryFrom<u8> for CopyPasteClipDataType {
    type Error = ClipboardError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Self::Invalid),
            1 => Ok(Self::Text),
            2 => Ok(Self::Html),
            3 => Ok(Self::Uri),
            4 => Ok(Self::Image),
            5 => Ok(Self::UriList),
            other => Err(ClipboardError::InvalidClipDataType(other)),
        }
    }
}

/// `MCFCommons.Models.LTV.EventContext.Handler.CopyPasteFlag`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CopyPasteFlag {
    pub exceed: bool,
    pub has_metadata: bool,
    pub is_metadata_exceed: bool,
}

impl CopyPasteFlag {
    pub const EXCEED_FLAG: u8 = 0x01;
    pub const METADATA_FLAG: u8 = 0x02;
    pub const METADATA_EXCEED_FLAG: u8 = 0x04;

    pub const fn new(exceed: bool, has_metadata: bool, is_metadata_exceed: bool) -> Self {
        Self {
            exceed,
            has_metadata,
            is_metadata_exceed,
        }
    }

    pub const fn to_byte(&self) -> u8 {
        let mut b = 0u8;
        if self.exceed {
            b |= Self::EXCEED_FLAG;
        }
        if self.has_metadata {
            b |= Self::METADATA_FLAG;
        }
        if self.is_metadata_exceed {
            b |= Self::METADATA_EXCEED_FLAG;
        }
        b
    }

    pub const fn from_byte(flag_byte: u8) -> Self {
        Self {
            exceed: (flag_byte & Self::EXCEED_FLAG) != 0,
            has_metadata: (flag_byte & Self::METADATA_FLAG) != 0,
            is_metadata_exceed: (flag_byte & Self::METADATA_EXCEED_FLAG) != 0,
        }
    }
}
