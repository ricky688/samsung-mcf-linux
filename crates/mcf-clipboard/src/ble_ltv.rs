use crate::types::{
    ClipboardError, CopyPasteClipDataType, CopyPasteFlag, COPY_PASTE_HANDLER_ID,
    EVENT_CONTEXT_DATA_TYPE,
};

/// `MCFCommons.Models.LTV.EventContext.Handler.CopyPasteHandler`
///
/// 2-byte handler payload: `[clip_data_type: u8, flag_byte: u8]`.
/// Inside `EventContextData` (`DataType = 0x02`):
/// `[Handler_ID = 0x02, sequence_number: u8, clip_data_type: u8, flag_byte: u8]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyPasteHandler {
    pub sequence_number: u8,
    pub clip_data_type: CopyPasteClipDataType,
    pub flag: CopyPasteFlag,
}

impl CopyPasteHandler {
    pub const fn new(
        sequence_number: u8,
        clip_data_type: CopyPasteClipDataType,
        flag: CopyPasteFlag,
    ) -> Self {
        Self {
            sequence_number,
            clip_data_type,
            flag,
        }
    }

    /// Encodes the 2-byte `CopyPasteHandler.ToByte()` payload.
    pub const fn to_handler_bytes(&self) -> [u8; 2] {
        [self.clip_data_type as u8, self.flag.to_byte()]
    }

    /// Decodes the 2-byte `CopyPasteHandler.FromByte(sequence, data)` payload.
    pub fn from_handler_bytes(sequence_number: u8, data: &[u8]) -> Result<Self, ClipboardError> {
        if data.len() != 2 {
            return Err(ClipboardError::InvalidLtv(
                "CopyPasteHandler payload must be exactly 2 bytes",
            ));
        }
        let clip_data_type = CopyPasteClipDataType::try_from(data[0])?;
        let flag = CopyPasteFlag::from_byte(data[1]);
        Ok(Self {
            sequence_number,
            clip_data_type,
            flag,
        })
    }

    /// Encodes `EventContextData.GenerateData()`: `[0x02, seq, clip_type, flag]`.
    pub const fn encode_event_context(&self) -> [u8; 4] {
        let [clip_type, flag] = self.to_handler_bytes();
        [COPY_PASTE_HANDLER_ID, self.sequence_number, clip_type, flag]
    }

    /// Decodes `EventContextData.ParseData()` for `Handler_ID == COPY_PASTE (0x02)`.
    pub fn decode_event_context(data: &[u8]) -> Result<Self, ClipboardError> {
        if data.len() != 4 {
            return Err(ClipboardError::InvalidLtv(
                "CopyPaste EventContextData must be exactly 4 bytes",
            ));
        }
        if data[0] != COPY_PASTE_HANDLER_ID {
            return Err(ClipboardError::InvalidLtv(
                "EventContextData Handler_ID is not COPY_PASTE (0x02)",
            ));
        }
        Self::from_handler_bytes(data[1], &data[2..4])
    }

    /// Encodes the 5-byte BLE LTV record (`MergeLTWithValue(value, EVENT_CONTEXT=0x02)`):
    /// `[(4 << 4) | 0x02 = 0x42, 0x02, seq, clip_type, flag]`.
    pub const fn encode_ltv_record(&self) -> [u8; 5] {
        let ev = self.encode_event_context();
        let lt = (4u8 << 4) | (EVENT_CONTEXT_DATA_TYPE & 0x0F);
        [lt, ev[0], ev[1], ev[2], ev[3]]
    }

    /// Decodes a 5-byte BLE LTV `EVENT_CONTEXT` record for `COPY_PASTE`.
    pub fn decode_ltv_record(data: &[u8]) -> Result<Self, ClipboardError> {
        if data.is_empty() {
            return Err(ClipboardError::InvalidLtv("empty LTV record"));
        }
        let len = (data[0] >> 4) as usize;
        let data_type = data[0] & 0x0F;
        if data_type != EVENT_CONTEXT_DATA_TYPE {
            return Err(ClipboardError::InvalidLtv(
                "LTV DataType is not EVENT_CONTEXT (0x02)",
            ));
        }
        if data.len() < 1 + len {
            return Err(ClipboardError::InvalidLtv("truncated LTV value"));
        }
        Self::decode_event_context(&data[1..1 + len])
    }
}
