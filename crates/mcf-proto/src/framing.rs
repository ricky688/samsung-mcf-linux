//! Varint length-delimited Protobuf stream framing (`WriteDelimitedTo` / `ParseDelimitedFrom`).

use bytes::{Buf, BytesMut};
use prost::Message;
use thiserror::Error;

/// Default maximum length-delimited frame size (2 MiB — accommodates 512 KiB chunks + overhead).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 2 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("protobuf encode error: {0}")]
    Encode(#[from] prost::EncodeError),
    #[error("frame size {len} exceeds maximum {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("incomplete varint or truncated frame")]
    IncompleteFrame,
}

/// Encode a protobuf message with a leading varint length prefix (`WriteDelimitedTo`).
pub fn encode_delimited<M: Message>(msg: &M) -> Vec<u8> {
    let mut buf = Vec::with_capacity(msg.encoded_len() + 10);
    // Vec<u8> never runs out of capacity, so encode_length_delimited cannot fail.
    msg.encode_length_delimited(&mut buf)
        .expect("encoding into Vec<u8> cannot fail");
    buf
}

/// Append a varint length-delimited protobuf message into `buf`.
pub fn encode_delimited_into<M: Message>(msg: &M, buf: &mut BytesMut) {
    buf.reserve(msg.encoded_len() + 10);
    msg.encode_length_delimited(buf)
        .expect("encoding into BytesMut cannot fail");
}

/// Decode one varint length-delimited protobuf message from `buf` (`ParseDelimitedFrom`).
pub fn decode_delimited<M: Message + Default>(buf: &mut impl Buf) -> Result<M, ProtoError> {
    decode_delimited_with_limit(buf, DEFAULT_MAX_FRAME_SIZE)
}

/// Decode one varint length-delimited protobuf message with a custom max frame size.
pub fn decode_delimited_with_limit<M: Message + Default>(
    buf: &mut impl Buf,
    max_frame_size: usize,
) -> Result<M, ProtoError> {
    let len = prost::decode_length_delimiter(&mut *buf)?;
    if len > max_frame_size {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: max_frame_size,
        });
    }
    if buf.remaining() < len {
        return Err(ProtoError::IncompleteFrame);
    }
    let mut limited = buf.take(len);
    let msg = M::decode(&mut limited)?;
    Ok(msg)
}

/// Non-destructively try to decode one varint length-delimited message from a streaming `BytesMut`.
/// Returns `Ok(None)` without advancing `buf` if more bytes are needed.
pub fn try_decode_delimited<M: Message + Default>(
    buf: &mut BytesMut,
) -> Result<Option<M>, ProtoError> {
    try_decode_delimited_with_limit(buf, DEFAULT_MAX_FRAME_SIZE)
}

/// Non-destructively try to decode one varint length-delimited message with a custom max frame size.
pub fn try_decode_delimited_with_limit<M: Message + Default>(
    buf: &mut BytesMut,
    max_frame_size: usize,
) -> Result<Option<M>, ProtoError> {
    if buf.is_empty() {
        return Ok(None);
    }
    let mut peek = &buf[..];
    let len = match prost::decode_length_delimiter(&mut peek) {
        Ok(len) => len,
        Err(_) if buf.len() < 10 => return Ok(None),
        Err(e) => return Err(ProtoError::Decode(e)),
    };
    if len > max_frame_size {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: max_frame_size,
        });
    }
    let header_len = buf.len() - peek.len();
    if buf.len() < header_len + len {
        return Ok(None);
    }
    buf.advance(header_len);
    let frame = buf.split_to(len);
    let msg = M::decode(frame)?;
    Ok(Some(msg))
}
