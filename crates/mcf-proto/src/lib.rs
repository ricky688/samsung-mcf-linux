//! Samsung MCF Core Protobuf definitions and varint length-delimited framing.

pub mod enums;
pub mod framing;
pub mod messages;

pub use enums::{AuthCommandKind, AuthStatus, AuthType, Channel, CommandType, HandlerId};
pub use framing::{
    decode_delimited, decode_delimited_with_limit, encode_delimited, encode_delimited_into,
    try_decode_delimited, try_decode_delimited_with_limit, ProtoError, DEFAULT_MAX_FRAME_SIZE,
};
pub use messages::{
    AuthCommand, Chunk, Command, CommandPacket, InstantMessage, McfPipeCommand, ProtoData,
};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn round_trip_all_seven_messages_delimited() {
        let auth = AuthCommand {
            command: AuthCommandKind::AuthInitiate as i32,
            result: 0,
            address: vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
            nonce: vec![0x04; 64],
            hash: vec![1, 2, 3, 4, 5, 6],
            channel: vec!["TCP".to_string()],
            support_tcp_keep: true,
            scpm_revision_number: Some(42),
            member_id: Some(7),
        };
        let encoded = encode_delimited(&auth);
        let decoded: AuthCommand = decode_delimited(&mut encoded.as_slice()).unwrap();
        assert_eq!(auth, decoded);

        let cmd = Command {
            command_id: 0xFF,
            cmd_type: CommandType::Notify as i32,
            payload: b"clip".to_vec(),
        };
        let pkt = CommandPacket {
            handler_id: HandlerId::CopyPaste as i32,
            seq_number: 1,
            payload: encode_delimited(&cmd),
            adv_payload: vec![],
            scpm_revision_number: 1,
            auth_type: Some(AuthType::Account as i32),
            iv: Some(vec![0u8; 12]),
        };
        let proto_data = ProtoData {
            command: vec![pkt.clone()],
            chunk: vec![Chunk {
                content: vec![0x5A; 16],
            }],
        };
        let pd_bytes = encode_delimited(&proto_data);
        let pd_decoded: ProtoData = decode_delimited(&mut pd_bytes.as_slice()).unwrap();
        assert_eq!(proto_data, pd_decoded);

        let im = InstantMessage {
            payload: b"hi".to_vec(),
            sender_package: "com.samsung.android.mcfds".into(),
            receiver_id: "peer-1".into(),
        };
        assert_eq!(
            im,
            decode_delimited(&mut encode_delimited(&im).as_slice()).unwrap()
        );

        let pipe = McfPipeCommand {
            command_id: 1,
            app_id: 1,
            cmd_type: CommandType::Request as i32,
            payload: vec![9, 8, 7],
        };
        assert_eq!(
            pipe,
            decode_delimited(&mut encode_delimited(&pipe).as_slice()).unwrap()
        );
    }

    #[test]
    fn streaming_try_decode_handles_partial_and_multi_frames() {
        let pkt1 = CommandPacket {
            handler_id: HandlerId::Authentication as i32,
            seq_number: 1,
            payload: vec![1, 2, 3],
            ..Default::default()
        };
        let pkt2 = CommandPacket {
            handler_id: HandlerId::CopyPaste as i32,
            seq_number: 2,
            payload: vec![4, 5, 6, 7],
            ..Default::default()
        };
        let full = [encode_delimited(&pkt1), encode_delimited(&pkt2)].concat();

        let mut buf = BytesMut::new();
        buf.extend_from_slice(&full[..3]);
        assert!(try_decode_delimited::<CommandPacket>(&mut buf)
            .unwrap()
            .is_none());
        assert_eq!(buf.len(), 3);

        buf.extend_from_slice(&full[3..]);
        assert_eq!(
            try_decode_delimited::<CommandPacket>(&mut buf).unwrap(),
            Some(pkt1)
        );
        assert_eq!(
            try_decode_delimited::<CommandPacket>(&mut buf).unwrap(),
            Some(pkt2)
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_oversized_frame_and_maps_enums() {
        let big = Chunk {
            content: vec![0u8; 64],
        };
        let mut bytes = BytesMut::from(encode_delimited(&big).as_slice());
        let err = try_decode_delimited_with_limit::<Chunk>(&mut bytes, 32).unwrap_err();
        assert!(matches!(err, ProtoError::FrameTooLarge { .. }));

        assert_eq!(HandlerId::try_from(2), Ok(HandlerId::CopyPaste));
        assert_eq!(HandlerId::try_from(999), Err(999));
        assert_eq!(AuthType::try_from(32), Ok(AuthType::Family));
        assert_eq!(CommandType::try_from(3), Ok(CommandType::Notify));
    }
}
