use mcf_clipboard::{
    build_get_clip_metadata_request, ClipboardAction, ClipboardBackend, ClipboardContent,
    ClipboardEngine, ClipboardSyncDataContract, CopyPasteClipDataType, CopyPasteCommand,
    CopyPasteFlag, CopyPasteHandler, CopyPasteResultCode, MockClipboardBackend,
    EXCEED_THRESHOLD_BYTES,
};
use mcf_proto::CommandType;

#[test]
fn ble_ltv_copy_paste_handler_exact_bytes() {
    let flag = CopyPasteFlag::new(false, true, false);
    assert_eq!(flag.to_byte(), 0x02);
    assert_eq!(CopyPasteFlag::from_byte(0x07), CopyPasteFlag::new(true, true, true));

    let handler = CopyPasteHandler::new(7, CopyPasteClipDataType::Text, flag);
    assert_eq!(handler.to_handler_bytes(), [0x01, 0x02]);
    assert_eq!(handler.encode_event_context(), [0x02, 0x07, 0x01, 0x02]);
    assert_eq!(handler.encode_ltv_record(), [0x42, 0x02, 0x07, 0x01, 0x02]);

    let decoded = CopyPasteHandler::decode_ltv_record(&[0x42, 0x02, 0x07, 0x01, 0x02]).unwrap();
    assert_eq!(decoded, handler);
}

#[test]
fn clipboard_contract_json_and_gzip_roundtrip() {
    let c = ClipboardSyncDataContract::new_html(
        "AA:BB:CC:DD:EE:FF",
        "Hello Galaxy",
        "<b>Hello Galaxy</b>",
    );
    let json = c.to_json().unwrap();
    assert!(json.contains("\"type\":\"HTML\""));
    assert!(json.contains("\"source\":\"AA:BB:CC:DD:EE:FF\""));
    assert!(json.contains("\"text\":\"Hello Galaxy\""));
    assert!(json.contains("\"html\":\"<b>Hello Galaxy</b>\""));

    let gz = c.to_gzip_bytes().unwrap();
    assert!(!ClipboardSyncDataContract::exceeds_inline_limit(&gz));
    let decoded = ClipboardSyncDataContract::from_gzip_bytes(&gz).unwrap();
    assert_eq!(decoded, c);
}

#[test]
fn mock_peer_inline_text_and_html_sync() {
    let mut sender = ClipboardEngine::new("11:22:33:44:55:66", MockClipboardBackend::default());
    let mut receiver = ClipboardEngine::new("AA:BB:CC:DD:EE:FF", MockClipboardBackend::default());

    // 1. Plain text sync
    let (ble_handler, notify_cmd) = sender
        .on_local_copy(ClipboardContent::Text("hello from linux".into()))
        .unwrap();
    assert_eq!(notify_cmd.command_id, CopyPasteCommand::Notify as i32);
    assert_eq!(notify_cmd.cmd_type, CommandType::Notify as i32);

    let req_cmd = receiver.on_remote_ble_event(&ble_handler).expect("should request metadata");
    let sender_actions = sender.handle_command(&req_cmd).unwrap();
    let ClipboardAction::SendCommand(resp_cmd) = &sender_actions[0] else {
        panic!("expected SendCommand");
    };
    let recv_actions = receiver.handle_command(resp_cmd).unwrap();
    assert!(matches!(recv_actions[0], ClipboardAction::RemoteClipApplied { .. }));
    assert_eq!(
        receiver.backend().get_content().unwrap(),
        Some(ClipboardContent::Text("hello from linux".into()))
    );

    // 2. HTML sync
    let (ble_html, _) = sender
        .on_local_copy(ClipboardContent::Html {
            text: "hi".into(),
            html: "<i>hi</i>".into(),
        })
        .unwrap();
    let req2 = receiver.on_remote_ble_event(&ble_html).unwrap();
    let ClipboardAction::SendCommand(resp2) = &sender.handle_command(&req2).unwrap()[0] else {
        panic!("expected SendCommand");
    };
    receiver.handle_command(resp2).unwrap();
    assert_eq!(
        receiver.backend().get_content().unwrap(),
        Some(ClipboardContent::Html {
            text: "hi".into(),
            html: "<i>hi</i>".into(),
        })
    );
}

#[test]
fn exceed_threshold_returns_need_download_with_be_size() {
    // Generate incompressible ASCII text whose GZip output exceeds 20_480 bytes (0x5000).
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut big_text = String::with_capacity(32_000);
    for _ in 0..32_000 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let ch = (b'!' + ((state >> 32) as u8 % 90)) as char;
        big_text.push(ch);
    }

    let mut sender = ClipboardEngine::new("11:22:33:44:55:66", MockClipboardBackend::default());
    let mut receiver = ClipboardEngine::new("AA:BB:CC:DD:EE:FF", MockClipboardBackend::default());

    let (ble_handler, _) = sender.on_local_copy(ClipboardContent::Text(big_text)).unwrap();
    let expected_gz_len = sender.current_local_clip().unwrap().gzip_metadata.len();
    assert!(expected_gz_len >= EXCEED_THRESHOLD_BYTES);
    assert!(ble_handler.flag.is_metadata_exceed);
    assert!(receiver.on_remote_ble_event(&ble_handler).is_none());

    // Even if a peer explicitly requests GET_CLIP_METADATA, sender returns NEED_DOWNLOAD + 8B BE size.
    let req = build_get_clip_metadata_request(ble_handler.sequence_number);
    let ClipboardAction::SendCommand(resp) = &sender.handle_command(&req).unwrap()[0] else {
        panic!("expected SendCommand");
    };
    assert_eq!(resp.payload[1], CopyPasteResultCode::NeedDownload as u8);
    let actions = receiver.handle_command(resp).unwrap();
    assert_eq!(
        actions,
        vec![ClipboardAction::RemoteNeedsDownload {
            clip_id: ble_handler.sequence_number,
            expected_size: expected_gz_len as u64,
        }]
    );
}

#[test]
fn invalid_clip_id_returns_invalid_clip_id_code() {
    let mut sender = ClipboardEngine::new("11:22:33:44:55:66", MockClipboardBackend::default());
    let _ = sender
        .on_local_copy(ClipboardContent::Text("current".into()))
        .unwrap();
    let req = build_get_clip_metadata_request(99);
    let ClipboardAction::SendCommand(resp) = &sender.handle_command(&req).unwrap()[0] else {
        panic!("expected SendCommand");
    };
    assert_eq!(resp.payload, vec![99, CopyPasteResultCode::InvalidClipId as u8]);
}

#[tokio::test]
async fn end_to_end_authenticated_tcp_and_ble_ext_adv_sync() {
    use mcf_clipboard::{build_copy_paste_ext_adv, send_clip_command, step_connection};
    use mcf_proto::AuthType;
    use mcf_transport::{parse_ext_adv_payload, AuthConfig, McfConnection, McfTcpServer};

    let key = [0x42u8; 32];
    let server = McfTcpServer::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();

    let server_cfg = AuthConfig {
        local_bt_mac: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        user_aes_key: key,
        auth_type: AuthType::Account,
        scpm_revision: 1,
        member_id: None,
        support_tcp_keep: true,
    };
    let client_cfg = AuthConfig {
        local_bt_mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        user_aes_key: key,
        auth_type: AuthType::Account,
        scpm_revision: 1,
        member_id: None,
        support_tcp_keep: true,
    };

    let mut sender_engine =
        ClipboardEngine::new("11:22:33:44:55:66", MockClipboardBackend::default());
    let (ble_handler, _) = sender_engine
        .on_local_copy(ClipboardContent::Text("synced over mcf tcp".into()))
        .unwrap();

    // Verify full BLE 0x0075 ExtAdv round-trip via mcf-transport
    let ext_adv =
        build_copy_paste_ext_adv(0x9A, &[1, 2, 3, 4, 5, 6, 7, 8], false, &ble_handler).unwrap();
    let parsed_adv = parse_ext_adv_payload(&ext_adv).unwrap();
    let parsed_handler = CopyPasteHandler::decode_ltv_record(&parsed_adv.ltv_payload).unwrap();
    assert_eq!(parsed_handler, ble_handler);

    let srv_task = tokio::spawn(async move {
        let (stream, _) = server.accept().await.unwrap();
        let mut conn = McfConnection::accept_and_auth(stream, server_cfg, |_| true)
            .await
            .unwrap();
        let mut seq = 10;
        step_connection(&mut sender_engine, &mut conn, &mut seq)
            .await
            .unwrap();
    });

    let mut client_conn = McfConnection::connect_and_auth(addr, client_cfg, |_| true)
        .await
        .unwrap();
    let mut recv_engine =
        ClipboardEngine::new("AA:BB:CC:DD:EE:FF", MockClipboardBackend::default());
    let req_cmd = recv_engine.on_remote_ble_event(&parsed_handler).unwrap();
    send_clip_command(&mut client_conn, 1, &req_cmd)
        .await
        .unwrap();

    let mut client_seq = 2;
    let actions = step_connection(&mut recv_engine, &mut client_conn, &mut client_seq)
        .await
        .unwrap();
    assert!(matches!(actions[0], ClipboardAction::RemoteClipApplied { .. }));
    assert_eq!(
        recv_engine.backend().get_content().unwrap(),
        Some(ClipboardContent::Text("synced over mcf tcp".into()))
    );
    srv_task.await.unwrap();
}


#[tokio::test]
async fn phase2_image_metadata_and_encrypted_data_channel_roundtrip() {
    use mcf_proto::AuthType;
    use mcf_transport::{AuthConfig, McfConnection};

    let key = [0x9Au8; 32];
    let sender_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let receiver_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];

    let mut sender_engine =
        ClipboardEngine::new("11:22:33:44:55:66", MockClipboardBackend::default());
    let sample_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x42, 0x99];
    let (ble_handler, _notify) = sender_engine
        .on_local_copy(ClipboardContent::Image {
            mime: "image/png".into(),
            file_name: "screenshot.png".into(),
            bytes: sample_png.clone(),
        })
        .unwrap();
    assert_eq!(ble_handler.clip_data_type, CopyPasteClipDataType::Uri);

    let mut recv_engine =
        ClipboardEngine::new("AA:BB:CC:DD:EE:FF", MockClipboardBackend::default());
    let meta_req = recv_engine.on_remote_ble_event(&ble_handler).unwrap();
    let sender_actions = sender_engine.handle_command(&meta_req).unwrap();
    let ClipboardAction::SendCommand(meta_resp) = &sender_actions[0] else {
        panic!("expected SendCommand");
    };
    let recv_actions = recv_engine.handle_command(meta_resp).unwrap();
    let ClipboardAction::RemoteImageAvailable { clip_id, contract } = &recv_actions[0] else {
        panic!("expected RemoteImageAvailable, got {:?}", recv_actions);
    };
    assert_eq!(contract.files[0].file_name, "screenshot.png");

    let srv_cfg = AuthConfig {
        local_bt_mac: receiver_mac,
        user_aes_key: key,
        auth_type: AuthType::Account,
        scpm_revision: 1,
        member_id: None,
        support_tcp_keep: false,
    };
    let cli_cfg = AuthConfig {
        local_bt_mac: sender_mac,
        user_aes_key: key,
        auth_type: AuthType::Account,
        scpm_revision: 1,
        member_id: None,
        support_tcp_keep: false,
    };

    let (s_a, s_b) = tokio::io::duplex(65536);
    let (mut conn_down, mut conn_up) = tokio::try_join!(
        McfConnection::accept_with_stream(s_a, srv_cfg, |_| true),
        McfConnection::connect_with_stream(s_b, cli_cfg, |_| true),
    )
    .unwrap();

    let uri = contract.files[0].original_uri.clone();
    let clip_id_val = *clip_id;
    let png_for_up = sample_png.clone();
    let uri_for_up = uri.clone();
    let up_task = tokio::spawn(async move {
        mcf_clipboard::upload_file_over_data_channel(
            &mut conn_up,
            clip_id_val,
            &uri_for_up,
            "screenshot.png",
            &png_for_up,
        )
        .await
        .unwrap();
    });
    let downloaded = mcf_clipboard::download_file_over_data_channel(
        &mut conn_down,
        clip_id_val,
        &uri,
        sample_png.len(),
    )
    .await
    .unwrap();
    up_task.await.unwrap();

    assert_eq!(downloaded, sample_png);
    recv_engine
        .apply_remote_image(&contract.files[0].file_name, downloaded)
        .unwrap();
    assert_eq!(
        recv_engine.backend().get_content().unwrap(),
        Some(ClipboardContent::Image {
            mime: "image/png".into(),
            file_name: "screenshot.png".into(),
            bytes: sample_png,
        })
    );
}
