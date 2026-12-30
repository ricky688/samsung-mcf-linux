pub mod auth;
pub mod ble;
pub mod ble_radio;
pub mod crypto;
pub mod mdns;
pub mod rfcomm;
pub mod tcp;

pub use auth::{AuthConfig, AuthSession, AuthStepResult};
pub use ble::{
    account_encode_decode, build_command_adv_payload, build_ext_adv_payload,
    decode_command_adv_ltvs, decode_ext_adv_ltvs, derive_encode_table, parse_ext_adv_payload,
    parse_ltv_entries, BleLtvEntry, ParsedExtAdv, CONTINUITY_MSG_SPP_UUID, DEVICE_TYPE_PC,
    FRAME_VERSION_6, FRAME_VER_DEV_TYPE_PC, PACKET_INFO_FAMILY_BIT, SAMSUNG_COMPANY_ID,
    SEC_BLE_VER, SERVICE_ID_MCF,
};
pub use ble_radio::{
    BleExtAdvBurst, BleMcfEvent, BleMcfMonitor, DEFAULT_ADV_BURST_SECS, DEFAULT_EVENT_COOLDOWN_SECS,
};
pub use crypto::{
    aes256_cbc_decrypt, aes256_cbc_encrypt, aes256_cbc_encrypt_with_iv, aes256_gcm_decrypt,
    aes256_gcm_encrypt, derive_app_session_key, nonce_hash_6, EcdhKeyPair, ANDROID_SPKI_PREFIX,
    P256_SPKI_PREFIX,
};
pub use mdns::{
    decode_mdns_device_id, discover_mdns_peers, encode_mdns_device_id, DiscoveredMcfPeer,
    McfMdnsAdvertiser, MCF_MDNS_SERVICE_TYPE, MDNS_TXT_DEVICE_ID_KEY,
};
pub use bluer::rfcomm::Stream as RfcommStream;
pub use rfcomm::{
    connect_rfcomm_and_auth, format_bluer_addr, parse_bluer_addr, McfRfcommServer,
    DEFAULT_RFCOMM_IDLE_SECS,
};
pub use tcp::{McfConnection, McfTcpServer, TCP_MAX_BUFFER_SIZE};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protobuf framing error: {0}")]
    Proto(#[from] mcf_proto::ProtoError),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("connection is not authenticated yet")]
    NotAuthenticated,
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("mDNS error: {0}")]
    Mdns(String),
    #[error("Bluetooth error: {0}")]
    Bluetooth(String),
}

pub fn parse_bt_mac(s: &str) -> Result<[u8; 6], TransportError> {
    let cleaned: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let bytes = hex::decode(&cleaned)
        .map_err(|e| TransportError::Protocol(format!("invalid BT MAC '{s}': {e}")))?;
    bytes
        .try_into()
        .map_err(|_| TransportError::Protocol(format!("BT MAC must be 6 bytes: '{s}'")))
}

pub fn format_bt_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcf_proto::{AuthStatus, AuthType, Command, CommandType, HandlerId};

    #[test]
    fn mdns_device_id_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let (iv_hex, dev_hex) = encode_mdns_device_id(&key, &mac).unwrap();
        assert_eq!(iv_hex.len(), 24); // 12B IV
        assert_eq!(dev_hex.len(), 44); // 6B MAC + 16B GCM tag = 22B
        let decoded = decode_mdns_device_id(&key, &iv_hex, &dev_hex).unwrap();
        assert_eq!(decoded, mac);
        assert!(decode_mdns_device_id(&[0x99u8; 32], &iv_hex, &dev_hex).is_err());
    }

    #[test]
    fn ecdh_accepts_windows_and_android_spki_prefixes() {
        let a = EcdhKeyPair::generate();
        let b = EcdhKeyPair::generate();
        let s1 = a.derive_shared_secret(&b.public_key_android_spki()).unwrap();
        let s2 = b.derive_shared_secret(&a.public_key_spki()).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(derive_app_session_key(&s1, 2), derive_app_session_key(&s2, 2));
        assert_ne!(derive_app_session_key(&s1, 1), derive_app_session_key(&s1, 2));
    }

    #[test]
    fn ble_ext_adv_build_and_parse() {
        let hash = [1, 2, 3, 4, 5, 6, 7, 8];
        let ltv = BleLtvEntry::new(0x02, vec![0x02, 0x01, 0x01, 0x02]);
        let pkt = build_ext_adv_payload(0xAB, &hash, false, &[ltv]).unwrap();
        let parsed = parse_ext_adv_payload(&pkt).unwrap();
        assert_eq!(parsed.fp_checksum, 0xAB);
        assert_eq!(parsed.packet_info, 0x00);
        assert_eq!(parsed.frame_version, 6);
        assert_eq!(parsed.device_type, 5);
        assert_eq!(parsed.account_hash, hash);
        assert_eq!(parsed.ltv_payload, vec![0x42, 0x02, 0x01, 0x01, 0x02]);
    }

    #[tokio::test]
    async fn loopback_tcp_three_way_auth_and_encrypted_command() {
        let user_key = [0x77u8; 32];
        let client_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let server_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];

        let server = McfTcpServer::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (stream, _) = server.accept().await.unwrap();
            let cfg = AuthConfig {
                local_bt_mac: server_mac,
                user_aes_key: user_key,
                auth_type: AuthType::Account,
                scpm_revision: 1,
                member_id: None,
                support_tcp_keep: true,
            };
            let mut conn = McfConnection::accept_and_auth(stream, cfg, |m| *m == client_mac)
                .await
                .unwrap();
            assert_eq!(conn.auth().status(), AuthStatus::Authenticated);
            let (pkt, cmd) = conn.recv_command().await.unwrap();
            assert_eq!(pkt.handler_id, HandlerId::CopyPaste as i32);
            assert_eq!(cmd.command_id, 0xFF);
            assert_eq!(cmd.payload, b"hello-samsung-mcf");
            conn.send_command(
                HandlerId::CopyPaste,
                2,
                &Command {
                    command_id: 4,
                    cmd_type: CommandType::Response as i32,
                    payload: b"ack-clip".to_vec(),
                },
            )
            .await
            .unwrap();
            conn.auth().session_secret().unwrap()
        });

        let client_cfg = AuthConfig {
            local_bt_mac: client_mac,
            user_aes_key: user_key,
            auth_type: AuthType::Account,
            scpm_revision: 1,
            member_id: None,
            support_tcp_keep: true,
        };
        let mut client = McfConnection::connect_and_auth(addr, client_cfg, |m| *m == server_mac)
            .await
            .unwrap();
        assert_eq!(client.auth().status(), AuthStatus::Authenticated);

        client
            .send_command(
                HandlerId::CopyPaste,
                1,
                &Command {
                    command_id: 0xFF,
                    cmd_type: CommandType::Notify as i32,
                    payload: b"hello-samsung-mcf".to_vec(),
                },
            )
            .await
            .unwrap();
        let (_, resp) = client.recv_command().await.unwrap();
        assert_eq!(resp.command_id, 4);
        assert_eq!(resp.payload, b"ack-clip");

        let server_secret = server_task.await.unwrap();
        assert_eq!(client.auth().session_secret().unwrap(), server_secret);
    }
}
