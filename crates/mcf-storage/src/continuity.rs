use std::net::SocketAddr;
use std::time::Duration;

use bytes::BytesMut;
use mcf_proto::{encode_delimited, try_decode_delimited};
use mcf_transport::{aes256_cbc_decrypt, aes256_cbc_encrypt, aes256_cbc_encrypt_with_iv};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::protocol::{SmbCredentials, SmbCredentialsStatus, SmbServerStatus, StorageShareMessage};
use crate::session::StorageShareError;

pub const CONTINUITY_PKT_AUTH_INIT: i32 = 3;
pub const CONTINUITY_PKT_AUTH_ACK: i32 = 4;
pub const CONTINUITY_PKT_AUTH_FIN: i32 = 5;
pub const CONTINUITY_PKT_ENC_MESSAGE: i32 = 11;
pub const CONTINUITY_PKT_PLAIN_MESSAGE: i32 = 12;

/// Traffic type used by Samsung Storage Share (`r3.k.a` -> `j0Var.a(..., 1102, ...)`).
pub const TRAFFIC_TYPE_ENCRYPTED_TCP: i32 = 1102;

/// Wire protobuf for `ContinuitySDK` TCP sockets (`y3.s1` in `StorageShare.apk`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct ContinuityPacket {
    #[prost(int32, tag = "1")]
    pub packet_type: i32,
    #[prost(int32, tag = "2")]
    pub id: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct AuthInitJson {
    #[serde(rename = "NE")]
    ne: String,
}

#[derive(Debug, Deserialize)]
struct AuthFinJson {
    #[serde(rename = "HNE")]
    hne: String,
}

/// Authenticated `ContinuitySDK` Wi-Fi TCP data channel (`1102`) for Samsung Storage Share.
pub struct ContinuityTcpClient {
    stream: TcpStream,
    read_buf: BytesMut,
    app_key: [u8; 32],
    iv: [u8; 16],
    local_device_id: String,
    next_id: i32,
}

impl ContinuityTcpClient {
    /// Connects to `addr` (`APInfo.IP:APInfo.PT`) and runs the 3-way `ContinuityAuthHelper`
    /// handshake (`AUTH_INIT(3)` -> `AUTH_ACK(4)` -> `AUTH_FIN(5)`) using `app_key`
    /// (`derive_app_session_key(ecdh_secret, 10)`).
    pub async fn connect_and_auth(
        addr: SocketAddr,
        app_key: [u8; 32],
        local_device_id: impl Into<String>,
        traffic_type: i32,
    ) -> Result<Self, StorageShareError> {
        let stream = TcpStream::connect(addr).await?;
        let mut client = Self {
            stream,
            read_buf: BytesMut::with_capacity(4096),
            app_key,
            iv: [0u8; 16],
            local_device_id: local_device_id.into(),
            next_id: 1,
        };

        // Step 1: Receive AUTH_INIT (3) from Galaxy phone.
        let init_pkt = client.read_packet().await?;
        if init_pkt.packet_type != CONTINUITY_PKT_AUTH_INIT {
            return Err(StorageShareError::Protocol(format!(
                "expected Continuity AUTH_INIT (3), got {}",
                init_pkt.packet_type
            )));
        }
        let init_plain = aes256_cbc_decrypt(&app_key, &init_pkt.payload)?;
        let init_json: AuthInitJson = serde_json::from_slice(&init_plain)
            .map_err(|e| StorageShareError::Protocol(format!("invalid AUTH_INIT JSON: {e}")))?;
        let server_nonce = hex::decode(&init_json.ne)
            .map_err(|e| StorageShareError::Protocol(format!("invalid AUTH_INIT NE hex: {e}")))?;
        let server_hne = hex::encode_upper(Sha256::digest(&server_nonce));

        // Step 2: Send AUTH_ACK (4) with client_nonce (also used as ET=0 AES-CBC IV).
        let mut client_nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut client_nonce);
        client.iv = client_nonce;
        let ack_body = serde_json::json!({
            "NE": hex::encode_upper(client_nonce),
            "HNE": server_hne,
            "LUP": 0,
            "TT": traffic_type,
            "DT": 11,
            "ET": 0,
            "ST": 22
        })
        .to_string();
        let ack_enc = aes256_cbc_encrypt(&app_key, ack_body.as_bytes())?;
        let ack_id = client.alloc_id();
        client
            .write_packet(&ContinuityPacket {
                packet_type: CONTINUITY_PKT_AUTH_ACK,
                id: ack_id,
                payload: ack_enc,
            })
            .await?;

        // Step 3: Receive AUTH_FIN (5) and verify HNE == SHA256(client_nonce).
        let fin_pkt = client.read_packet().await?;
        if fin_pkt.packet_type != CONTINUITY_PKT_AUTH_FIN {
            return Err(StorageShareError::Protocol(format!(
                "expected Continuity AUTH_FIN (5), got {}",
                fin_pkt.packet_type
            )));
        }
        let fin_plain = aes256_cbc_decrypt(&app_key, &fin_pkt.payload)?;
        let fin_json: AuthFinJson = serde_json::from_slice(&fin_plain)
            .map_err(|e| StorageShareError::Protocol(format!("invalid AUTH_FIN JSON: {e}")))?;
        let expected_hne = hex::encode_upper(Sha256::digest(client_nonce));
        if !fin_json.hne.eq_ignore_ascii_case(&expected_hne) {
            return Err(StorageShareError::Protocol(
                "Continuity AUTH_FIN HNE mismatch".into(),
            ));
        }
        info!(%addr, traffic_type, "ContinuitySDK Wi-Fi TCP handshake authenticated (ET=0 AES-256-CBC)");
        Ok(client)
    }

    pub async fn send_message(&mut self, msg: &StorageShareMessage) -> Result<(), StorageShareError> {
        let body = msg.encode();
        debug!(body = %body, "Sending ContinuitySDK StorageShare message");
        let iv_and_ct = aes256_cbc_encrypt_with_iv(&self.app_key, &self.iv, body.as_bytes());
        let pkt = ContinuityPacket {
            packet_type: CONTINUITY_PKT_ENC_MESSAGE,
            id: self.alloc_id(),
            payload: iv_and_ct[16..].to_vec(),
        };
        self.write_packet(&pkt).await
    }

    pub async fn recv_message(
        &mut self,
        timeout: Duration,
    ) -> Result<StorageShareMessage, StorageShareError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err(StorageShareError::Timeout);
            }
            let pkt = tokio::time::timeout(rem, self.read_packet())
                .await
                .map_err(|_| StorageShareError::Timeout)??;
            debug!(
                pkt_type = pkt.packet_type,
                pkt_id = pkt.id,
                payload_len = pkt.payload.len(),
                "Received ContinuityPacket"
            );
            let plain = match pkt.packet_type {
                CONTINUITY_PKT_ENC_MESSAGE => {
                    let mut iv_and_ct = Vec::with_capacity(16 + pkt.payload.len());
                    iv_and_ct.extend_from_slice(&self.iv);
                    iv_and_ct.extend_from_slice(&pkt.payload);
                    aes256_cbc_decrypt(&self.app_key, &iv_and_ct)?
                }
                CONTINUITY_PKT_PLAIN_MESSAGE => pkt.payload,
                _ => continue,
            };
            let body = String::from_utf8_lossy(&plain).into_owned();
            info!(body = %body, "Decoded ContinuitySDK StorageShare message");
            return StorageShareMessage::parse(&body);
        }
    }

    pub async fn query_server_status(
        &mut self,
        timeout: Duration,
    ) -> Result<SmbServerStatus, StorageShareError> {
        self.send_message(&StorageShareMessage::SmbServerStatusReq)
            .await?;
        loop {
            match self.recv_message(timeout).await? {
                StorageShareMessage::SmbServerStatusResp(st) => return Ok(st),
                StorageShareMessage::SessionKeepAliveReq => {
                    self.send_message(&StorageShareMessage::SessionKeepAliveResp)
                        .await?;
                }
                _ => {}
            }
        }
    }

    pub async fn request_credentials(
        &mut self,
        consent_timeout: Duration,
    ) -> Result<SmbCredentials, StorageShareError> {
        self.send_message(&StorageShareMessage::SmbGetCredentialsReq {
            device_id: self.local_device_id.clone(),
        })
        .await?;
        loop {
            match self.recv_message(consent_timeout).await? {
                StorageShareMessage::SmbGetCredentialsResp(SmbCredentialsStatus::PermissionRequested) => {
                    info!("Galaxy phone is showing Storage Share permission dialog — tap Allow on your phone...");
                }
                StorageShareMessage::SmbGetCredentialsResp(SmbCredentialsStatus::PermissionRejected) => {
                    return Err(StorageShareError::PermissionRejected);
                }
                StorageShareMessage::SmbGetCredentialsResp(SmbCredentialsStatus::Allowed(creds)) => {
                    return Ok(creds);
                }
                StorageShareMessage::SmbGetCredentialsResp(SmbCredentialsStatus::Failed) => {
                    return Err(StorageShareError::Protocol("smbGetCredentialsResp#fail".into()));
                }
                StorageShareMessage::SessionKeepAliveReq => {
                    self.send_message(&StorageShareMessage::SessionKeepAliveResp)
                        .await?;
                }
                _ => {}
            }
        }
    }

    pub async fn send_keep_alive(&mut self) -> Result<(), StorageShareError> {
        self.send_message(&StorageShareMessage::SessionKeepAliveReq)
            .await
    }

    pub async fn unmount_and_close(mut self) -> Result<(), StorageShareError> {
        let _ = self
            .send_message(&StorageShareMessage::SmbUnmountReq {
                device_id: self.local_device_id.clone(),
            })
            .await;
        let _ = self.recv_message(Duration::from_secs(3)).await;
        let _ = self.stream.shutdown().await;
        Ok(())
    }

    fn alloc_id(&mut self) -> i32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    async fn write_packet(&mut self, pkt: &ContinuityPacket) -> Result<(), StorageShareError> {
        let framed = encode_delimited(pkt);
        self.stream.write_all(&framed).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn read_packet(&mut self) -> Result<ContinuityPacket, StorageShareError> {
        loop {
            if let Some(pkt) = try_decode_delimited::<ContinuityPacket>(&mut self.read_buf)
                .map_err(|e| StorageShareError::Protocol(format!("ContinuityPacket decode: {e}")))?
            {
                return Ok(pkt);
            }
            let n = self.stream.read_buf(&mut self.read_buf).await?;
            if n == 0 {
                return Err(StorageShareError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "ContinuitySDK peer closed TCP connection",
                )));
            }
        }
    }
}
