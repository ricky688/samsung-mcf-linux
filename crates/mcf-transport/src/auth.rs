use mcf_proto::{AuthCommand, AuthCommandKind, AuthStatus, AuthType, Chunk, Command, CommandPacket, HandlerId};
use prost::Message;
use rand::RngCore;

use crate::crypto::{
    aes256_cbc_decrypt, aes256_cbc_encrypt, aes256_gcm_decrypt, aes256_gcm_encrypt,
    derive_app_session_key, nonce_hash_6, EcdhKeyPair,
};
use crate::TransportError;

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub local_bt_mac: [u8; 6],
    pub user_aes_key: [u8; 32],
    pub auth_type: AuthType,
    pub scpm_revision: i32,
    pub member_id: Option<i32>,
    pub support_tcp_keep: bool,
}

impl AuthConfig {
    /// Builds an `AuthType::Account` config from an active `mcf_cloud::CloudKeyBundle`.
    pub fn from_bundle(
        bundle: &mcf_cloud::CloudKeyBundle,
        local_bt_mac: [u8; 6],
    ) -> Result<Self, TransportError> {
        let user_aes_key = bundle
            .active_aes256_key()
            .map_err(|e| TransportError::AuthFailed(e.to_string()))?;
        Ok(Self {
            local_bt_mac,
            user_aes_key,
            auth_type: AuthType::Account,
            scpm_revision: bundle.revision,
            member_id: None,
            support_tcp_keep: true,
        })
    }
}

#[derive(Debug, Clone)]
pub struct AuthStepResult {
    pub reply: Option<CommandPacket>,
    pub status: AuthStatus,
    pub peer_bt_mac: Option<[u8; 6]>,
    pub session_secret: Option<[u8; 32]>,
}

pub struct AuthSession {
    config: AuthConfig,
    ecdh: EcdhKeyPair,
    local_pub_spki: Vec<u8>,
    local_channels: Vec<String>,
    peer_channels: Vec<String>,
    status: AuthStatus,
    peer_bt_mac: Option<[u8; 6]>,
    session_secret: Option<[u8; 32]>,
}

impl AuthSession {
    pub fn new(config: AuthConfig) -> Self {
        Self::with_channels(config, Vec::new())
    }

    pub fn with_channels(config: AuthConfig, local_channels: Vec<String>) -> Self {
        let ecdh = EcdhKeyPair::generate();
        let local_pub_spki = ecdh.public_key_spki();
        Self {
            config,
            ecdh,
            local_pub_spki,
            local_channels,
            peer_channels: Vec::new(),
            status: AuthStatus::Unauthenticated,
            peer_bt_mac: None,
            session_secret: None,
        }
    }

    pub fn peer_channels(&self) -> &[String] {
        &self.peer_channels
    }

    pub fn status(&self) -> AuthStatus {
        self.status
    }

    pub fn peer_bt_mac(&self) -> Option<[u8; 6]> {
        self.peer_bt_mac
    }

    pub fn session_secret(&self) -> Option<[u8; 32]> {
        self.session_secret
    }

    pub fn app_session_key(&self, app_id: i32) -> Result<[u8; 32], TransportError> {
        let secret = self.session_secret.ok_or(TransportError::NotAuthenticated)?;
        Ok(derive_app_session_key(&secret, app_id))
    }

    fn select_auth_iv(&self) -> [u8; 12] {
        // Verified in AuthCommandBuilder::GetAuthCommandPacket:
        // AuthType::Account (1) uses 12B all-zero IV; AuthType::Family (32) uses random 12B IV.
        if self.config.auth_type == AuthType::Family {
            let mut iv = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut iv);
            iv
        } else {
            [0u8; 12]
        }
    }

    fn wrap_auth_command(&self, cmd: &AuthCommand) -> Result<CommandPacket, TransportError> {
        let iv = self.select_auth_iv();
        let encrypted = aes256_gcm_encrypt(&self.config.user_aes_key, &iv, &cmd.encode_to_vec())?;
        Ok(CommandPacket {
            handler_id: HandlerId::Authentication as i32,
            seq_number: 0,
            payload: encrypted,
            adv_payload: Vec::new(),
            scpm_revision_number: 0,
            auth_type: Some(self.config.auth_type as i32),
            iv: Some(iv.to_vec()),
        })
    }

    /// Step 1 (Initiator): builds `AUTH_INITIATE (1)` encrypted in `CommandPacket(handlerId=0)`.
    pub fn initiate(&mut self) -> Result<CommandPacket, TransportError> {
        self.status = AuthStatus::InProgress;
        let cmd = AuthCommand {
            command: AuthCommandKind::AuthInitiate as i32,
            result: 0,
            address: self.config.local_bt_mac.to_vec(),
            nonce: self.local_pub_spki.clone(),
            hash: Vec::new(),
            channel: self.local_channels.clone(),
            support_tcp_keep: self.config.support_tcp_keep,
            scpm_revision_number: Some(self.config.scpm_revision),
            member_id: self.config.member_id,
        };
        self.wrap_auth_command(&cmd)
    }

    /// Processes an incoming `CommandPacket(handlerId=0)` through the 3-way `AuthHandler` state machine.
    pub fn handle_packet<F>(
        &mut self,
        pkt: &CommandPacket,
        allowed_peer: F,
    ) -> Result<AuthStepResult, TransportError>
    where
        F: Fn(&[u8; 6]) -> bool,
    {
        if pkt.handler_id != HandlerId::Authentication as i32 {
            return Err(TransportError::Protocol(format!(
                "expected HandlerId::Authentication(0), got {}",
                pkt.handler_id
            )));
        }
        let iv: [u8; 12] = match &pkt.iv {
            Some(bytes) if bytes.len() == 12 => {
                let mut arr = [0u8; 12];
                arr.copy_from_slice(bytes);
                arr
            }
            Some(bytes) if !bytes.is_empty() => {
                return Err(TransportError::AuthFailed(format!("invalid auth IV len {}", bytes.len())));
            }
            _ => [0u8; 12],
        };

        let pt = aes256_gcm_decrypt(&self.config.user_aes_key, &iv, &pkt.payload)?;
        let auth_cmd = AuthCommand::decode(pt.as_slice())
            .map_err(|e| TransportError::AuthFailed(format!("AuthCommand decode: {e}")))?;
        tracing::info!(
            command = auth_cmd.command,
            result = auth_cmd.result,
            addr_len = auth_cmd.address.len(),
            addr_hex = %hex::encode_upper(&auth_cmd.address),
            nonce_len = auth_cmd.nonce.len(),
            hash_len = auth_cmd.hash.len(),
            scpm_rev = ?auth_cmd.scpm_revision_number,
            "Decoded peer AuthCommand"
        );
        let kind = AuthCommandKind::try_from(auth_cmd.command)
            .map_err(|_| TransportError::AuthFailed(format!("unknown AuthCommand {}", auth_cmd.command)))?;

        let parse_peer_mac = |raw: &[u8]| -> Result<[u8; 6], TransportError> {
            if raw.len() == 6 {
                let mut arr = [0u8; 6];
                arr.copy_from_slice(raw);
                return Ok(arr);
            }
            if let Ok(s) = std::str::from_utf8(raw) {
                if let Ok(mac) = crate::parse_bt_mac(s) {
                    return Ok(mac);
                }
            }
            if raw.is_empty() {
                return Ok([0u8; 6]);
            }
            Err(TransportError::AuthFailed(format!(
                "invalid peer BT MAC length {} ({})",
                raw.len(),
                hex::encode_upper(raw)
            )))
        };

        match kind {
            AuthCommandKind::AuthInitiate => {
                if !auth_cmd.channel.is_empty() {
                    self.peer_channels = auth_cmd.channel.clone();
                }
                let peer_mac = parse_peer_mac(&auth_cmd.address)?;
                if !allowed_peer(&peer_mac) {
                    return Err(TransportError::AuthFailed("peer BT MAC not registered in account".into()));
                }
                let secret = self.ecdh.derive_shared_secret(&auth_cmd.nonce)?;
                let remote_hash = nonce_hash_6(&auth_cmd.nonce);
                self.peer_bt_mac = Some(peer_mac);
                self.session_secret = Some(secret);
                self.status = AuthStatus::InProgress;

                let reply_cmd = AuthCommand {
                    command: AuthCommandKind::AuthInitiateReply as i32,
                    result: 0,
                    address: self.config.local_bt_mac.to_vec(),
                    nonce: self.local_pub_spki.clone(),
                    hash: remote_hash.to_vec(),
                    channel: Vec::new(),
                    support_tcp_keep: self.config.support_tcp_keep,
                    scpm_revision_number: Some(self.config.scpm_revision),
                    member_id: self.config.member_id,
                };
                Ok(AuthStepResult {
                    reply: Some(self.wrap_auth_command(&reply_cmd)?),
                    status: self.status,
                    peer_bt_mac: self.peer_bt_mac,
                    session_secret: self.session_secret,
                })
            }
            AuthCommandKind::AuthInitiateReply => {
                if auth_cmd.result != 0 {
                    return Err(TransportError::AuthFailed(format!(
                        "peer rejected AuthInitiate with result={}",
                        auth_cmd.result
                    )));
                }
                let peer_mac = parse_peer_mac(&auth_cmd.address)?;
                if !allowed_peer(&peer_mac) {
                    return Err(TransportError::AuthFailed("peer BT MAC not registered in account".into()));
                }
                let expected_hash = nonce_hash_6(&self.local_pub_spki);
                if auth_cmd.hash.as_slice() != expected_hash {
                    return Err(TransportError::AuthFailed("VerifyNonceHash mismatch".into()));
                }
                let secret = self.ecdh.derive_shared_secret(&auth_cmd.nonce)?;
                let remote_hash = nonce_hash_6(&auth_cmd.nonce);
                self.peer_bt_mac = Some(peer_mac);
                self.session_secret = Some(secret);
                self.status = AuthStatus::Authenticated;

                let reply_cmd = AuthCommand {
                    command: AuthCommandKind::AuthReply as i32,
                    result: 0,
                    address: Vec::new(),
                    nonce: Vec::new(),
                    hash: remote_hash.to_vec(),
                    channel: Vec::new(),
                    support_tcp_keep: self.config.support_tcp_keep,
                    scpm_revision_number: Some(self.config.scpm_revision),
                    member_id: self.config.member_id,
                };
                Ok(AuthStepResult {
                    reply: Some(self.wrap_auth_command(&reply_cmd)?),
                    status: self.status,
                    peer_bt_mac: self.peer_bt_mac,
                    session_secret: self.session_secret,
                })
            }
            AuthCommandKind::AuthReply => {
                let expected_hash = nonce_hash_6(&self.local_pub_spki);
                if auth_cmd.hash.as_slice() != expected_hash {
                    return Err(TransportError::AuthFailed("VerifyNonceHash mismatch on AUTH_REPLY".into()));
                }
                self.status = AuthStatus::Authenticated;
                Ok(AuthStepResult {
                    reply: None,
                    status: self.status,
                    peer_bt_mac: self.peer_bt_mac,
                    session_secret: self.session_secret,
                })
            }
        }
    }

    /// Encrypts a post-auth `Command` into `CommandPacket` using AES-256-CBC+PKCS7 with `SecreteKey` (#10),
    /// optionally attaching raw BLE LTV bytes in `adv_payload` (matching `ProtoDataHelper.LoadAdditionalPayload`).
    pub fn encrypt_command_packet_with_adv(
        &self,
        handler_id: HandlerId,
        seq_number: i32,
        cmd: &Command,
        adv_payload: Vec<u8>,
    ) -> Result<CommandPacket, TransportError> {
        let secret = self.session_secret.ok_or(TransportError::NotAuthenticated)?;
        let encrypted = aes256_cbc_encrypt(&secret, &cmd.encode_to_vec())?;
        Ok(CommandPacket {
            handler_id: handler_id as i32,
            seq_number,
            payload: encrypted,
            adv_payload,
            scpm_revision_number: self.config.scpm_revision,
            auth_type: None,
            iv: None,
        })
    }

    /// Encrypts a post-auth `Command` into `CommandPacket` using AES-256-CBC+PKCS7 with `SecreteKey` (#10).
    pub fn encrypt_command_packet(
        &self,
        handler_id: HandlerId,
        seq_number: i32,
        cmd: &Command,
    ) -> Result<CommandPacket, TransportError> {
        self.encrypt_command_packet_with_adv(handler_id, seq_number, cmd, Vec::new())
    }

    /// Decrypts a post-auth `CommandPacket.payload` using AES-256-CBC+PKCS7 with `SecreteKey` (#10).
    pub fn decrypt_command_packet(&self, pkt: &CommandPacket) -> Result<Command, TransportError> {
        let secret = self.session_secret.ok_or(TransportError::NotAuthenticated)?;
        let pt = aes256_cbc_decrypt(&secret, &pkt.payload)?;
        Command::decode(pt.as_slice())
            .map_err(|e| TransportError::Protocol(format!("Command decode failed: {e}")))
    }

    pub fn encrypt_chunk(&self, plaintext: &[u8]) -> Result<Chunk, TransportError> {
        let secret = self.session_secret.ok_or(TransportError::NotAuthenticated)?;
        Ok(Chunk {
            content: aes256_cbc_encrypt(&secret, plaintext)?,
        })
    }

    pub fn decrypt_chunk(&self, chunk: &Chunk) -> Result<Vec<u8>, TransportError> {
        let secret = self.session_secret.ok_or(TransportError::NotAuthenticated)?;
        aes256_cbc_decrypt(&secret, &chunk.content)
    }
}
