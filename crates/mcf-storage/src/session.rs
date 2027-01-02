use std::time::Duration;

use mcf_proto::HandlerId;
use mcf_transport::{McfConnection, TransportError};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info};

use crate::p2p::{P2pGroupHandle, WpaGoP2pDriver};
use crate::protocol::{
    build_client_connect_command, build_client_connect_command_with_role,
    build_client_disconnect_command, build_create_network_request_command,
    build_create_network_response_command, build_simple_message_command, decode_simple_message,
    ApInfo, ApNetworkInfo, CreateNetworkInfo, SmbCredentials, SmbCredentialsStatus,
    SmbServerStatus, StorageShareMessage, CLIENT_CMD_CONNECT, CLIENT_CMD_CREATE_NETWORK,
    NETWORK_ROLE_GROUP_OWNER, NETWORK_TOPOLOGY_MESH, NETWORK_TYPE_BT, NETWORK_TYPE_WIFI_LAN,
    STORAGE_SHARE_APP_ID,
};

#[derive(Debug, Error)]
pub enum StorageShareError {
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("permission rejected on Galaxy device")]
    PermissionRejected,
    #[error("timeout waiting for Galaxy Storage Share response")]
    Timeout,
    #[error("mount error: {0}")]
    Mount(String),
}

/// Client driving Samsung Storage Share (`appId = 10`, `HandlerId::Client = 6`)
/// over any authenticated `McfConnection<S>` (BT RFCOMM or LAN TCP).
pub struct StorageShareClient<S> {
    conn: McfConnection<S>,
    local_device_id: String,
    next_seq: i32,
    next_msg_id: u8,
    started_p2p_go: bool,
    active_p2p_go: Option<P2pGroupHandle>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> StorageShareClient<S> {
    pub fn new(conn: McfConnection<S>, local_device_id: impl Into<String>) -> Self {
        Self {
            conn,
            local_device_id: local_device_id.into(),
            next_seq: 1,
            next_msg_id: 1,
            started_p2p_go: false,
            active_p2p_go: None,
        }
    }

    pub async fn open_session(&mut self) -> Result<(), StorageShareError> {
        let cmd = build_client_connect_command(
            STORAGE_SHARE_APP_ID,
            NETWORK_TYPE_BT,
            NETWORK_TOPOLOGY_MESH,
            "",
        );
        self.send_client_cmd(&cmd).await?;
        self.wait_client_connect_response().await?;
        Ok(())
    }

    /// Sends `ClientConnect` requesting `NETWORK_TYPE_WIFI_LAN (12)` with local `APInfo` JSON.
    pub async fn open_wifi_session(
        &mut self,
        ap_info: &ApInfo,
        role: u8,
    ) -> Result<Option<ApInfo>, StorageShareError> {
        self.open_network_session(NETWORK_TYPE_WIFI_LAN, role, ap_info)
            .await
    }

    /// Sends `ClientConnect` with explicit `network_type` (`12 = WIFI_LAN`, `13 = WIFI_P2P`),
    /// `role`, and `APInfo` JSON. Returns the peer's `APInfo` JSON if present.
    pub async fn open_network_session(
        &mut self,
        network_type: u8,
        role: u8,
        ap_info: &ApInfo,
    ) -> Result<Option<ApInfo>, StorageShareError> {
        let mut effective_ap = ap_info.clone();
        let is_p2p_offer = effective_ap
            .net_array
            .as_ref()
            .is_some_and(|arr| arr.iter().any(|n| n.net_type.as_deref() == Some("p2p")));
        if is_p2p_offer && self.active_p2p_go.is_none() {
            let req_freq = effective_ap
                .net_array
                .as_ref()
                .and_then(|arr| arr.first())
                .map(|n| n.frq)
                .filter(|&f| f > 0)
                .unwrap_or(5200);
            let go_handle =
                tokio::task::spawn_blocking(move || WpaGoP2pDriver::start_go(req_freq))
                    .await
                    .map_err(|e| {
                        StorageShareError::Protocol(format!("P2P GO task panicked: {e}"))
                    })??;
            self.started_p2p_go = true;
            if let Some(ref mac) = go_handle.mac {
                effective_ap.id = Some(mac.clone());
                if let Some(ref mut arr) = effective_ap.net_array {
                    for n in arr.iter_mut() {
                        if n.net_type.as_deref() == Some("p2p") {
                            n.mac = Some(mac.clone());
                            n.id = Some(mac.clone());
                        }
                    }
                }
            }
            self.active_p2p_go = Some(go_handle);
        }

        let extra = serde_json::to_string(&effective_ap)
            .map_err(|e| StorageShareError::Protocol(format!("APInfo serialize failed: {e}")))?;
        info!(
            app_id = STORAGE_SHARE_APP_ID,
            network_type,
            role,
            ap_info = %extra,
            "Sending ClientConnect for Storage Share"
        );
        let cmd = build_client_connect_command_with_role(
            STORAGE_SHARE_APP_ID,
            network_type,
            role,
            NETWORK_TOPOLOGY_MESH,
            &extra,
        );
        self.send_client_cmd(&cmd).await?;
        self.wait_client_connect_response().await
    }

    /// Sends `CLIENT_CMD_CREATE_NETWORK (5)` with `CreateNetworkInfo` JSON and waits for response.
    pub async fn request_create_network(
        &mut self,
        info: &CreateNetworkInfo,
    ) -> Result<Option<CreateNetworkInfo>, StorageShareError> {
        let cmd = build_create_network_request_command(STORAGE_SHARE_APP_ID, info)?;
        info!(?info, "Sending ClientCreateNetwork (5) for Storage Share P2P");
        self.send_client_cmd(&cmd).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err(StorageShareError::Timeout);
            }
            let (pkt, reply) = tokio::time::timeout(rem, self.conn.recv_command())
                .await
                .map_err(|_| StorageShareError::Timeout)??;
            if pkt.handler_id == HandlerId::Client as i32
                && reply.command_id == CLIENT_CMD_CREATE_NETWORK
            {
                let raw = if reply.payload.len() > 1 {
                    String::from_utf8_lossy(&reply.payload[1..]).into_owned()
                } else {
                    String::new()
                };
                info!(
                    cmd_type = reply.cmd_type,
                    payload_len = reply.payload.len(),
                    raw = %raw,
                    "Received ClientCreateNetwork response/event"
                );
                let parsed = serde_json::from_str::<CreateNetworkInfo>(&raw).ok();
                return Ok(parsed);
            }
        }
    }

    async fn wait_client_connect_response(&mut self) -> Result<Option<ApInfo>, StorageShareError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err(StorageShareError::Timeout);
            }
            let (pkt, reply) = tokio::time::timeout(rem, self.conn.recv_command())
                .await
                .map_err(|_| StorageShareError::Timeout)??;
            if pkt.handler_id == HandlerId::Client as i32
                && reply.command_id == CLIENT_CMD_CREATE_NETWORK
                && reply.cmd_type == mcf_proto::CommandType::Request as i32
            {
                let raw = if reply.payload.len() > 1 {
                    String::from_utf8_lossy(&reply.payload[1..]).into_owned()
                } else {
                    String::new()
                };
                info!(
                    payload_len = reply.payload.len(),
                    raw = %raw,
                    "Received ClientCreateNetwork Request (C=5, T=1) from Galaxy phone"
                );
                let peer_req = serde_json::from_str::<CreateNetworkInfo>(&raw).ok();
                let frq = peer_req.as_ref().map(|r| r.frq).unwrap_or(5200);

                // Reuse our already-running P2P GO (whose p2p_device_address matches C=1, T=1),
                // or start one on demand if not pre-started.
                let go_handle = if let Some(existing) = self.active_p2p_go.clone() {
                    existing
                } else {
                    let h = tokio::task::spawn_blocking(move || WpaGoP2pDriver::start_go(frq))
                        .await
                        .map_err(|e| {
                            StorageShareError::Protocol(format!("P2P GO task panicked: {e}"))
                        })??;
                    self.started_p2p_go = true;
                    self.active_p2p_go = Some(h.clone());
                    h
                };

                let resp_info = CreateNetworkInfo {
                    net_type: Some("p2p".into()),
                    ip: Some(go_handle.local_ip),
                    subnet: Some(go_handle.subnet),
                    mac: go_handle.mac.or_else(crate::p2p::detect_p2p_device_mac),
                    ssid: go_handle.ssid,
                    frq: 2437,
                    role: Some(NETWORK_ROLE_GROUP_OWNER as i32),
                    ..Default::default()
                };
                let resp_cmd =
                    build_create_network_response_command(STORAGE_SHARE_APP_ID, &resp_info)?;
                info!(?resp_info, "Sending ClientCreateNetwork Response (C=5, T=2) with P2P GO IP");
                self.send_client_cmd(&resp_cmd).await?;
            }
            if pkt.handler_id == HandlerId::Client as i32
                && reply.command_id == CLIENT_CMD_CONNECT
                && reply.cmd_type == mcf_proto::CommandType::Response as i32
            {
                let result_code = reply.payload.get(2).copied().unwrap_or(0);
                let extra_str = if reply.payload.len() > 3 {
                    String::from_utf8_lossy(&reply.payload[3..]).into_owned()
                } else {
                    String::new()
                };
                info!(
                    payload_len = reply.payload.len(),
                    result_code,
                    extra = %extra_str,
                    "Received ClientConnect response for Storage Share"
                );
                if result_code != 0 && result_code != 1 {
                    return Err(StorageShareError::Protocol(format!(
                        "Storage Share ClientConnect rejected with code {result_code} (extra={extra_str})"
                    )));
                }
                let peer_ap = if extra_str.starts_with('{') {
                    serde_json::from_str::<ApInfo>(&extra_str).ok()
                } else {
                    None
                };
                return Ok(peer_ap);
            }
        }
    }

    pub async fn send_message(&mut self, msg: &StorageShareMessage) -> Result<(), StorageShareError> {
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1).max(1);
        let cmd = build_simple_message_command(STORAGE_SHARE_APP_ID, msg_id, &msg.encode());
        self.send_client_cmd(&cmd).await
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
            let (pkt, cmd) = tokio::time::timeout(rem, self.conn.recv_command())
                .await
                .map_err(|_| StorageShareError::Timeout)??;
            debug!(
                handler_id = pkt.handler_id,
                cmd_id = cmd.command_id,
                cmd_type = cmd.cmd_type,
                payload_len = cmd.payload.len(),
                "Received MCF command during StorageShare session"
            );
            if pkt.handler_id == HandlerId::Client as i32 {
                if let Some((app_id, _msg_id, body)) = decode_simple_message(&cmd) {
                    if app_id == STORAGE_SHARE_APP_ID {
                        return StorageShareMessage::parse(&body);
                    }
                }
            }
        }
    }

    /// Queries `smbServerStatusReq` and returns the phone's `ksmbd` state.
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

    /// Requests SMB3 credentials from the Galaxy phone (starting `ksmbd` if needed).
    /// If the phone shows a first-time consent dialog (`permissionRequested`), waits up to
    /// `consent_timeout` for the user to tap Allow.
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
        self.disconnect_only().await
    }

    pub async fn disconnect_only(mut self) -> Result<(), StorageShareError> {
        let disc = build_client_disconnect_command(STORAGE_SHARE_APP_ID);
        let _ = self.send_client_cmd(&disc).await;
        self.conn.shutdown().await;
        if self.started_p2p_go {
            tokio::task::spawn_blocking(WpaGoP2pDriver::stop_go).await.ok();
        }
        Ok(())
    }

    async fn send_client_cmd(&mut self, cmd: &mcf_proto::Command) -> Result<(), StorageShareError> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.conn
            .send_command(HandlerId::Client, seq, cmd)
            .await?;
        Ok(())
    }
}

fn ipv4_network_subnet(ip: &str, prefix: u8) -> Option<String> {
    let addr: std::net::Ipv4Addr = ip.parse().ok()?;
    let mask: u32 = if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    };
    Some(std::net::Ipv4Addr::from(u32::from(addr) & mask).to_string())
}

/// Detects the active Linux Wi-Fi interface IP, subnet address (`ip & mask`), BSSID, SSID, MAC,
/// and frequency (preferring real `/sys/class/net/*/wireless` interfaces so VPN `tun`/`wg` routes
/// do not shadow LAN/hotspot) and constructs an `ApInfo` payload for `ClientConnect`.
pub fn detect_local_wifi_ap_info(tcp_port: u16, role: i32) -> ApInfo {
    let mut iface = None;
    let mut local_ip = None;
    let mut subnet = None;

    // 1. Prefer an active wireless interface with an IPv4 address.
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let dev = entry.file_name().to_string_lossy().into_owned();
            if !entry.path().join("wireless").exists() {
                continue;
            }
            if let Ok(out) = std::process::Command::new("ip")
                .args(["-4", "-o", "addr", "show", "dev", &dev])
                .output()
            {
                let s = String::from_utf8_lossy(&out.stdout);
                for line in s.lines() {
                    let tokens: Vec<&str> = line.split_whitespace().collect();
                    if let Some(pos) = tokens.iter().position(|t| *t == "inet") {
                        if let Some(cidr) = tokens.get(pos + 1) {
                            let mut parts = cidr.split('/');
                            if let Some(ip) = parts.next() {
                                iface = Some(dev.clone());
                                local_ip = Some(ip.to_string());
                                let pfx = parts
                                    .next()
                                    .and_then(|p| p.parse::<u8>().ok())
                                    .unwrap_or(24);
                                subnet = ipv4_network_subnet(ip, pfx);
                                break;
                            }
                        }
                    }
                }
            }
            if local_ip.is_some() {
                break;
            }
        }
    }

    // 2. Fallback to default route if no wireless IPv4 found (e.g. Ethernet LAN).
    if local_ip.is_none() {
        if let Ok(out) = std::process::Command::new("ip")
            .args(["-4", "route", "get", "1.1.1.1"])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            let tokens: Vec<&str> = s.split_whitespace().collect();
            for w in tokens.windows(2) {
                if w[0] == "dev" && iface.is_none() {
                    iface = Some(w[1].to_string());
                } else if w[0] == "src" && local_ip.is_none() {
                    local_ip = Some(w[1].to_string());
                }
            }
        }
    }

    let mut bssid = None;
    let mut ssid = None;
    let mut frq = 0i32;
    if let Some(ref dev) = iface {
        if let Ok(out) = std::process::Command::new("iw")
            .args(["dev", dev, "link"])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            for line in s.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("Connected to ") {
                    if let Some(mac) = rest.split_whitespace().next() {
                        bssid = Some(mac.to_ascii_uppercase());
                    }
                } else if let Some(rest) = line.strip_prefix("SSID: ") {
                    ssid = Some(rest.trim().to_string());
                } else if let Some(rest) = line.strip_prefix("freq: ") {
                    if let Ok(f) = rest.trim().parse::<f32>() {
                        frq = f as i32;
                    }
                }
            }
        }
    }

    let mac = iface.as_deref().and_then(|dev| {
        std::fs::read_to_string(format!("/sys/class/net/{dev}/address"))
            .ok()
            .map(|s| s.trim().to_ascii_uppercase())
    });

    let net_info = ApNetworkInfo {
        net_type: Some("WIFI".into()),
        id: bssid.clone(),
        ip: local_ip.clone(),
        lpt: tcp_port,
        ssid,
        subnet,
        mac,
        frq,
    };

    ApInfo {
        id: bssid,
        ip: local_ip,
        pt: tcp_port,
        skcf: false,
        role,
        array: Some(vec![net_info]),
        net_array: None,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcf_proto::AuthType;
    use mcf_transport::AuthConfig;

    #[tokio::test]
    async fn duplex_storage_share_credentials_and_unmount_roundtrip() {
        let key = [0x33u8; 32];
        let cfg_a = AuthConfig {
            user_aes_key: key,
            local_bt_mac: [0x64, 0x57, 0xBA, 0x53, 0x4A, 0x2A],
            auth_type: AuthType::Account,
            scpm_revision: 272,
            member_id: None,
            support_tcp_keep: false,
        };
        let cfg_b = AuthConfig {
            user_aes_key: key,
            local_bt_mac: [0x80, 0x07, 0x94, 0xDD, 0x58, 0x1C],
            auth_type: AuthType::Account,
            scpm_revision: 272,
            member_id: None,
            support_tcp_keep: false,
        };
        let (sa, sb) = tokio::io::duplex(16384);
        let (ca, cb) = tokio::join!(
            McfConnection::connect_with_stream(sa, cfg_a, |_| true),
            McfConnection::accept_with_stream(sb, cfg_b, |_| true),
        );
        let mut client = StorageShareClient::new(ca.unwrap(), "AA:BB:CC:DD:EE:FF");
        let mut phone = cb.unwrap();

        let phone_task = tokio::spawn(async move {
            let (p1, c1) = phone.recv_command().await.unwrap();
            assert_eq!(p1.handler_id, HandlerId::Client as i32);
            assert_eq!(c1.command_id, crate::CLIENT_CMD_CONNECT);
            let conn_ack = mcf_proto::Command {
                command_id: crate::CLIENT_CMD_CONNECT,
                cmd_type: mcf_proto::CommandType::Response as i32,
                payload: vec![STORAGE_SHARE_APP_ID, NETWORK_TYPE_BT, 0],
            };
            phone.send_command(HandlerId::Client, 1, &conn_ack).await.unwrap();

            let (_, c2) = phone.recv_command().await.unwrap();
            let (app_id, _, body) = decode_simple_message(&c2).unwrap();
            assert_eq!(app_id, STORAGE_SHARE_APP_ID);
            assert_eq!(body, "smbGetCredentialsReq#AA:BB:CC:DD:EE:FF");

            let resp = build_simple_message_command(
                STORAGE_SHARE_APP_ID,
                1,
                r#"smbGetCredentialsResp#{"permissionStatus":"permissionAllowed","ip":"10.0.0.2","resource":"Internal","credentials":"{\"user\":\"u1\",\"password\":\"pw\"}"}"#,
            );
            phone.send_command(HandlerId::Client, 1, &resp).await.unwrap();

            let (_, c3) = phone.recv_command().await.unwrap();
            let (_, _, body3) = decode_simple_message(&c3).unwrap();
            assert_eq!(body3, "smbUnmountReq#AA:BB:CC:DD:EE:FF");
            let uresp = build_simple_message_command(STORAGE_SHARE_APP_ID, 2, "smbUnmountResp");
            phone.send_command(HandlerId::Client, 2, &uresp).await.unwrap();
        });

        client.open_session().await.unwrap();
        let creds = client
            .request_credentials(Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(creds.ip, "10.0.0.2");
        assert_eq!(creds.resource, "Internal");
        assert_eq!(creds.user, "u1");
        assert_eq!(creds.password, "pw");
        client.unmount_and_close().await.unwrap();
        phone_task.await.unwrap();
    }
}
