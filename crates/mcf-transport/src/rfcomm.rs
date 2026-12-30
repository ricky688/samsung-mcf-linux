use std::time::Duration;

use bluer::rfcomm::{Profile, ProfileHandle, Role, Stream as RfcommStream};
use bluer::{Address, Session};
use futures::StreamExt;
use uuid::Uuid;

use crate::auth::AuthConfig;
use crate::ble::CONTINUITY_MSG_SPP_UUID;
use crate::tcp::McfConnection;
use crate::{parse_bt_mac, TransportError};

/// Default idle timeout before closing an on-demand RFCOMM session so neither
/// the Linux laptop nor Galaxy phone holds a continuous Classic ACL link.
pub const DEFAULT_RFCOMM_IDLE_SECS: u64 = 15;

pub fn continuity_spp_uuid() -> Uuid {
    Uuid::parse_str(CONTINUITY_MSG_SPP_UUID).expect("valid CONTINUITY_MSG_SPP_UUID")
}

pub fn parse_bluer_addr(mac: &str) -> Result<Address, TransportError> {
    let bytes = parse_bt_mac(mac)?;
    Ok(Address::new(bytes))
}

pub fn format_bluer_addr(addr: Address) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        addr.0[0], addr.0[1], addr.0[2], addr.0[3], addr.0[4], addr.0[5]
    )
}

/// On-demand BlueZ RFCOMM/SPP endpoint registering `CONTINUITY_MSG_SPP`
/// (`3A622E58-C035-4A26-928C-5601DDE7C657`) once for both incoming and outgoing connections.
pub struct McfRfcommServer {
    session: Session,
    handle: ProfileHandle,
}

impl McfRfcommServer {
    pub async fn bind() -> Result<Self, TransportError> {
        let session = Session::new()
            .await
            .map_err(|e| TransportError::Bluetooth(format!("BlueZ session failed: {e}")))?;
        let profile = Profile {
            uuid: continuity_spp_uuid(),
            name: Some("Samsung MCF Continuity".into()),
            role: None, // supports both incoming server and outgoing client connections
            require_authentication: Some(true),
            require_authorization: Some(false),
            auto_connect: Some(false),
            ..Default::default()
        };
        let handle = session
            .register_profile(profile)
            .await
            .map_err(|e| TransportError::Bluetooth(format!("register_profile failed: {e}")))?;
        Ok(Self { session, handle })
    }

    pub async fn accept(&mut self) -> Result<(RfcommStream, Address), TransportError> {
        let req = self
            .handle
            .next()
            .await
            .ok_or_else(|| TransportError::Bluetooth("RFCOMM profile handle closed".into()))?;
        let peer = req.device();
        let stream = req
            .accept()
            .map_err(|e| TransportError::Bluetooth(format!("RFCOMM accept failed: {e}")))?;
        Ok((stream, peer))
    }

    /// Opens an outgoing RFCOMM connection to `bt_mac` reusing the already-registered BlueZ profile.
    pub async fn connect_and_auth<F>(
        &mut self,
        bt_mac: &str,
        config: AuthConfig,
        allowed_peer: F,
    ) -> Result<McfConnection<RfcommStream>, TransportError>
    where
        F: Fn(&[u8; 6]) -> bool,
    {
        let addr = parse_bluer_addr(bt_mac)?;
        let adapter = self
            .session
            .default_adapter()
            .await
            .map_err(|e| TransportError::Bluetooth(format!("default_adapter failed: {e}")))?;
        let device = adapter
            .device(addr)
            .map_err(|e| TransportError::Bluetooth(format!("BlueZ device lookup failed: {e}")))?;

        let spp_uuid = continuity_spp_uuid();
        let connect_fut = device.connect_profile(&spp_uuid);
        let accept_fut = async {
            self.handle
                .next()
                .await
                .ok_or_else(|| TransportError::Bluetooth("RFCOMM profile handle closed".into()))?
                .accept()
                .map_err(|e| TransportError::Bluetooth(format!("RFCOMM accept failed: {e}")))
        };

        let (conn_res, stream_res) = tokio::time::timeout(
            Duration::from_secs(12),
            async { tokio::join!(connect_fut, accept_fut) },
        )
        .await
        .map_err(|_| TransportError::Bluetooth("RFCOMM connect timed out after 12s".into()))?;

        conn_res.map_err(|e| TransportError::Bluetooth(format!("connect_profile failed: {e}")))?;
        let stream = stream_res?;
        McfConnection::connect_with_stream(stream, config, allowed_peer).await
    }

    /// Explicitly asks BlueZ to tear down the `CONTINUITY_MSG_SPP` RFCOMM profile on `bt_mac`
    /// so subsequent on-demand `connect_profile` calls never hit `AlreadyConnected`.
    pub async fn disconnect_peer(&self, bt_mac: &str) {
        if let Ok(addr) = parse_bluer_addr(bt_mac) {
            if let Ok(adapter) = self.session.default_adapter().await {
                if let Ok(device) = adapter.device(addr) {
                    let spp_uuid = continuity_spp_uuid();
                    let _ = device.disconnect_profile(&spp_uuid).await;
                }
            }
        }
    }
}

/// Connects on-demand to a paired Galaxy peer over Classic RFCOMM (`CONTINUITY_MSG_SPP`)
/// and completes the 3-way NIST P-256 ECDH + AES-256-GCM handshake.
pub async fn connect_rfcomm_and_auth<F>(
    bt_mac: &str,
    config: AuthConfig,
    allowed_peer: F,
) -> Result<McfConnection<RfcommStream>, TransportError>
where
    F: Fn(&[u8; 6]) -> bool,
{
    let addr = parse_bluer_addr(bt_mac)?;
    let session = Session::new()
        .await
        .map_err(|e| TransportError::Bluetooth(format!("BlueZ session failed: {e}")))?;
    let adapter = session
        .default_adapter()
        .await
        .map_err(|e| TransportError::Bluetooth(format!("default_adapter failed: {e}")))?;
    let device = adapter
        .device(addr)
        .map_err(|e| TransportError::Bluetooth(format!("BlueZ device lookup failed: {e}")))?;

    let profile = Profile {
        uuid: continuity_spp_uuid(),
        name: Some("Samsung MCF Continuity Client".into()),
        role: Some(Role::Client),
        require_authentication: Some(true),
        require_authorization: Some(false),
        auto_connect: Some(false),
        ..Default::default()
    };
    let mut handle = session
        .register_profile(profile)
        .await
        .map_err(|e| TransportError::Bluetooth(format!("register_profile(client) failed: {e}")))?;

    let spp_uuid = continuity_spp_uuid();
    let connect_fut = device.connect_profile(&spp_uuid);
    let accept_fut = async {
        handle
            .next()
            .await
            .ok_or_else(|| TransportError::Bluetooth("RFCOMM client handle closed".into()))?
            .accept()
            .map_err(|e| TransportError::Bluetooth(format!("RFCOMM client accept failed: {e}")))
    };

    let (conn_res, stream_res) = tokio::time::timeout(
        Duration::from_secs(12),
        async { tokio::join!(connect_fut, accept_fut) },
    )
    .await
    .map_err(|_| TransportError::Bluetooth("RFCOMM connect timed out after 12s".into()))?;

    conn_res.map_err(|e| TransportError::Bluetooth(format!("connect_profile failed: {e}")))?;
    let stream = stream_res?;
    McfConnection::connect_with_stream(stream, config, allowed_peer).await
}
