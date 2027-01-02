use mcf_proto::{Command, CommandType};
use serde::{Deserialize, Serialize};

use crate::session::StorageShareError;

/// Verified in `Commons.dll` `AppIdUtils.STORAGE_SHARING = 10`.
pub const STORAGE_SHARE_APP_ID: u8 = 10;

/// Verified in `WindowsMCFCore.exe` `ProtoDataHelper` on `HandlerId::Client (6)`.
pub const CLIENT_CMD_CONNECT: i32 = 1;
pub const CLIENT_CMD_DISCONNECT: i32 = 2;
pub const CLIENT_CMD_SIMPLE_MESSAGE: i32 = 3;
pub const CLIENT_CMD_CREATE_NETWORK: i32 = 5;

/// Verified in `Commons.dll` `MCFCoreCommon.NetworkProfiles` (`NetworkType`, `NetworkRole`, `Topology`).
pub const NETWORK_TYPE_BT: u8 = 11;
pub const NETWORK_TYPE_WIFI_LAN: u8 = 12;
pub const NETWORK_TYPE_WIFI_P2P: u8 = 13;
pub const NETWORK_ROLE_GUEST: u8 = 30;
pub const NETWORK_ROLE_GROUP_OWNER: u8 = 31;
pub const NETWORK_ROLE_GROUP_CLIENT: u8 = 32;
pub const NETWORK_ROLE_STA: u8 = 33;
pub const NETWORK_ROLE_HOTSPOT_AP: u8 = 34;
pub const NETWORK_ROLE_HOTSPOT_STA: u8 = 35;
pub const NETWORK_TOPOLOGY_MESH: u8 = 21; // NETWORK_TOPOLOGY_1_1 (default)

/// `MCFCommons.Models.Network.APInfo` serialized as UTF-8 JSON inside `ClientConnect` `extra`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApInfo {
    #[serde(rename = "ID", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "IP", skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(rename = "PT", default)]
    pub pt: u16,
    #[serde(rename = "SKCF", default)]
    pub skcf: bool,
    #[serde(rename = "ROLE", default)]
    pub role: i32,
    #[serde(rename = "ARRAY", skip_serializing_if = "Option::is_none")]
    pub array: Option<Vec<ApNetworkInfo>>,
    #[serde(rename = "NET_ARRAY", skip_serializing_if = "Option::is_none")]
    pub net_array: Option<Vec<AvailableNetworkInfo>>,
    #[serde(rename = "CN", skip_serializing_if = "Option::is_none")]
    pub channel_name: Option<String>,
    #[serde(rename = "HI", skip_serializing_if = "Option::is_none")]
    pub handler_id: Option<i32>,
}

/// `MCFCommons.Models.Network.AvailableNetworkInfo` entry inside `APInfo.NET_ARRAY`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AvailableNetworkInfo {
    #[serde(rename = "TYPE", skip_serializing_if = "Option::is_none")]
    pub net_type: Option<String>,
    #[serde(rename = "ID", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "SSID", skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(rename = "CHANNEL", skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(rename = "PW", skip_serializing_if = "Option::is_none")]
    pub pw: Option<String>,
    #[serde(rename = "STYPE", skip_serializing_if = "Option::is_none")]
    pub stype: Option<String>,
    #[serde(rename = "FRQ", default)]
    pub frq: i32,
    #[serde(rename = "IP", skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(rename = "SUBNET", skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    #[serde(rename = "MAC", skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

/// `MCFCommons.Models.Network.CreateNetworkInfo` serialized in `CLIENT_CMD_CREATE_NETWORK (5)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateNetworkInfo {
    #[serde(rename = "TYPE", skip_serializing_if = "Option::is_none")]
    pub net_type: Option<String>,
    #[serde(rename = "IP", skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(rename = "MAC", skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(rename = "ID", skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(rename = "SSID", skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(rename = "SUBNET", skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    #[serde(rename = "FRQ", default)]
    pub frq: i32,
    #[serde(rename = "ROLE", default, skip_serializing_if = "Option::is_none")]
    pub role: Option<i32>,
}

/// `MCFCommons.Models.Network.NetworkInfo` entry inside `APInfo.ARRAY`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApNetworkInfo {
    #[serde(rename = "TYPE", skip_serializing_if = "Option::is_none")]
    pub net_type: Option<String>,
    #[serde(rename = "ID", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "IP", skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(rename = "LPT", default)]
    pub lpt: u16,
    #[serde(rename = "SSID", skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(rename = "SUBNET", skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    #[serde(rename = "MAC", skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(rename = "FRQ", default)]
    pub frq: i32,
}

/// Builds `HandlerId::Client (6)` `MakeClientConnectionPacket`.
pub fn build_client_connect_command(
    app_id: u8,
    network_type: u8,
    topology: u8,
    extra_utf8: &str,
) -> Command {
    build_client_connect_command_with_role(
        app_id,
        network_type,
        NETWORK_ROLE_GUEST,
        topology,
        extra_utf8,
    )
}

/// Builds `HandlerId::Client (6)` `MakeClientConnectionPacket` with explicit `NetworkRole`.
pub fn build_client_connect_command_with_role(
    app_id: u8,
    network_type: u8,
    role: u8,
    topology: u8,
    extra_utf8: &str,
) -> Command {
    let extra = extra_utf8.as_bytes();
    let mut payload = Vec::with_capacity(4 + extra.len());
    payload.push(app_id);
    payload.push(network_type);
    payload.push(role);
    payload.push(topology);
    payload.extend_from_slice(extra);
    Command {
        command_id: CLIENT_CMD_CONNECT,
        cmd_type: CommandType::Request as i32,
        payload,
    }
}

/// Builds `HandlerId::Client (6)` `MakeClientDisConnectionPacket`.
pub fn build_client_disconnect_command(app_id: u8) -> Command {
    Command {
        command_id: CLIENT_CMD_DISCONNECT,
        cmd_type: CommandType::Notify as i32,
        payload: vec![app_id],
    }
}

/// Builds `HandlerId::Client (6)` `MakeCreateNetworkResponsePacket` (`[app_id, utf8_json...]`).
pub fn build_create_network_response_command(
    app_id: u8,
    info: &CreateNetworkInfo,
) -> Result<Command, StorageShareError> {
    let json = serde_json::to_string(info)
        .map_err(|e| StorageShareError::Protocol(format!("CreateNetworkInfo serialize: {e}")))?;
    let mut payload = Vec::with_capacity(1 + json.len());
    payload.push(app_id);
    payload.extend_from_slice(json.as_bytes());
    Ok(Command {
        command_id: CLIENT_CMD_CREATE_NETWORK,
        cmd_type: CommandType::Response as i32,
        payload,
    })
}

/// Builds `HandlerId::Client (6)` `MakeCreateNetworkRequestPacket` (`[app_id, utf8_json...]`).
pub fn build_create_network_request_command(
    app_id: u8,
    info: &CreateNetworkInfo,
) -> Result<Command, StorageShareError> {
    let json = serde_json::to_string(info)
        .map_err(|e| StorageShareError::Protocol(format!("CreateNetworkInfo serialize: {e}")))?;
    let mut payload = Vec::with_capacity(1 + json.len());
    payload.push(app_id);
    payload.extend_from_slice(json.as_bytes());
    Ok(Command {
        command_id: CLIENT_CMD_CREATE_NETWORK,
        cmd_type: CommandType::Request as i32,
        payload,
    })
}

/// Builds `HandlerId::Client (6)` `MakeSimpleMessagePacket` (`[app_id, msg_id, utf8_body...]`).
pub fn build_simple_message_command(app_id: u8, msg_id: u8, body: &str) -> Command {
    let bytes = body.as_bytes();
    let mut payload = Vec::with_capacity(2 + bytes.len());
    payload.push(app_id);
    payload.push(msg_id);
    payload.extend_from_slice(bytes);
    Command {
        command_id: CLIENT_CMD_SIMPLE_MESSAGE,
        cmd_type: CommandType::Notify as i32,
        payload,
    }
}

/// Extracts `(app_id, msg_id, utf8_body)` from an incoming `SimpleMessage` `Command`.
pub fn decode_simple_message(cmd: &Command) -> Option<(u8, u8, String)> {
    if cmd.command_id != CLIENT_CMD_SIMPLE_MESSAGE || cmd.payload.len() < 2 {
        return None;
    }
    let app_id = cmd.payload[0];
    let msg_id = cmd.payload[1];
    let body = String::from_utf8_lossy(&cmd.payload[2..]).into_owned();
    Some((app_id, msg_id, body))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmbServerStatus {
    Stopped,
    Stopping,
    Running,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbCredentials {
    pub ip: String,
    pub port: u16,
    pub resource: String,
    pub user: String,
    pub password: String,
}

impl SmbCredentials {
    pub fn smb_uri(&self) -> String {
        let share = self.resource.trim_start_matches('/');
        if self.port == 445 {
            format!("smb://{}/{share}", self.ip)
        } else {
            format!("smb://{}:{}/{share}", self.ip, self.port)
        }
    }

    pub fn unc_path(&self) -> String {
        let share = self.resource.trim_start_matches('/');
        format!("//{}/{share}", self.ip)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmbCredentialsStatus {
    PermissionRequested,
    PermissionRejected,
    Allowed(SmbCredentials),
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageShareMessage {
    SmbServerStatusReq,
    SmbServerStatusResp(SmbServerStatus),
    SmbGetCredentialsReq { device_id: String },
    SmbGetCredentialsResp(SmbCredentialsStatus),
    SmbStorageCapacityReq,
    SmbStorageCapacityResp(String),
    SmbUnmountReq { device_id: String },
    SmbUnmountResp,
    SessionKeepAliveReq,
    SessionKeepAliveResp,
    Unknown(String),
}

#[derive(Debug, Deserialize)]
struct CredRespOuter {
    #[serde(rename = "permissionStatus")]
    permission_status: String,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    credentials: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct CredRespInner {
    user: String,
    password: String,
}

impl StorageShareMessage {
    pub fn encode(&self) -> String {
        match self {
            Self::SmbServerStatusReq => "smbServerStatusReq".into(),
            Self::SmbServerStatusResp(st) => {
                let s = match st {
                    SmbServerStatus::Stopped => "stopped",
                    SmbServerStatus::Stopping => "stopping",
                    SmbServerStatus::Running => "running",
                    SmbServerStatus::Other(v) => v.as_str(),
                };
                format!("smbServerStatusResp#{s}")
            }
            Self::SmbGetCredentialsReq { device_id } => format!("smbGetCredentialsReq#{device_id}"),
            Self::SmbStorageCapacityReq => "smbStorageCapacityReq".into(),
            Self::SmbStorageCapacityResp(json) => format!("smbStorageCapacityResp#{json}"),
            Self::SmbUnmountReq { device_id } => format!("smbUnmountReq#{device_id}"),
            Self::SmbUnmountResp => "smbUnmountResp".into(),
            Self::SessionKeepAliveReq => "sessionKeepAliveReq".into(),
            Self::SessionKeepAliveResp => "sessionKeepAliveResp".into(),
            Self::SmbGetCredentialsResp(_) | Self::Unknown(_) => String::new(),
        }
    }

    pub fn parse(raw: &str) -> Result<Self, StorageShareError> {
        let mut parts = raw.splitn(2, '#');
        let tag = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        match tag {
            "smbServerStatusReq" => Ok(Self::SmbServerStatusReq),
            "smbServerStatusResp" => Ok(Self::SmbServerStatusResp(match rest {
                "stopped" => SmbServerStatus::Stopped,
                "stopping" => SmbServerStatus::Stopping,
                "running" => SmbServerStatus::Running,
                other => SmbServerStatus::Other(other.to_string()),
            })),
            "smbGetCredentialsReq" => Ok(Self::SmbGetCredentialsReq {
                device_id: rest.to_string(),
            }),
            "smbGetCredentialsResp" => {
                if rest == "fail" || rest.is_empty() {
                    return Ok(Self::SmbGetCredentialsResp(SmbCredentialsStatus::Failed));
                }
                let outer: CredRespOuter = serde_json::from_str(rest).map_err(|e| {
                    StorageShareError::Protocol(format!("invalid smbGetCredentialsResp JSON: {e}"))
                })?;
                match outer.permission_status.as_str() {
                    "permissionRequested" => Ok(Self::SmbGetCredentialsResp(
                        SmbCredentialsStatus::PermissionRequested,
                    )),
                    "permissionRejected" => Ok(Self::SmbGetCredentialsResp(
                        SmbCredentialsStatus::PermissionRejected,
                    )),
                    "permissionAllowed" => {
                        let ip = outer.ip.ok_or_else(|| {
                            StorageShareError::Protocol("missing ip in credentials response".into())
                        })?;
                        let resource = outer.resource.ok_or_else(|| {
                            StorageShareError::Protocol(
                                "missing resource in credentials response".into(),
                            )
                        })?;
                        let inner_val = outer.credentials.ok_or_else(|| {
                            StorageShareError::Protocol(
                                "missing credentials in response".into(),
                            )
                        })?;
                        let inner: CredRespInner = match inner_val {
                            serde_json::Value::String(s) => serde_json::from_str(&s),
                            other => serde_json::from_value(other),
                        }
                        .map_err(|e| {
                            StorageShareError::Protocol(format!(
                                "invalid inner credentials JSON: {e}"
                            ))
                        })?;
                        Ok(Self::SmbGetCredentialsResp(SmbCredentialsStatus::Allowed(
                            SmbCredentials {
                                ip,
                                port: outer.port.unwrap_or(445),
                                resource,
                                user: inner.user,
                                password: inner.password,
                            },
                        )))
                    }
                    _ => Ok(Self::SmbGetCredentialsResp(SmbCredentialsStatus::Failed)),
                }
            }
            "smbStorageCapacityReq" => Ok(Self::SmbStorageCapacityReq),
            "smbStorageCapacityResp" => Ok(Self::SmbStorageCapacityResp(rest.to_string())),
            "smbUnmountReq" => Ok(Self::SmbUnmountReq {
                device_id: rest.to_string(),
            }),
            "smbUnmountResp" => Ok(Self::SmbUnmountResp),
            "sessionKeepAliveReq" => Ok(Self::SessionKeepAliveReq),
            "sessionKeepAliveResp" => Ok(Self::SessionKeepAliveResp),
            _ => Ok(Self::Unknown(raw.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_storage_share_credentials_response() {
        let raw = r#"smbGetCredentialsResp#{"permissionStatus":"permissionAllowed","ip":"10.36.143.99","resource":"GalaxyS24Ultra","credentials":"{\"user\":\"samsung\",\"password\":\"p#ss!123\"}"}"#;
        let msg = StorageShareMessage::parse(raw).unwrap();
        assert_eq!(
            msg,
            StorageShareMessage::SmbGetCredentialsResp(SmbCredentialsStatus::Allowed(
                SmbCredentials {
                    ip: "10.36.143.99".into(),
                    port: 445,
                    resource: "GalaxyS24Ultra".into(),
                    user: "samsung".into(),
                    password: "p#ss!123".into(),
                }
            ))
        );
    }

    #[test]
    fn parses_permission_requested_and_status_messages() {
        assert_eq!(
            StorageShareMessage::parse(r#"smbGetCredentialsResp#{"permissionStatus":"permissionRequested"}"#).unwrap(),
            StorageShareMessage::SmbGetCredentialsResp(SmbCredentialsStatus::PermissionRequested)
        );
        assert_eq!(
            StorageShareMessage::parse("smbServerStatusResp#stopped").unwrap(),
            StorageShareMessage::SmbServerStatusResp(SmbServerStatus::Stopped)
        );
        assert_eq!(
            StorageShareMessage::SmbGetCredentialsReq {
                device_id: "AA:BB:CC:DD:EE:FF".into()
            }
            .encode(),
            "smbGetCredentialsReq#AA:BB:CC:DD:EE:FF"
        );
    }
}
