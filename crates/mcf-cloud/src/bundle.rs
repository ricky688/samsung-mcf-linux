use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::CloudError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UserAesKey {
    #[serde(default)]
    pub user_aes_key_id: i32,
    #[serde(default)]
    pub aes128_key: Option<String>,
    pub aes256_key: String,
    pub expire_time: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CloudDeviceInfo {
    pub bt_mac: String,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub device_type: Option<String>,
    #[serde(default)]
    pub irk: Option<String>,
    #[serde(default)]
    pub member_id: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CloudKeyBundle {
    #[serde(default)]
    pub guid: String,
    pub user_fingerprint: String,
    #[serde(default)]
    pub revision: i32,
    #[serde(default)]
    pub user_aes_keys: Vec<UserAesKey>,
    #[serde(default)]
    pub device_info_list: Vec<CloudDeviceInfo>,
    #[serde(default)]
    pub user_certificate: Option<String>,
    #[serde(default)]
    pub server_certificate: Option<String>,
    #[serde(default)]
    pub this_device_bt_mac: Option<String>,
}

impl CloudKeyBundle {
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, CloudError> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), CloudError> {
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Mirrors `SCDataHolder::GetPersonalAccountAESKey`: selects the
    /// soonest-expiring key with `expire_time > now_ms` and decodes its
    /// Base64 AES-256 key bytes.
    pub fn active_aes256_key_at(&self, now_ms: i64) -> Result<[u8; 32], CloudError> {
        let best = self
            .user_aes_keys
            .iter()
            .filter(|k| k.expire_time > now_ms)
            .min_by_key(|k| k.expire_time - now_ms)
            .ok_or(CloudError::NoActiveAesKey)?;

        let decoded = base64::engine::general_purpose::STANDARD
            .decode(best.aes256_key.trim())
            .map_err(|e| CloudError::InvalidKey(e.to_string()))?;
        decoded
            .try_into()
            .map_err(|v: Vec<u8>| CloudError::InvalidKey(format!("expected 32B AES-256 key, got {}", v.len())))
    }

    pub fn active_aes256_key(&self) -> Result<[u8; 32], CloudError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        self.active_aes256_key_at(now_ms)
    }

    pub fn is_my_device(&self, bt_mac: &str) -> bool {
        let target = normalize_bt_mac(bt_mac);
        self.device_info_list
            .iter()
            .any(|d| d.member_id == 0 && normalize_bt_mac(&d.bt_mac) == target)
    }

    pub fn find_device(&self, bt_mac: &str) -> Option<&CloudDeviceInfo> {
        let target = normalize_bt_mac(bt_mac);
        self.device_info_list
            .iter()
            .find(|d| normalize_bt_mac(&d.bt_mac) == target)
    }
}

pub fn normalize_bt_mac(mac: &str) -> String {
    mac.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}
