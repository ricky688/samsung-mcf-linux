use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};

use crate::types::{ClipboardError, EXCEED_THRESHOLD_BYTES};

pub const TYPE_TEXT: &str = "TEXT";
pub const TYPE_IMAGE: &str = "IMAGE";
pub const TYPE_HTML: &str = "HTML";
pub const TYPE_FILE: &str = "FILE";

fn deserialize_i64_or_string<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct I64OrStr;
    impl<'de> serde::de::Visitor<'de> for I64OrStr {
        type Value = i64;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an integer or numeric string")
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<i64, E> {
            Ok(v)
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<i64, E> {
            Ok(v as i64)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<i64, E> {
            v.trim().parse::<i64>().map_err(E::custom)
        }
    }
    deserializer.deserialize_any(I64OrStr)
}

/// `MCFCommons.Models.MCFCore.Clipboard.Models.CDCPFileContract`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdcpFileContract {
    #[serde(rename = "originalUri", default)]
    pub original_uri: String,
    #[serde(rename = "fileName", default)]
    pub file_name: String,
    #[serde(rename = "needUriList", default)]
    pub need_uri_list: bool,
    #[serde(rename = "fileLength", default, deserialize_with = "deserialize_i64_or_string")]
    pub file_length: i64,
}

/// `MCFCommons.Models.MCFCore.Clipboard.Models.FileDataContract`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDataContract {
    #[serde(rename = "uri")]
    pub uri: String,
    #[serde(rename = "relativePath")]
    pub relative_path: String,
    #[serde(rename = "isFolder")]
    pub is_folder: bool,
    #[serde(rename = "size")]
    pub size: i64,
}

/// `MCFCommons.Models.MCFCore.Clipboard.Models.ClipboardSyncDataContract`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardSyncDataContract {
    #[serde(rename = "id", default)]
    pub id: String,
    #[serde(rename = "timestamp", default)]
    pub timestamp: String,
    #[serde(rename = "type", default)]
    pub clip_type: String,
    #[serde(rename = "source", default)]
    pub source: String,
    #[serde(rename = "text", default)]
    pub text: Option<String>,
    #[serde(rename = "html", default)]
    pub html: String,
    #[serde(rename = "files", default)]
    pub files: Vec<CdcpFileContract>,
}

fn unix_ms_string() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

impl ClipboardSyncDataContract {
    pub fn new_text(source_bt_mac: impl Into<String>, text: impl Into<String>) -> Self {
        let ts = unix_ms_string();
        Self {
            id: ts.clone(),
            timestamp: ts,
            clip_type: TYPE_TEXT.to_string(),
            source: source_bt_mac.into(),
            text: Some(text.into()),
            html: String::new(),
            files: Vec::new(),
        }
    }

    pub fn new_html(
        source_bt_mac: impl Into<String>,
        text: impl Into<String>,
        html: impl Into<String>,
    ) -> Self {
        let ts = unix_ms_string();
        Self {
            id: ts.clone(),
            timestamp: ts,
            clip_type: TYPE_HTML.to_string(),
            source: source_bt_mac.into(),
            text: Some(text.into()),
            html: html.into(),
            files: Vec::new(),
        }
    }

    pub fn new_image(
        source_bt_mac: impl Into<String>,
        original_uri: impl Into<String>,
        file_name: impl Into<String>,
        file_length: i64,
    ) -> Self {
        let ts = unix_ms_string();
        Self {
            id: ts.clone(),
            timestamp: ts,
            clip_type: TYPE_IMAGE.to_string(),
            source: source_bt_mac.into(),
            text: None,
            html: String::new(),
            files: vec![CdcpFileContract {
                original_uri: original_uri.into(),
                file_name: file_name.into(),
                need_uri_list: false,
                file_length,
            }],
        }
    }

    pub fn to_json(&self) -> Result<String, ClipboardError> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn from_json(json: &str) -> Result<Self, ClipboardError> {
        Ok(serde_json::from_str(json)?)
    }

    /// UTF-8 JSON -> GZip (`ClipboardDataProcessor.MakeZipClipMetaData`).
    pub fn to_gzip_bytes(&self) -> Result<Vec<u8>, ClipboardError> {
        let json = self.to_json()?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(json.as_bytes())?;
        Ok(encoder.finish()?)
    }

    /// GZip -> UTF-8 JSON -> `ClipboardSyncDataContract`
    /// (`ClipboardDataProcessor.MakeClipMetaDataFromZip`).
    pub fn from_gzip_bytes(bytes: &[u8]) -> Result<Self, ClipboardError> {
        let mut decoder = GzDecoder::new(bytes);
        let mut json = String::new();
        decoder.read_to_string(&mut json)?;
        Self::from_json(&json)
    }

    /// Returns true when compressed metadata meets or exceeds `MCFClipInfo.EXCEED` (20 KiB).
    pub const fn exceeds_inline_limit(gzip_bytes: &[u8]) -> bool {
        gzip_bytes.len() >= EXCEED_THRESHOLD_BYTES
    }
}
