use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, USER_AGENT};
use serde::{Deserialize, Serialize};

use crate::{CloudError, CloudKeyBundle};

pub const PRD_SAMSUNG_CLOUD_URL: &str = "https://play.samsungcloud.com";
pub const STG_SAMSUNG_CLOUD_URL: &str = "https://stg-play.samsungcloud.com";
pub const X_SC_APP_ID: &str = "boz0m1awhe";
/// Continuity Cloud delegated OAuth `client_id` (`SCCloudService.dll` -> `SAInfoProvider::get_ClientID()`).
pub const SA_CLIENT_ID: &str = "boz0m1awhe";
/// Master Windows Samsung Account WINSDK `client_id` (`SAClient.dll` -> `AuthorizationData.cs`).
pub const WINSDK_CLIENT_ID: &str = "yfrtglt53o";
/// MSIX publisher/content ID (`SCInfoProvider::get_ContentID()`), NOT an OAuth `client_id`.
pub const MSIX_CONTENT_ID: &str = "wyx1vj98g3asy";
pub const CERT_KCID: &str = "KC01";
/// `SCInfoProvider::get_AppVersion()` & `SCInfoProvider::GetUserAgent()`.
pub const SC_APP_VERSION: &str = "4.6.1327.0";
pub const SC_USER_AGENT: &str = "LinuxPC;4.6.1327.0;SamsungContinuity=4.6.1327.0;10.0.22631";

#[derive(Debug, Clone)]
pub struct SamsungAccountCredentials {
    pub access_token: String,
    pub uid: String,
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub sdk_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e2ee_type: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub os_type: String,
    pub os_version: String,
    pub platform_version: String,
    #[serde(rename = "type")]
    pub device_type: String,
    pub country_code: String,
    pub model_name: String,
    pub alias: String,
    pub model_code: String,
}

/// Mirrors `SamsungCloudService.SCCommonInfo.Json.RegisterDeviceRequestInfo`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterDeviceRequest {
    pub app: AppInfo,
    pub device: DeviceInfo,
}

impl RegisterDeviceRequest {
    pub fn for_linux_pc(device_name: &str) -> Self {
        Self {
            app: AppInfo {
                version: "4.6.1327.0".to_string(),
                sdk_version: "4.6.1327.0".to_string(),
                e2ee_type: None,
            },
            device: DeviceInfo {
                os_type: "win".to_string(),
                os_version: "10".to_string(),
                platform_version: "10.0.22631".to_string(),
                device_type: "pc".to_string(),
                country_code: "USA".to_string(),
                model_name: device_name.to_string(),
                alias: device_name.to_string(),
                model_code: "Default".to_string(),
            },
        }
    }
}

/// Mirrors `SamsungCloudService.SCCommonInfo.Json.GenCertDeviceInfo`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GenCertDeviceInfo {
    pub device_name: String,
    pub device_model: String,
    pub model_code: String,
    pub device_type: String,
    pub bt_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub irk: Option<String>,
}

impl GenCertDeviceInfo {
    pub fn for_linux_pc(device_name: &str, bt_mac: &str) -> Self {
        let hex: String = bt_mac
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_uppercase();
        let formatted_bt = if hex.len() == 12 {
            format!(
                "{}:{}:{}:{}:{}:{}",
                &hex[0..2],
                &hex[2..4],
                &hex[4..6],
                &hex[6..8],
                &hex[8..10],
                &hex[10..12]
            )
        } else {
            bt_mac.to_uppercase()
        };
        Self {
            device_name: device_name.to_string(),
            device_model: "LinuxPC".to_string(),
            model_code: "Default".to_string(),
            device_type: "pc".to_string(),
            bt_address: formatted_bt,
            wifi_address: None,
            // SCCloudWrapperService::GenerateCertificate sends 16 zero bytes in base64 when IRK is unavailable.
            irk: Some("AAAAAAAAAAAAAAAAAAAAAA==".to_string()),
        }
    }
}

/// Mirrors `SamsungCloudService.SCCommonInfo.Json.GenerateCertRequestInfo`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateCertRequest {
    pub csr: String,
    pub device: GenCertDeviceInfo,
}

/// Mirrors `MCFCommons.Models.SamsungCloudResponse.Token`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudToken {
    #[serde(default, rename = "type")]
    pub token_type: Option<String>,
    pub access_token: String,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub expires_in: Option<i64>,
}

/// Mirrors `MCFCommons.Models.SamsungCloudResponse.SCRegistrationResponse`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationResponse {
    #[serde(default)]
    pub guid: Option<String>,
    #[serde(default)]
    pub dvc_id: Option<String>,
    #[serde(default)]
    pub tokens: Vec<CloudToken>,
    #[serde(default)]
    pub sc_access_token: Option<String>,
}

impl RegistrationResponse {
    /// Returns the Samsung Cloud JWT issued by `POST /identity/v2/user/register`
    /// (`tokens[0].accessToken`, falling back to legacy `scAccessToken`).
    pub fn cloud_access_token(&self) -> Option<&str> {
        self.tokens
            .iter()
            .map(|t| t.access_token.as_str())
            .find(|s| !s.is_empty())
            .or_else(|| self.sc_access_token.as_deref().filter(|s| !s.is_empty()))
    }
}

pub(crate) async fn check_http_status(
    resp: reqwest::Response,
) -> Result<reqwest::Response, CloudError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    Err(CloudError::HttpStatus {
        status: status.as_u16(),
        body,
    })
}

pub struct SamsungCloudClient {
    base_url: String,
    http: reqwest::Client,
}

impl SamsungCloudClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
        }
    }

    pub fn production() -> Self {
        Self::new(PRD_SAMSUNG_CLOUD_URL)
    }

    /// Headers for `POST /identity/v2/user/register` (`SCServiceRegistration` -> `SCAPIBase::SetHeaders()`).
    /// Note: does NOT send `Authorization: Bearer` or `x-sc-dvc-id`; sends `x-sc-cdid`, `x-sc-pdid`,
    /// `x-sc-app-version`, `Cache-Control: no-cache`, and `user-agent`.
    fn build_registration_headers(
        &self,
        creds: &SamsungAccountCredentials,
    ) -> Result<HeaderMap, CloudError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(USER_AGENT, HeaderValue::from_static(SC_USER_AGENT));
        headers.insert("x-sc-app-id", HeaderValue::from_static(X_SC_APP_ID));
        headers.insert(
            "x-sc-uid",
            HeaderValue::from_str(&creds.uid).map_err(|e| CloudError::InvalidHeader(e.to_string()))?,
        );
        headers.insert(
            "x-sc-access-token",
            HeaderValue::from_str(&creds.access_token)
                .map_err(|e| CloudError::InvalidHeader(e.to_string()))?,
        );
        let cdid = compute_cdid(&creds.device_id);
        let pdid = compute_pdid(&creds.device_id);
        headers.insert(
            "x-sc-cdid",
            HeaderValue::from_str(&cdid).map_err(|e| CloudError::InvalidHeader(e.to_string()))?,
        );
        headers.insert(
            "x-sc-pdid",
            HeaderValue::from_str(&pdid).map_err(|e| CloudError::InvalidHeader(e.to_string()))?,
        );
        headers.insert("x-sc-app-version", HeaderValue::from_static(SC_APP_VERSION));
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        Ok(headers)
    }

    /// Headers for `SCGenerateCert` / `SCRetrieveCert`: clears `x-sc-*` headers and authenticates
    /// with `Authorization: Bearer <sc_access_token>` returned by `POST /identity/v2/user/register`.
    fn build_bearer_headers(
        &self,
        sc_access_token: &str,
        with_json_body: bool,
    ) -> Result<HeaderMap, CloudError> {
        let mut headers = HeaderMap::new();
        if with_json_body {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(USER_AGENT, HeaderValue::from_static(SC_USER_AGENT));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {sc_access_token}"))
                .map_err(|e| CloudError::InvalidHeader(e.to_string()))?,
        );
        Ok(headers)
    }

    /// `POST /identity/v2/user/register`
    pub async fn register_device(
        &self,
        creds: &SamsungAccountCredentials,
        req: &RegisterDeviceRequest,
    ) -> Result<RegistrationResponse, CloudError> {
        let url = format!("{}/identity/v2/user/register", self.base_url);
        let resp = check_http_status(
            self.http
                .post(url)
                .headers(self.build_registration_headers(creds)?)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    /// `POST /certificate/v2/certificates?kcid=KC01`
    pub async fn generate_certificate(
        &self,
        creds: &SamsungAccountCredentials,
        req: &GenerateCertRequest,
    ) -> Result<CloudKeyBundle, CloudError> {
        let url = format!("{}/certificate/v2/certificates?kcid={}", self.base_url, CERT_KCID);
        let resp = check_http_status(
            self.http
                .post(url)
                .headers(self.build_bearer_headers(&creds.access_token, true)?)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    /// `GET /certificate/v2/certificates?kcid=KC01`
    pub async fn retrieve_certificate(
        &self,
        creds: &SamsungAccountCredentials,
        etag: Option<&str>,
    ) -> Result<CloudKeyBundle, CloudError> {
        let url = format!("{}/certificate/v2/certificates?kcid={}", self.base_url, CERT_KCID);
        let mut headers = self.build_bearer_headers(&creds.access_token, false)?;
        if let Some(tag) = etag {
            headers.insert(
                "if-none-match",
                HeaderValue::from_str(tag).map_err(|e| CloudError::InvalidHeader(e.to_string()))?,
            );
        }
        let resp = check_http_status(self.http.get(url).headers(headers).send().await?).await?;
        Ok(resp.json().await?)
    }
}

/// `SCInfoProvider::GetPdid()` (`PBKDF2-HMAC-SHA1(serial, "smcfcore", 30, 16)` -> lowercase hex).
pub fn compute_pdid(serial: &str) -> String {
    let dk = pbkdf2_hmac_sha1_16(serial.as_bytes(), b"smcfcore", 30);
    hex::encode(dk)
}

/// `SCInfoProvider::GetCdid()` (`PBKDF2-HMAC-SHA1(serial + "boz0m1awhe", "smcfcore", 30, 16)` -> lowercase hex).
pub fn compute_cdid(serial: &str) -> String {
    let input = format!("{serial}{X_SC_APP_ID}");
    let dk = pbkdf2_hmac_sha1_16(input.as_bytes(), b"smcfcore", 30);
    hex::encode(dk)
}

pub(crate) fn pbkdf2_hmac_sha1_20(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 20] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha1(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha1(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

fn pbkdf2_hmac_sha1_16(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 16] {
    let full = pbkdf2_hmac_sha1_20(password, salt, iterations);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        block_key[..20].copy_from_slice(&sha1_digest(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1_digest(&inner);

    let mut outer = [0u8; 84];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    sha1_digest(&outer)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h = [0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
