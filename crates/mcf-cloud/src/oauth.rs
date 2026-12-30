use aes::cipher::{
    block_padding::Pkcs7, BlockDecrypt, BlockDecryptMut, BlockEncrypt, BlockEncryptMut,
    generic_array::GenericArray, KeyInit, KeyIvInit,
};
use base64::Engine as _;
use pkcs8::DecodePublicKey;
use rand::RngCore;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::client::check_http_status;
use crate::{CloudError, SA_CLIENT_ID, WINSDK_CLIENT_ID};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// Samsung Account Windows SDK entry-point discovery endpoint (`SAClient.dll` -> `RequestEntryPoint.cs`).
pub const WINSDK_ENTRY_POINT_URL: &str = "https://account.samsung.com/accounts/WINSDK/getEntryPoint";
/// Samsung Account Windows SDK sign-in gate (`SAClient.dll` -> `BrowserUrL.cs`).
pub const DEFAULT_AUTHORIZE_URL: &str = "https://account.samsung.com/accounts/WINSDK/signInGate";
/// Step 1 master UAT exchange endpoint (`SAClient.dll` `RequestForUatToken` `0x183a69fe4`, slot `+0x120`).
pub const DEFAULT_AUTHENTICATE_URL: &str =
    "https://us-auth2.samsungosp.com/auth/oauth2/authenticate";
/// Step 2b delegated access token endpoint (`SAClient.dll` `RequestForAccessToken` `0x183a67c95`, slot `+0xe0`).
pub const DEFAULT_TOKEN_URL: &str = "https://us-auth2.samsungosp.com/auth/oauth2/token";
/// Verified `WebAuthenticationBroker.GetCurrentApplicationCallbackUri()` for
/// `SAMSUNGELECTRONICSCO.LTD.SamsungAccount_3c1yjt4zspk6g` (`SAClient.dll` line 14431).
pub const DEFAULT_REDIRECT_URI: &str =
    "ms-app://s-1-15-2-4027708247-2189610-1983755848-2937435718-1578786913-2158692839-1974417358/";
/// Verified from `SCCloudService.dll` (`SAInfoProvider::get_Scope()`) & `SAClient.dll`.
pub const DEFAULT_SCOPE: &str = "offline.access";
/// Verified Windows Samsung Account SDK version string (`SAClient.dll` line 22010, `SignInTask.cs`).
pub const WINSDK_OS_VER: &str = "WINSDK2.25.109";
/// Verified Windows `SamsungAccount` UWP package version (`AppxManifest.xml`) required as outer `clientVer` query param.
pub const WINSDK_CLIENT_VER: &str = "1.26.6021.0";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WinSdkEntryPoint {
    #[serde(rename = "signInURI")]
    pub sign_in_uri: String,
    pub chk_do_num: String,
    pub pki_public_key: String,
    #[serde(default)]
    pub pbe_ky_spc_iters: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub authorize_url: String,
    pub token_url: String,
    pub client_id: String,
    pub target_client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
}

impl OAuthConfig {
    /// Default Windows Samsung Account (`WINSDK`) config: authenticates with master
    /// `yfrtglt53o` via encrypted `svcParam` on `WINSDK/signInGate` and mints a
    /// delegated token for `boz0m1awhe`.
    pub fn samsung_default(redirect_uri: impl Into<String>) -> Self {
        Self {
            authorize_url: DEFAULT_AUTHORIZE_URL.to_string(),
            token_url: DEFAULT_TOKEN_URL.to_string(),
            client_id: WINSDK_CLIENT_ID.to_string(),
            target_client_id: SA_CLIENT_ID.to_string(),
            redirect_uri: redirect_uri.into(),
            scope: Some(DEFAULT_SCOPE.to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PkceSession {
    pub code_verifier: String,
    pub code_challenge: String,
    pub state: String,
    pub authorize_url: String,
    pub aes_key: Option<[u8; 16]>,
    pub aes_iv: Option<[u8; 16]>,
}

impl PkceSession {
    /// Decrypts WINSDK callback parameters (`code`, `state`, `auth_server_url`).
    ///
    /// Verified in `SAClient.dll` `SignInResponseDecoder::DecodeResponse` (`0x183a7f32f`) and
    /// `Encryption::Decrypt` (`0x182b74590`): Samsung encrypts each callback value with
    /// **AES-128-ECB-PKCS7** keyed by `UTF8(request_state)[0..16]` and hex-encodes it.
    /// Plaintext values are passed through unchanged.
    pub fn decrypt_winsdk_callback(
        &self,
        cb: RedirectCallback,
    ) -> Result<RedirectCallback, CloudError> {
        match cb {
            RedirectCallback::AuthorizationCode {
                code,
                state,
                auth_server_url,
                username,
            } => Ok(RedirectCallback::AuthorizationCode {
                code: self.decrypt_winsdk_field(&code),
                state: state.map(|s| self.decrypt_winsdk_field(&s)),
                auth_server_url: auth_server_url.map(|u| self.decrypt_winsdk_field(&u)),
                username: username.map(|u| self.decrypt_winsdk_field(&u)),
            }),
            other => Ok(other),
        }
    }

    fn decrypt_winsdk_field(&self, value: &str) -> String {
        let trimmed = value.trim();
        if trimmed.len() < 32 || trimmed.len() % 32 != 0 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return trimmed.to_string();
        }
        let Ok(ct) = hex::decode(trimmed) else {
            return trimmed.to_string();
        };

        // 1. Primary (SAClient.dll 0x182b74590): AES-128-ECB-PKCS7 with UTF8(state)[0..16]
        if self.state.len() >= 16 {
            let mut key = [0u8; 16];
            key.copy_from_slice(&self.state.as_bytes()[..16]);
            if let Some(pt) = aes128_ecb_pkcs7_decrypt(&key, &ct) {
                if let Ok(s) = String::from_utf8(pt) {
                    return s;
                }
            }
        }

        // 2. Fallback: AES-128-CBC-PKCS7 with session aes_key/aes_iv if present
        if let (Some(key), Some(iv)) = (self.aes_key, self.aes_iv) {
            if let Ok(pt) = Aes128CbcDec::new(&key.into(), &iv.into()).decrypt_padded_vec_mut::<Pkcs7>(&ct) {
                if let Ok(s) = String::from_utf8(pt) {
                    return s;
                }
            }
        }

        trimmed.to_string()
    }
}

fn aes128_ecb_pkcs7_decrypt(key: &[u8; 16], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.is_empty() || ct.len() % 16 != 0 {
        return None;
    }
    let cipher = aes::Aes128::new(GenericArray::from_slice(key));
    let mut buf = ct.to_vec();
    for chunk in buf.as_chunks_mut::<16>().0 {
        cipher.decrypt_block(GenericArray::from_mut_slice(chunk));
    }
    let pad = *buf.last()? as usize;
    if pad == 0 || pad > 16 || pad > buf.len() {
        return None;
    }
    if !buf[buf.len() - pad..].iter().all(|&b| b as usize == pad) {
        return None;
    }
    buf.truncate(buf.len() - pad);
    Some(buf)
}

/// Encrypts `plaintext` with AES-128-ECB-PKCS7 using `key_str.as_bytes()[..16]` and returns lowercase hex.
pub fn encrypt_winsdk_ecb_hex(key_str: &str, plaintext: &str) -> Result<String, CloudError> {
    if key_str.len() < 16 {
        return Err(CloudError::Crypto("WINSDK ECB key string must be >= 16 bytes".into()));
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(&key_str.as_bytes()[..16]);
    let cipher = aes::Aes128::new(GenericArray::from_slice(&key));
    let mut buf = plaintext.as_bytes().to_vec();
    let pad = 16 - (buf.len() % 16);
    buf.extend(std::iter::repeat_n(pad as u8, pad));
    for chunk in buf.as_chunks_mut::<16>().0 {
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
    }
    Ok(hex::encode(buf))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectCallback {
    AuthorizationCode {
        code: String,
        state: Option<String>,
        auth_server_url: Option<String>,
        /// Samsung WINSDK `retValue` (decrypted login ID / username required by `/auth/oauth2/authenticate`).
        username: Option<String>,
    },
    ImplicitToken {
        access_token: String,
        uid: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthTokenResponse {
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default, alias = "userId")]
    pub user_id: Option<String>,
    #[serde(default, alias = "user_auth_token")]
    pub userauth_token: Option<String>,
    #[serde(default)]
    pub api_server_url: Option<String>,
    #[serde(default)]
    pub auth_server_url: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    /// Sorted top-level JSON keys returned by the server (diagnostic metadata, never contains values).
    #[serde(skip)]
    pub response_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegatedAuthCodeResponse {
    pub code: String,
    #[serde(default)]
    pub code_expires_in: Option<u64>,
}

fn generate_pkce_pair() -> (String, String) {
    let mut verifier_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut verifier_raw);
    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(verifier_raw);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// Fetches `GET https://account.samsung.com/accounts/WINSDK/getEntryPoint` for live `pkiPublicKey` & `chkDoNum`.
pub async fn fetch_winsdk_entry_point() -> Result<WinSdkEntryPoint, CloudError> {
    let resp = reqwest::Client::new()
        .get(WINSDK_ENTRY_POINT_URL)
        .send()
        .await?
        .error_for_status()?;
    Ok(resp.json().await?)
}

/// Builds the authentic `SAClient.dll` (`Encryption.cs` + `BrowserUrL.cs`) encrypted
/// `WINSDK/signInGate?locale=en_US&svcParam=<Base64(...)>&clientVer=1.26.6021.0` URL
/// and returns `(authorize_url, aes_key, aes_iv)`.
pub fn build_encrypted_winsdk_authorize_url_with_key(
    cfg: &OAuthConfig,
    ep: &WinSdkEntryPoint,
    device_id: &str,
    code_challenge: &str,
    state: &str,
) -> Result<(String, [u8; 16], [u8; 16]), CloudError> {
    let pub_der = base64::engine::general_purpose::STANDARD
        .decode(ep.pki_public_key.trim())
        .map_err(|e| CloudError::Crypto(format!("invalid pkiPublicKey base64: {e}")))?;
    let pub_key = RsaPublicKey::from_public_key_der(&pub_der)
        .map_err(|e| CloudError::Crypto(format!("invalid pkiPublicKey DER: {e}")))?;

    let scope = cfg.scope.as_deref().unwrap_or(DEFAULT_SCOPE);
    let pcid = if device_id.starts_with("PCID:") {
        device_id.to_string()
    } else {
        format!("PCID:{device_id}")
    };
    let inner = serde_json::json!({
        "client_id": cfg.client_id,
        "serviceID": cfg.client_id,
        "actionID": "StartOAuth2",
        "countryCode": "US",
        "languageCode": "en",
        "serviceChannel": "MOBILE_SDK",
        "serviceType": "APP",
        "redirect_uri": cfg.redirect_uri,
        "state": state,
        "scope": scope,
        "response_type": "code",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "osVer": WINSDK_OS_VER,
        "deviceOSVersion": "10.0.22631",
        "deviceType": "PC",
        "deviceModelID": "LinuxPC",
        "deviceUniqueID": pcid,
        "devicePhysicalAddressText": pcid,
        "competitorDeviceYNFlag": "N",
        "popup": "Y",
    })
    .to_string();

    let mut rng = rand::thread_rng();
    let mut aes_key = [0u8; 16];
    let mut iv = [0u8; 16];
    rng.fill_bytes(&mut aes_key);
    rng.fill_bytes(&mut iv);

    let ct = Aes128CbcEnc::new(&aes_key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(inner.as_bytes());
    let enc_param = base64::engine::general_purpose::STANDARD.encode(&ct);

    let key_b64 = base64::engine::general_purpose::STANDARD.encode(aes_key);
    let rsa_ct = pub_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, key_b64.as_bytes())
        .map_err(|e| CloudError::Crypto(format!("RSA encrypt svcEncKY failed: {e}")))?;
    let enc_ky = base64::engine::general_purpose::STANDARD.encode(&rsa_ct);
    let enc_iv = hex::encode_upper(iv);

    let outer = serde_json::json!({
        "chkDoNum": ep.chk_do_num,
        "svcEncParam": enc_param,
        "svcEncKY": enc_ky,
        "svcEncIV": enc_iv,
    })
    .to_string();
    let svc_param_b64 = base64::engine::general_purpose::STANDARD.encode(outer.as_bytes());

    let base = if ep.sign_in_uri.is_empty() {
        cfg.authorize_url.as_str()
    } else {
        ep.sign_in_uri.as_str()
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    let url = format!(
        "{base}{sep}locale=en_US&svcParam={}&clientVer={}",
        pct_encode(&svc_param_b64),
        pct_encode(WINSDK_CLIENT_VER)
    );
    Ok((url, aes_key, iv))
}

pub fn build_encrypted_winsdk_authorize_url(
    cfg: &OAuthConfig,
    ep: &WinSdkEntryPoint,
    device_id: &str,
    code_challenge: &str,
    state: &str,
) -> Result<String, CloudError> {
    build_encrypted_winsdk_authorize_url_with_key(cfg, ep, device_id, code_challenge, state)
        .map(|(url, _, _)| url)
}

/// Starts a full live `WINSDK/signInGate` PKCE session using `getEntryPoint` + encrypted `svcParam`.
pub async fn start_winsdk_pkce_session(
    cfg: &OAuthConfig,
    device_id: &str,
) -> Result<PkceSession, CloudError> {
    let ep = fetch_winsdk_entry_point().await?;
    let (code_verifier, code_challenge) = generate_pkce_pair();
    let mut state_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut state_raw);
    let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(state_raw);
    let (authorize_url, aes_key, aes_iv) = build_encrypted_winsdk_authorize_url_with_key(
        cfg,
        &ep,
        device_id,
        &code_challenge,
        &state,
    )?;
    Ok(PkceSession {
        code_verifier,
        code_challenge,
        state,
        authorize_url,
        aes_key: Some(aes_key),
        aes_iv: Some(aes_iv),
    })
}

/// Offline PKCE helper (builds plaintext authorize URL when not using `WINSDK/getEntryPoint`).
pub fn start_pkce_session(cfg: &OAuthConfig) -> PkceSession {
    let (code_verifier, code_challenge) = generate_pkce_pair();
    let mut state_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut state_raw);
    let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(state_raw);
    let authorize_url = build_authorize_url(cfg, &code_challenge, &state);
    PkceSession {
        code_verifier,
        code_challenge,
        state,
        authorize_url,
        aes_key: None,
        aes_iv: None,
    }
}

pub fn build_authorize_url(cfg: &OAuthConfig, code_challenge: &str, state: &str) -> String {
    let mut pairs = vec![
        ("response_type", "code".to_string()),
        ("client_id", cfg.client_id.clone()),
        ("redirect_uri", cfg.redirect_uri.clone()),
        ("state", state.to_string()),
        ("code_challenge", code_challenge.to_string()),
        ("code_challenge_method", "S256".to_string()),
    ];
    if let Some(scope) = &cfg.scope {
        pairs.push(("scope", scope.clone()));
    }
    let query = pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={}", pct_encode(&v)))
        .collect::<Vec<_>>()
        .join("&");
    let sep = if cfg.authorize_url.contains('?') { '&' } else { '?' };
    format!("{}{sep}{query}", cfg.authorize_url)
}

/// Parses either a full redirect URL (`...?code=...&state=...` or `...#access_token=...`)
/// or a bare authorization code pasted by the user.
pub fn parse_redirect_input(input: &str) -> Result<RedirectCallback, CloudError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CloudError::OAuth("empty redirect URL or authorization code".into()));
    }
    let params_str = if let Some((_, q)) = trimmed.split_once('?') {
        q.split('#').next().unwrap_or(q)
    } else if let Some((_, f)) = trimmed.split_once('#') {
        f
    } else if trimmed.contains('=') {
        trimmed
    } else {
        return Ok(RedirectCallback::AuthorizationCode {
            code: trimmed.to_string(),
            state: None,
            auth_server_url: None,
            username: None,
        });
    };

    let mut code = None;
    let mut state = None;
    let mut auth_server_url = None;
    let mut username = None;
    let mut access_token = None;
    let mut uid = None;

    for pair in params_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let val = pct_decode(v);
            match k {
                "code" => code = Some(val),
                "state" => state = Some(val),
                "auth_server_url" => auth_server_url = Some(val),
                "retValue" | "username" | "login_id" => {
                    if username.is_none() || k == "retValue" {
                        username = Some(val);
                    }
                }
                "access_token" => access_token = Some(val),
                "userId" | "user_id" | "uid" => uid = Some(val),
                _ => {}
            }
        }
    }

    if let Some(code) = code {
        return Ok(RedirectCallback::AuthorizationCode {
            code,
            state,
            auth_server_url,
            username,
        });
    }
    if let Some(access_token) = access_token {
        return Ok(RedirectCallback::ImplicitToken { access_token, uid });
    }
    Err(CloudError::OAuth(
        "could not find 'code' or 'access_token' in redirect input".into(),
    ))
}

fn resolve_auth_endpoint(default_url: &str, auth_server_override: Option<&str>, path: &str) -> String {
    match auth_server_override {
        Some(host) if !host.is_empty() => {
            if host.starts_with("http://") || host.starts_with("https://") {
                format!("{}{path}", host.trim_end_matches('/'))
            } else {
                format!("https://{}{path}", host.trim_end_matches('/'))
            }
        }
        _ => default_url.to_string(),
    }
}

fn format_pcid(device_id: &str) -> String {
    if device_id.starts_with("PCID:") {
        device_id.to_string()
    } else {
        format!("PCID:{device_id}")
    }
}

/// Step 1 (`SAClient.dll` `RequestForUatToken` `0x183a69e60`, URL slot `+0x120`):
/// Exchanges the WINSDK authorization code + PKCE verifier + `username` (from callback `retValue`)
/// at `/auth/oauth2/authenticate` (when minting a delegated token for `target_client_id != client_id`)
/// or `/auth/oauth2/token` (direct mode), using `physical_address_text = PCID:<device_id>` and `serviceType = M`.
pub async fn exchange_code_for_token(
    cfg: &OAuthConfig,
    code: &str,
    code_verifier: &str,
    device_id: &str,
    username: Option<&str>,
    auth_server_override: Option<&str>,
) -> Result<OAuthTokenResponse, CloudError> {
    let (default_url, path) = if cfg.target_client_id != cfg.client_id {
        (DEFAULT_AUTHENTICATE_URL, "/auth/oauth2/authenticate")
    } else {
        (cfg.token_url.as_str(), "/auth/oauth2/token")
    };
    let endpoint_url = resolve_auth_endpoint(default_url, auth_server_override, path);
    let pcid = format_pcid(device_id);
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("client_id", cfg.client_id.as_str()),
        ("code", code),
        ("code_verifier", code_verifier),
        ("physical_address_text", pcid.as_str()),
        ("serviceType", "M"),
    ];
    if let Some(u) = username.filter(|s| !s.is_empty()) {
        form.push(("username", u));
    }
    let resp = check_http_status(reqwest::Client::new().post(&endpoint_url).form(&form).send().await?).await?;
    let raw: serde_json::Value = resp.json().await?;
    let mut keys: Vec<String> = raw
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    let mut parsed: OAuthTokenResponse = serde_json::from_value(raw)?;
    parsed.response_keys = keys;
    Ok(parsed)
}

/// Step 2 (`SAClient.dll` `RequestForAuthTokenByUAT` `0x03a6a24d` -> `RequestForAccessToken` `0x03a67ccc`).
pub async fn mint_delegated_access_token(
    cfg: &OAuthConfig,
    master: &OAuthTokenResponse,
    device_id: &str,
    auth_server_override: Option<&str>,
) -> Result<OAuthTokenResponse, CloudError> {
    let Some(uat) = master.userauth_token.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(master.clone());
    };
    if cfg.target_client_id == cfg.client_id {
        return Ok(master.clone());
    }
    let server = auth_server_override.or(master.auth_server_url.as_deref());
    let authz_url = resolve_auth_endpoint(
        "https://us-auth2.samsungosp.com/auth/oauth2/v2/authorize",
        server,
        "/auth/oauth2/v2/authorize",
    );
    let token_url = resolve_auth_endpoint(&cfg.token_url, server, "/auth/oauth2/token");

    let (verifier, challenge) = generate_pkce_pair();
    let scope = cfg.scope.as_deref().unwrap_or(DEFAULT_SCOPE);
    let pcid = format_pcid(device_id);
    let http = reqwest::Client::new();

    let authz_form = [
        ("response_type", "code"),
        ("client_id", cfg.target_client_id.as_str()),
        ("userauth_token", uat),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("scope", scope),
        ("physical_address_text", pcid.as_str()),
        ("serviceType", "M"),
        ("childAccountSupported", "Y"),
    ];
    let code_resp: DelegatedAuthCodeResponse =
        check_http_status(http.post(&authz_url).form(&authz_form).send().await?)
            .await?
            .json()
            .await?;

    let token_form = [
        ("grant_type", "authorization_code"),
        ("client_id", cfg.target_client_id.as_str()),
        ("code", code_resp.code.as_str()),
        ("code_verifier", verifier.as_str()),
        ("physical_address_text", pcid.as_str()),
    ];
    let mut delegated: OAuthTokenResponse =
        check_http_status(http.post(&token_url).form(&token_form).send().await?)
            .await?
            .json()
            .await?;
    if delegated.user_id.is_none() {
        delegated.user_id = master.user_id.clone();
    }
    Ok(delegated)
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
