pub mod bloom;
pub mod bundle;
pub mod client;
pub mod csr;
pub mod oauth;
pub mod provision;

pub use bloom::{
    generate_account_hash, generate_current_and_previous, AccountHashBloom, ROTATION_INTERVAL_MS,
};
pub use bundle::{normalize_bt_mac, CloudDeviceInfo, CloudKeyBundle, UserAesKey};
pub use client::{
    compute_cdid, compute_pdid, AppInfo, CloudToken, DeviceInfo, GenCertDeviceInfo,
    GenerateCertRequest, RegisterDeviceRequest, RegistrationResponse, SamsungAccountCredentials,
    SamsungCloudClient, CERT_KCID, MSIX_CONTENT_ID, PRD_SAMSUNG_CLOUD_URL, SA_CLIENT_ID,
    SC_APP_VERSION, SC_USER_AGENT, STG_SAMSUNG_CLOUD_URL, WINSDK_CLIENT_ID, X_SC_APP_ID,
};
pub use csr::{generate_pki, GeneratedPki, RSA_KEY_BITS};
pub use oauth::{
    build_authorize_url, build_encrypted_winsdk_authorize_url,
    build_encrypted_winsdk_authorize_url_with_key, encrypt_winsdk_ecb_hex, exchange_code_for_token,
    fetch_winsdk_entry_point, mint_delegated_access_token, parse_redirect_input,
    start_pkce_session, start_winsdk_pkce_session, DelegatedAuthCodeResponse, OAuthConfig,
    OAuthTokenResponse, PkceSession, RedirectCallback, WinSdkEntryPoint, DEFAULT_AUTHENTICATE_URL,
    DEFAULT_AUTHORIZE_URL, DEFAULT_REDIRECT_URI, DEFAULT_SCOPE, DEFAULT_TOKEN_URL,
    WINSDK_CLIENT_VER, WINSDK_ENTRY_POINT_URL, WINSDK_OS_VER,
};
pub use provision::{provision_device_bundle, ProvisionedBundle};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CloudError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("no active non-expired UserAesKey in bundle")]
    NoActiveAesKey,
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("invalid header value: {0}")]
    InvalidHeader(String),
    #[error("crypto/CSR error: {0}")]
    Crypto(String),
    #[error("OAuth error: {0}")]
    OAuth(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn sample_bundle() -> CloudKeyBundle {
        let key_old = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
        let key_soon = base64::engine::general_purpose::STANDARD.encode([0x22u8; 32]);
        let key_later = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
        CloudKeyBundle {
            guid: "user-guid-123".into(),
            user_fingerprint: "abcdef0123456789".into(),
            revision: 7,
            user_aes_keys: vec![
                UserAesKey { user_aes_key_id: 1, aes128_key: None, aes256_key: key_old, expire_time: 500 },
                UserAesKey { user_aes_key_id: 2, aes128_key: None, aes256_key: key_later, expire_time: 5000 },
                UserAesKey { user_aes_key_id: 3, aes128_key: None, aes256_key: key_soon, expire_time: 2000 },
            ],
            device_info_list: vec![CloudDeviceInfo {
                bt_mac: "aa:bb:cc:dd:ee:ff".into(),
                device_name: Some("Galaxy S24 Ultra".into()),
                device_type: Some("phone".into()),
                irk: None,
                member_id: 0,
            }],
            user_certificate: None,
            server_certificate: None,
            this_device_bt_mac: Some("11:22:33:44:55:66".into()),
        }
    }

    #[test]
    fn selects_soonest_non_expired_aes256_key() {
        let bundle = sample_bundle();
        let active = bundle.active_aes256_key_at(1000).unwrap();
        assert_eq!(active, [0x22u8; 32]);
        assert!(bundle.active_aes256_key_at(6000).is_err());
    }

    #[test]
    fn bundle_json_roundtrip_and_mac_lookup() {
        let bundle = sample_bundle();
        let tmp = std::env::temp_dir().join("mcf_cloud_test_bundle.json");
        bundle.save_to_file(&tmp).unwrap();
        let loaded = CloudKeyBundle::load_from_file(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(loaded, bundle);
        assert!(loaded.is_my_device("AA:BB:CC:DD:EE:FF"));
        assert!(loaded.is_my_device("aabbccddeeff"));
        assert!(!loaded.is_my_device("00:11:22:33:44:55"));
    }

    #[test]
    fn bloom_account_hash_rotates_every_12_hours() {
        let a = generate_account_hash("fp-test", 1_700_000_000_000);
        let b = generate_account_hash("fp-test", 1_700_000_000_000 + 1000);
        assert_eq!(a, b);
        let (cur, prev) = generate_current_and_previous("fp-test", 1_700_000_000_000);
        assert_eq!(cur.rotation_slot, prev.rotation_slot + 1);
        assert_eq!(cur.fingerprint_checksum, prev.fingerprint_checksum);
        assert_ne!(cur.ex_account_hash, prev.ex_account_hash);
    }

    #[test]
    fn generates_valid_rsa2048_csr() {
        let pki = generate_pki("linux-dev-01").unwrap();
        assert!(pki.private_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(pki.csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
        let der = base64::engine::general_purpose::STANDARD.decode(&pki.csr_base64).unwrap();
        assert_eq!(der[0], 0x30); // ASN.1 SEQUENCE
        assert!(der.len() > 500);
    }

    #[test]
    fn oauth_pkce_authorize_url_and_redirect_parsing() {
        let cfg = OAuthConfig::samsung_default(DEFAULT_REDIRECT_URI);
        let sess = start_pkce_session(&cfg);
        assert!(sess.authorize_url.starts_with("https://account.samsung.com/accounts/WINSDK/signInGate?"));
        assert!(sess.authorize_url.contains("client_id=yfrtglt53o"));
        assert!(sess.authorize_url.contains("redirect_uri=ms-app%3A%2F%2Fs-1-15-2-4027708247-2189610-1983755848-2937435718-1578786913-2158692839-1974417358%2F"));
        assert!(sess.authorize_url.contains("scope=offline.access"));
        assert!(sess.authorize_url.contains("code_challenge_method=S256"));

        let ep = WinSdkEntryPoint {
            sign_in_uri: DEFAULT_AUTHORIZE_URL.into(),
            chk_do_num: "1".into(),
            pki_public_key: "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCylnSE8ANPUNPmgYJGnApUrUPQiBmTY44Lw+fQbFOOslZZnuUasDFJuPU4287/LBQEpTtgPWLmjGftG/b2sj8eTH46mvhDtE8ijgZsMnGPMmhu/AljEvNOqU6nDZDtgGmL/pAdEBtsJ/VzClv8G9bV1kvczuZtg0gt3JTH+pagEwIDAQAB".into(),
            pbe_ky_spc_iters: Some("200".into()),
        };
        let enc_url = build_encrypted_winsdk_authorize_url(&cfg, &ep, "AABBCCDDEEFF", &sess.code_challenge, &sess.state).unwrap();
        assert!(enc_url.starts_with("https://account.samsung.com/accounts/WINSDK/signInGate?locale=en_US&svcParam="));
        assert!(enc_url.ends_with("&clientVer=1.26.6021.0"));

        // Verify WINSDK AES-128-ECB-PKCS7 callback decryption keyed by state[0..16]
        let enc_code = encrypt_winsdk_ecb_hex(&sess.state, "AUTH_CODE_REAL_123").unwrap();
        let enc_state = encrypt_winsdk_ecb_hex(&sess.state, &sess.state).unwrap();
        let enc_auth_srv = encrypt_winsdk_ecb_hex(&sess.state, "us-auth2.samsungosp.com").unwrap();
        let raw_cb = parse_redirect_input(&format!(
            "{DEFAULT_REDIRECT_URI}?status=new&code={enc_code}&auth_server_url={enc_auth_srv}&state={enc_state}&scope=offline.access"
        ))
        .unwrap();
        let dec_cb = sess.decrypt_winsdk_callback(raw_cb).unwrap();
        assert_eq!(
            dec_cb,
            RedirectCallback::AuthorizationCode {
                code: "AUTH_CODE_REAL_123".into(),
                state: Some(sess.state.clone()),
                auth_server_url: Some("us-auth2.samsungosp.com".into()),
                username: None,
            }
        );

        // Plaintext callbacks pass through unchanged
        let plain_cb = RedirectCallback::AuthorizationCode {
            code: "PLAIN_CODE".into(),
            state: Some(sess.state.clone()),
            auth_server_url: Some("us-auth2.samsungosp.com".into()),
            username: Some("user@example.com".into()),
        };
        assert_eq!(sess.decrypt_winsdk_callback(plain_cb.clone()).unwrap(), plain_cb);
        assert!(sess.authorize_url.contains(&format!("state={}", sess.state)));

        let cb = parse_redirect_input(
            "http://127.0.0.1:43210/callback?code=AUTH123&state=XYZ&auth_server_url=us-auth2.samsungosp.com&retValue=alice%40example.com",
        )
        .unwrap();
        assert_eq!(
            cb,
            RedirectCallback::AuthorizationCode {
                code: "AUTH123".into(),
                state: Some("XYZ".into()),
                auth_server_url: Some("us-auth2.samsungosp.com".into()),
                username: Some("alice@example.com".into()),
            }
        );

        let bare = parse_redirect_input("BARE_CODE_999").unwrap();
        assert_eq!(
            bare,
            RedirectCallback::AuthorizationCode {
                code: "BARE_CODE_999".into(),
                state: None,
                auth_server_url: None,
                username: None,
            }
        );

        let implicit = parse_redirect_input("https://example.com/cb#access_token=TOK1&userId=UID9").unwrap();
        assert_eq!(
            implicit,
            RedirectCallback::ImplicitToken {
                access_token: "TOK1".into(),
                uid: Some("UID9".into()),
            }
        );
    }

    #[test]
    fn cloud_provisioning_request_and_response_json_contracts() {
        let reg = RegisterDeviceRequest::for_linux_pc("arch-hyprland");
        let reg_val = serde_json::to_value(&reg).unwrap();
        assert_eq!(reg_val["app"]["version"], "4.6.1327.0");
        assert_eq!(reg_val["device"]["osType"], "win");
        assert_eq!(reg_val["device"]["type"], "pc");

        let cert = GenerateCertRequest {
            csr: "BASE64CSR".into(),
            device: GenCertDeviceInfo::for_linux_pc("arch-hyprland", "aa:bb:cc:dd:ee:ff"),
        };
        let cert_val = serde_json::to_value(&cert).unwrap();
        assert_eq!(cert_val["csr"], "BASE64CSR");
        assert_eq!(cert_val["device"]["btAddress"], "AA:BB:CC:DD:EE:FF");
        assert_eq!(cert_val["device"]["deviceType"], "pc");

        let key_b64 = base64::engine::general_purpose::STANDARD.encode([0x55u8; 32]);
        let resp_json = format!(
            r#"{{"guid":"g1","userFingerprint":"fp1","revision":3,"userAesKeys":[{{"userAesKeyID":1,"aes256Key":"{key_b64}","expireTime":9999999999999}}],"deviceInfoList":[{{"btMac":"AA:BB:CC:DD:EE:FF","deviceName":"S24","memberId":0}}]}}"#
        );
        let parsed: CloudKeyBundle = serde_json::from_str(&resp_json).unwrap();
        assert_eq!(parsed.guid, "g1");
        assert_eq!(parsed.active_aes256_key_at(1000).unwrap(), [0x55u8; 32]);
        assert!(parsed.is_my_device("aabbccddeeff"));
    }

    #[test]
    fn pbkdf2_pdid_cdid_and_registration_response_tokens() {
        // RFC 6070 test vector: PBKDF2-HMAC-SHA1("password", "salt", 1, 20)
        let rfc = client::pbkdf2_hmac_sha1_20(b"password", b"salt", 1);
        assert_eq!(
            hex::encode(rfc),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
        // RFC 6070 test vector: c=2
        let rfc2 = client::pbkdf2_hmac_sha1_20(b"password", b"salt", 2);
        assert_eq!(
            hex::encode(rfc2),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );

        let pdid = compute_pdid("linux-AABBCCDDEEFF");
        let cdid = compute_cdid("linux-AABBCCDDEEFF");
        assert_eq!(pdid.len(), 32);
        assert_eq!(cdid.len(), 32);
        assert_ne!(pdid, cdid);
        assert!(pdid.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let reg: RegistrationResponse = serde_json::from_str(
            r#"{
                "guid": "g-123",
                "dvcId": "dvc-456",
                "tokens": [
                    {"type": "access", "accessToken": "sc-jwt-token", "expiresAt": 9999999, "expiresIn": 3600}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(reg.dvc_id.as_deref(), Some("dvc-456"));
        assert_eq!(reg.cloud_access_token(), Some("sc-jwt-token"));
    }
}
