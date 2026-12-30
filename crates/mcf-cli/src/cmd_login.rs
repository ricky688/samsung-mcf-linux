use anyhow::{bail, Context, Result};
use mcf_cloud::{
    exchange_code_for_token, mint_delegated_access_token, normalize_bt_mac, parse_redirect_input,
    provision_device_bundle, start_winsdk_pkce_session, OAuthConfig, RedirectCallback,
    SamsungAccountCredentials, SamsungCloudClient, DEFAULT_REDIRECT_URI,
};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::cmd_keys::{print_bundle_summary, save_bundle_secure};

pub struct LoginArgs {
    pub bt_mac: String,
    pub device_name: String,
    pub device_id: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub username: Option<String>,
    pub no_browser: bool,
    pub access_token: Option<String>,
    pub uid: Option<String>,
}

pub async fn run_login(dest: &Path, args: LoginArgs) -> Result<()> {
    let bt_mac = normalize_bt_mac(&args.bt_mac);
    let device_id = args
        .device_id
        .unwrap_or_else(|| format!("linux-{}", bt_mac.replace(':', "")));

    let creds = match (args.access_token, args.uid) {
        (Some(access_token), Some(uid)) => SamsungAccountCredentials {
            access_token,
            uid,
            device_id,
        },
        (Some(_), None) | (None, Some(_)) => {
            bail!("--access-token and --uid must be provided together")
        }
        (None, None) => {
            interactive_oauth_credentials(
                device_id,
                args.client_id,
                args.redirect_uri,
                args.username,
                args.no_browser,
            )
            .await?
        }
    };

    println!(
        "Provisioning Samsung Cloud certificate & UserAesKey for {} ({})...",
        args.device_name, bt_mac
    );
    let client = SamsungCloudClient::production();
    let provisioned = provision_device_bundle(&client, &creds, &bt_mac, &args.device_name)
        .await
        .context("Samsung Cloud device provisioning failed")?;

    save_bundle_secure(&provisioned.bundle, dest)?;
    print_bundle_summary("Provisioned Samsung Cloud key bundle", &provisioned.bundle, dest);
    Ok(())
}

async fn interactive_oauth_credentials(
    device_id: String,
    custom_client_id: Option<String>,
    custom_redirect_uri: Option<String>,
    cli_username: Option<String>,
    no_browser: bool,
) -> Result<SamsungAccountCredentials> {
    let redirect_uri = custom_redirect_uri.unwrap_or_else(|| DEFAULT_REDIRECT_URI.to_string());
    let listener = if redirect_uri.starts_with("http://localhost:")
        || redirect_uri.starts_with("http://127.0.0.1:")
    {
        let host_port = redirect_uri
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("127.0.0.1:8100")
            .replace("localhost:", "127.0.0.1:");
        TcpListener::bind(&host_port).await.ok()
    } else {
        None
    };

    let mut oauth_cfg = OAuthConfig::samsung_default(&redirect_uri);
    if let Some(cid) = custom_client_id {
        oauth_cfg.client_id = cid;
    }
    let pkce = start_winsdk_pkce_session(&oauth_cfg, &device_id)
        .await
        .context("failed to initialize WINSDK signInGate session via getEntryPoint")?;

    println!("Open this URL to sign in with your Samsung Account (QR code login supported):");
    println!("  {}\n", pkce.authorize_url);
    if !no_browser {
        let _ = std::process::Command::new("xdg-open")
            .arg(&pkce.authorize_url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    if listener.is_some() {
        println!(
            "Waiting for localhost callback ({redirect_uri}) OR paste the redirect URL / auth code and press Enter:"
        );
    } else {
        println!(
            "After signing in, copy the final redirect URL ({redirect_uri}?code=...) from your browser (address bar or DevTools Network tab) and paste it below, then press Enter:"
        );
    }

    let raw_callback = wait_for_callback(listener).await?;
    let parsed = parse_redirect_input(&raw_callback)
        .context("failed to parse OAuth redirect URL or authorization code")?;
    let parsed = pkce
        .decrypt_winsdk_callback(parsed)
        .context("failed to decrypt WINSDK OAuth callback parameters")?;

    match parsed {
        RedirectCallback::AuthorizationCode {
            code,
            state,
            auth_server_url,
            username,
        } => {
            if let Some(ref returned_state) = state {
                if returned_state != &pkce.state {
                    bail!("OAuth state mismatch (possible CSRF or stale callback)");
                }
            }
            let effective_username = match username
                .filter(|s| !s.is_empty())
                .or_else(|| cli_username.filter(|s| !s.is_empty()))
            {
                Some(u) => Some(u),
                None if oauth_cfg.target_client_id != oauth_cfg.client_id => Some(
                    prompt_line(
                        "Callback omitted retValue; enter Samsung Account email/username: ",
                    )
                    .await?,
                ),
                None => None,
            };
            eprintln!(
                "Callback parsed: code=present, retValue/username={}, auth_server={}",
                if effective_username.is_some() {
                    "present"
                } else {
                    "absent"
                },
                auth_server_url.as_deref().unwrap_or("default")
            );
            let master_token = exchange_code_for_token(
                &oauth_cfg,
                &code,
                &pkce.code_verifier,
                &device_id,
                effective_username.as_deref(),
                auth_server_url.as_deref(),
            )
            .await
            .context("Samsung Account master OAuth token exchange failed")?;

            let has_uat = master_token
                .userauth_token
                .as_deref()
                .is_some_and(|s| !s.is_empty());
            eprintln!(
                "OAuth Step 1 ({}): OK (userId={}, userauth_token={}, auth_server={}, keys=[{}])",
                oauth_cfg.client_id,
                if master_token.user_id.as_deref().is_some_and(|s| !s.is_empty()) {
                    "present"
                } else {
                    "absent"
                },
                if has_uat { "present" } else { "absent" },
                auth_server_url.as_deref().unwrap_or("default"),
                master_token.response_keys.join(", ")
            );

            let delegated = mint_delegated_access_token(
                &oauth_cfg,
                &master_token,
                &device_id,
                auth_server_url.as_deref(),
            )
            .await
            .context("Samsung Account delegated token minting (boz0m1awhe) failed")?;

            if has_uat && oauth_cfg.target_client_id != oauth_cfg.client_id {
                eprintln!(
                    "OAuth Step 2 ({}): minted delegated access token via userauth_token",
                    oauth_cfg.target_client_id
                );
            } else if oauth_cfg.target_client_id != oauth_cfg.client_id {
                eprintln!(
                    "WARNING: master token omitted userauth_token; falling back to {} token (Samsung Cloud may reject with 40100001)",
                    oauth_cfg.client_id
                );
            }
            if delegated.access_token.is_empty() {
                bail!(
                    "OAuth Step 2 produced an empty access_token (Step 1 keys: [{}])",
                    master_token.response_keys.join(", ")
                );
            }

            let uid = match delegated.user_id.or(master_token.user_id) {
                Some(u) if !u.is_empty() => u,
                _ => prompt_line("Token response omitted userId; enter Samsung Account UID: ")
                    .await?,
            };
            Ok(SamsungAccountCredentials {
                access_token: delegated.access_token,
                uid,
                device_id,
            })
        }
        RedirectCallback::ImplicitToken { access_token, uid } => {
            let uid = match uid {
                Some(u) if !u.is_empty() => u,
                _ => prompt_line("Redirect omitted userId; enter Samsung Account UID: ").await?,
            };
            Ok(SamsungAccountCredentials {
                access_token,
                uid,
                device_id,
            })
        }
    }
}

async fn wait_for_callback(listener: Option<TcpListener>) -> Result<String> {
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    match listener {
        Some(listener) => {
            tokio::select! {
                cb = accept_http_callback(&listener) => cb,
                line = stdin_lines.next_line() => {
                    let text = line?.context("EOF before OAuth callback was received")?;
                    Ok(text.trim().to_string())
                }
            }
        }
        None => {
            let text = stdin_lines
                .next_line()
                .await?
                .context("EOF before OAuth callback was received")?;
            Ok(text.trim().to_string())
        }
    }
}

async fn accept_http_callback(listener: &TcpListener) -> Result<String> {
    let (mut stream, _) = listener.accept().await?;
    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let request_target = req
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .context("malformed HTTP callback request")?;

    let body = "<html><body><h3>Samsung Account sign-in received.</h3><p>You can close this tab and return to your terminal.</p></body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    Ok(format!("http://127.0.0.1{request_target}"))
}

async fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let line = lines
        .next_line()
        .await?
        .context("EOF while reading interactive input")?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        bail!("empty input");
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcf_cloud::{CloudKeyBundle, UserAesKey};

    #[cfg(unix)]
    #[test]
    fn save_bundle_secure_sets_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mcf-cli-perm-test-{}", std::process::id()));
        let path = dir.join("keys.json");
        let bundle = CloudKeyBundle {
            guid: "test-guid".into(),
            user_fingerprint: "fp-123".into(),
            revision: 1,
            user_aes_keys: vec![UserAesKey {
                user_aes_key_id: 1,
                aes128_key: None,
                aes256_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                expire_time: i64::MAX,
            }],
            device_info_list: vec![],
            user_certificate: None,
            server_certificate: None,
            this_device_bt_mac: Some("AA:BB:CC:DD:EE:FF".into()),
        };

        save_bundle_secure(&bundle, &path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mode, 0o600);
    }
}
