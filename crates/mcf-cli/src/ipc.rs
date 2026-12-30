use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use anyhow::{Context, Result};
use mcf_storage::{
    ApInfo, StorageShareClient, NETWORK_ROLE_GROUP_CLIENT, NETWORK_ROLE_GUEST,
    NETWORK_ROLE_HOTSPOT_STA, NETWORK_TYPE_WIFI_LAN, NETWORK_TYPE_WIFI_P2P, STORAGE_SHARE_APP_ID,
};
use mcf_transport::{AuthConfig, McfRfcommServer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{info, warn};

#[derive(Debug, Serialize, Deserialize)]
pub struct StorageOpenRequest {
    pub peer_mac: String,
    pub ap_info: ApInfo,
    #[serde(default = "default_wifi_lan")]
    pub network_type: u8,
}

fn default_wifi_lan() -> u8 {
    NETWORK_TYPE_WIFI_LAN
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StorageOpenResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub peer_ip: Option<String>,
    pub peer_port: Option<u16>,
    pub app_key_hex: Option<String>,
    #[serde(default)]
    pub peer_ap: Option<ApInfo>,
}

/// Returns `$XDG_RUNTIME_DIR/samsung-mcf.sock` (fallback `/tmp/samsung-mcf-<uid>.sock`).
pub fn default_ipc_socket_path() -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir).join("samsung-mcf.sock");
        }
    }
    let uid = std::env::var("UID").unwrap_or_else(|_| "1000".into());
    PathBuf::from(format!("/tmp/samsung-mcf-{uid}.sock"))
}

/// Binds the daemon's local Unix Domain Socket (`0600` owner-only), removing any stale socket file.
pub fn bind_ipc_listener() -> Result<(UnixListener, PathBuf)> {
    let path = default_ipc_socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)
        .with_context(|| format!("failed to bind IPC socket at {}", path.display()))?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    Ok((listener, path))
}

/// Daemon-side handler: opens a Storage Share Wi-Fi `ClientConnect` using the daemon's
/// already-registered `McfRfcommServer`, replies with `(peer_ip, peer_port, app_key_hex)`,
/// and spawns a lightweight task to hold the RFCOMM control channel open until the client
/// closes its Unix socket (on unmount/exit).
pub async fn handle_ipc_storage_request(
    stream: UnixStream,
    rf_srv: &mut McfRfcommServer,
    local_id: String,
    config: AuthConfig,
) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if let Err(e) = reader.read_line(&mut line).await {
        warn!(error = %e, "Failed to read IPC request");
        return;
    }
    let req: StorageOpenRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let mut s = reader.into_inner();
            let _ = write_resp(&mut s, err_resp(format!("invalid IPC request: {e}"))).await;
            return;
        }
    };
    info!(peer = %req.peer_mac, "Handling Storage Share Wi-Fi ClientConnect via daemon IPC");

    let bt_conn = match rf_srv.connect_and_auth(&req.peer_mac, config, |_| true).await {
        Ok(c) => c,
        Err(e) => {
            let mut s = reader.into_inner();
            let _ = write_resp(&mut s, err_resp(format!("RFCOMM connect/auth failed: {e}"))).await;
            return;
        }
    };
    let app_key = match bt_conn.auth().app_session_key(STORAGE_SHARE_APP_ID as i32) {
        Ok(k) => k,
        Err(e) => {
            let mut s = reader.into_inner();
            let _ = write_resp(&mut s, err_resp(format!("app_session_key failed: {e}"))).await;
            return;
        }
    };

    let mut bt_client = StorageShareClient::new(bt_conn, local_id);
    let mut ap_info = req.ap_info;
    let peer_ap = if req.network_type == NETWORK_TYPE_WIFI_P2P {
        // StorageShare routes all Wi-Fi/P2P/Hotspot sessions under NETWORK_TYPE_WIFI_LAN (12)
        // with APInfo.ARRAY TYPE="P2P" + ROLE=32 (GROUP_CLIENT) -> requiredWifiInterface=2 (P2P).
        match bt_client
            .open_network_session(NETWORK_TYPE_WIFI_LAN, NETWORK_ROLE_GROUP_CLIENT, &ap_info)
            .await
        {
            Ok(ap) => ap,
            Err(e) => {
                let _ = bt_client.disconnect_only().await;
                let mut s = reader.into_inner();
                let _ = write_resp(&mut s, err_resp(format!("Wi-Fi P2P ClientConnect failed: {e}")))
                    .await;
                return;
            }
        }
    } else {
        match bt_client.open_wifi_session(&ap_info, NETWORK_ROLE_GUEST).await {
            Ok(ap) => ap,
            Err(_) => {
                ap_info.role = NETWORK_ROLE_HOTSPOT_STA as i32;
                match bt_client
                    .open_wifi_session(&ap_info, NETWORK_ROLE_HOTSPOT_STA)
                    .await
                {
                    Ok(ap) => ap,
                    Err(e) => {
                        let _ = bt_client.disconnect_only().await;
                        let mut s = reader.into_inner();
                        let _ = write_resp(
                            &mut s,
                            err_resp(format!("Wi-Fi ClientConnect failed: {e}")),
                        )
                        .await;
                        return;
                    }
                }
            }
        }
    };

    let mut s = reader.into_inner();
    let resp = StorageOpenResponse {
        ok: true,
        error: None,
        peer_ip: peer_ap.as_ref().and_then(|a| a.ip.clone()),
        peer_port: peer_ap.as_ref().map(|a| a.pt),
        app_key_hex: Some(hex::encode(app_key)),
        peer_ap,
    };
    if let Err(e) = write_resp(&mut s, resp).await {
        warn!(error = %e, "Failed to write IPC response");
        let _ = bt_client.disconnect_only().await;
        return;
    }

    // Hold the RFCOMM control channel open in the background until storage-mount exits (EOF).
    tokio::spawn(async move {
        let mut buf = [0u8; 16];
        let _ = s.read(&mut buf).await;
        info!("Storage Share IPC client disconnected -> sending ClientDisconnect(appId=10)");
        let _ = bt_client.disconnect_only().await;
    });
}

fn err_resp(msg: String) -> StorageOpenResponse {
    StorageOpenResponse {
        ok: false,
        error: Some(msg),
        peer_ip: None,
        peer_port: None,
        app_key_hex: None,
        peer_ap: None,
    }
}

async fn write_resp(s: &mut UnixStream, resp: StorageOpenResponse) -> Result<()> {
    let mut line = serde_json::to_string(&resp)?;
    line.push('\n');
    s.write_all(line.as_bytes()).await?;
    s.flush().await?;
    Ok(())
}

/// Client-side helper: tries connecting to the running `samsung-mcf-clipboard.service` IPC socket.
/// Returns `Ok(None)` if the daemon socket is not running (caller should fall back to direct RFCOMM).
/// Returns `Ok(Some((peer_ip, peer_port, app_key, keep_open_stream)))` on success.
pub async fn try_request_storage_via_daemon(
    peer_mac: &str,
    ap_info: &ApInfo,
    network_type: u8,
) -> Result<Option<(String, u16, [u8; 32], UnixStream)>> {
    let path = default_ipc_socket_path();
    let stream = match UnixStream::connect(&path).await {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    info!(socket = %path.display(), network_type, "Using running clipboard daemon RFCOMM via Unix socket IPC");

    let mut s = stream;
    let req = StorageOpenRequest {
        peer_mac: peer_mac.to_string(),
        ap_info: ap_info.clone(),
        network_type,
    };
    let mut line = serde_json::to_string(&req)?;
    line.push('\n');
    s.write_all(line.as_bytes()).await?;
    s.flush().await?;

    let mut reader = BufReader::new(s);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    let resp: StorageOpenResponse = serde_json::from_str(resp_line.trim())
        .context("failed to parse daemon IPC response")?;
    if !resp.ok {
        anyhow::bail!(
            "daemon IPC Storage Share failed: {}",
            resp.error.unwrap_or_else(|| "unknown error".into())
        );
    }
    let ip = resp.peer_ip.context("daemon IPC response missing peer_ip")?;
    let port = resp.peer_port.filter(|p| *p > 0).context("daemon IPC response missing peer_port")?;
    let key_hex = resp.app_key_hex.context("daemon IPC response missing app_key_hex")?;
    let key_vec = hex::decode(&key_hex).context("invalid app_key_hex from daemon")?;
    let app_key: [u8; 32] = key_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("app_key_hex was not 32 bytes"))?;

    Ok(Some((ip, port, app_key, reader.into_inner())))
}
