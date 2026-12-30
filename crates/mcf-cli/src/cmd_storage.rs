use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use mcf_cloud::CloudKeyBundle;
use mcf_storage::{
    build_p2p_offer_ap_info, detect_local_wifi_ap_info, detect_p2p_interface_ap_info,
    CifsMountDriver, ContinuityTcpClient, GioMountDriver, MountDriver, MountMode, NmP2pDriver,
    P2pGroupHandle, StorageShareClient, WifiP2pDriver, NETWORK_ROLE_GROUP_CLIENT,
    NETWORK_ROLE_GUEST, NETWORK_ROLE_HOTSPOT_STA, NETWORK_TYPE_WIFI_LAN, NETWORK_TYPE_WIFI_P2P,
    STORAGE_SHARE_APP_ID, TRAFFIC_TYPE_ENCRYPTED_TCP,
};
use mcf_transport::{
    connect_rfcomm_and_auth, format_bt_mac, parse_bt_mac, AuthConfig, McfConnection, McfTcpServer,
};
use tracing::{info, warn};

fn load_ctx(keys_path: &Path) -> Result<(CloudKeyBundle, [u8; 6], AuthConfig)> {
    let bundle = CloudKeyBundle::load_from_file(keys_path)
        .with_context(|| format!("failed to load key bundle from {}", keys_path.display()))?;
    let mac_str = bundle
        .this_device_bt_mac
        .as_deref()
        .context("key bundle missing `this_device_bt_mac`")?;
    let local_mac = parse_bt_mac(mac_str)?;
    let config = AuthConfig::from_bundle(&bundle, local_mac)?;
    Ok((bundle, local_mac, config))
}

enum StorageControlGuard {
    DirectBt(Box<StorageShareClient<mcf_transport::RfcommStream>>),
    DaemonIpc(tokio::net::UnixStream),
}

impl StorageControlGuard {
    async fn close(self) {
        match self {
            Self::DirectBt(bt) => {
                let _ = bt.disconnect_only().await;
            }
            Self::DaemonIpc(stream) => {
                drop(stream);
            }
        }
    }
}

struct StorageSessionGuard {
    control: StorageControlGuard,
    p2p: Option<P2pGroupHandle>,
}

impl StorageSessionGuard {
    async fn close(self) {
        self.control.close().await;
        if let Some(handle) = self.p2p {
            let _ = NmP2pDriver.teardown(&handle);
        }
    }
}

async fn establish_bt_wifi_session(
    mac: &str,
    local_id: &str,
    config: AuthConfig,
    tcp_port: u16,
    force_p2p: bool,
    auto_p2p_fallback: bool,
) -> Result<(ContinuityTcpClient, StorageSessionGuard)> {
    if !force_p2p {
        match establish_bt_network_session(
            mac,
            local_id,
            config.clone(),
            tcp_port,
            NETWORK_TYPE_WIFI_LAN,
            None,
        )
        .await
        {
            Ok((tcp, ctrl)) => {
                return Ok((
                    tcp,
                    StorageSessionGuard {
                        control: ctrl,
                        p2p: None,
                    },
                ));
            }
            Err(lan_err) if auto_p2p_fallback => {
                warn!(
                    error = %lan_err,
                    "Wi-Fi LAN/Hotspot Storage Share failed (likely AP-isolated Wi-Fi); falling back to Samsung Wi-Fi Direct / P2P (NT=13)"
                );
            }
            Err(lan_err) => return Err(lan_err),
        }
    }

    // Wi-Fi Direct / P2P path: bring up (or reuse) concurrent Linux p2p-* group interface
    // while keeping wlp* connected to the AP-isolated Wi-Fi, then open NT=12 P2P session.
    info!("Starting concurrent Linux Wi-Fi Direct / P2P group discovery (NetworkManager)...");
    let p2p_handle = tokio::task::spawn_blocking(|| {
        NmP2pDriver.join_peer_group(None, Duration::from_secs(15))
    })
    .await
    .context("P2P discovery task panicked")??;
    info!(
        iface = %p2p_handle.group_iface,
        local_ip = %p2p_handle.local_ip,
        subnet = %p2p_handle.subnet,
        "Wi-Fi Direct / P2P group connected"
    );

    match establish_bt_network_session(
        mac,
        local_id,
        config,
        tcp_port,
        NETWORK_TYPE_WIFI_P2P,
        Some(&p2p_handle.group_iface),
    )
    .await
    {
        Ok((tcp, ctrl)) => Ok((
            tcp,
            StorageSessionGuard {
                control: ctrl,
                p2p: Some(p2p_handle),
            },
        )),
        Err(e) => {
            let _ = NmP2pDriver.teardown(&p2p_handle);
            Err(e)
        }
    }
}

async fn establish_bt_network_session(
    mac: &str,
    local_id: &str,
    config: AuthConfig,
    tcp_port: u16,
    network_type: u8,
    p2p_iface: Option<&str>,
) -> Result<(ContinuityTcpClient, StorageControlGuard)> {
    let bind_addr = format!("0.0.0.0:{tcp_port}");
    let tcp_server = McfTcpServer::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind Storage Share TCP listener on {bind_addr}"))?;
    let local_port = tcp_server.local_port()?;
    let mut ap_info = if network_type == NETWORK_TYPE_WIFI_P2P {
        if let Some(iface) = p2p_iface {
            detect_p2p_interface_ap_info(iface, local_port, NETWORK_ROLE_GROUP_CLIENT as i32)
                .unwrap_or_else(|| {
                    build_p2p_offer_ap_info(local_port, NETWORK_ROLE_GROUP_CLIENT as i32)
                })
        } else {
            build_p2p_offer_ap_info(local_port, NETWORK_ROLE_GROUP_CLIENT as i32)
        }
    } else {
        detect_local_wifi_ap_info(local_port, NETWORK_ROLE_GUEST as i32)
    };
    info!(local_port, network_type, ?ap_info, "Bound local TCP server for Storage Share session");

    // Accept McfDeviceSyncService's TcpConnectionVerifier reachability probe during ClientConnect.
    let probe_task = tokio::spawn(async move {
        while let Ok((stream, remote)) = tcp_server.accept().await {
            info!(%remote, "Accepted Galaxy TcpConnectionVerifier probe");
            drop(stream);
        }
    });

    // 1. Prefer sharing the running clipboard daemon's RFCOMM profile over Unix socket IPC.
    if let Some((ip, port, app_key, ipc_stream)) =
        crate::ipc::try_request_storage_via_daemon(mac, &ap_info, network_type).await?
    {
        probe_task.abort();
        let addr: SocketAddr = format!("{ip}:{port}").parse()?;
        info!(%addr, "Connecting ContinuitySDK TCP data channel (1102) via daemon IPC");
        let tcp_client = ContinuityTcpClient::connect_and_auth(
            addr,
            app_key,
            local_id.to_string(),
            TRAFFIC_TYPE_ENCRYPTED_TCP,
        )
        .await?;
        return Ok((tcp_client, StorageControlGuard::DaemonIpc(ipc_stream)));
    }

    // 2. Fallback: standalone RFCOMM when clipboard daemon is not running.
    let bt_conn = connect_rfcomm_and_auth(mac, config, |_| true).await?;
    let app_key = bt_conn.auth().app_session_key(STORAGE_SHARE_APP_ID as i32)?;
    let mut bt_client = StorageShareClient::new(bt_conn, local_id.to_string());

    let peer_ap = if network_type == NETWORK_TYPE_WIFI_P2P {
        bt_client
            .open_network_session(NETWORK_TYPE_WIFI_LAN, NETWORK_ROLE_GROUP_CLIENT, &ap_info)
            .await?
    } else {
        match bt_client.open_wifi_session(&ap_info, NETWORK_ROLE_GUEST).await {
            Ok(ap) => ap,
            Err(first_err) => {
                warn!(error = %first_err, "Wi-Fi ClientConnect with role=30 failed; retrying with HOTSPOT_STA (35)");
                ap_info.role = NETWORK_ROLE_HOTSPOT_STA as i32;
                bt_client
                    .open_wifi_session(&ap_info, NETWORK_ROLE_HOTSPOT_STA)
                    .await?
            }
        }
    };
    probe_task.abort();
    info!(?peer_ap, "Storage Share ClientConnect accepted");

    let addr: SocketAddr = peer_ap
        .as_ref()
        .and_then(|ap| {
            let ip = ap.ip.as_deref()?;
            if ap.pt > 0 {
                format!("{ip}:{}", ap.pt).parse().ok()
            } else {
                None
            }
        })
        .context("Galaxy phone did not return IP:PT in ClientConnect APInfo response")?;

    info!(%addr, "Connecting ContinuitySDK TCP data channel (1102)");
    let tcp_client = ContinuityTcpClient::connect_and_auth(
        addr,
        app_key,
        local_id.to_string(),
        TRAFFIC_TYPE_ENCRYPTED_TCP,
    )
    .await?;

    Ok((tcp_client, StorageControlGuard::DirectBt(Box::new(bt_client))))
}

pub async fn run_storage_status(
    keys_path: &Path,
    peer: Option<String>,
    bt_peer: Option<String>,
    tcp_port: u16,
    p2p: bool,
) -> Result<()> {
    let (_bundle, local_mac, config) = load_ctx(keys_path)?;
    let local_id = format_bt_mac(&local_mac);

    match (peer, bt_peer) {
        (Some(peer_str), None) => {
            let addr: SocketAddr = peer_str.parse().context("invalid --peer address")?;
            let conn = McfConnection::connect_and_auth(addr, config, |_| true).await?;
            let mut client = StorageShareClient::new(conn, local_id);
            client.open_session().await?;
            let status = client.query_server_status(Duration::from_secs(8)).await?;
            println!("Galaxy Storage Share (ksmbd) status: {status:?}");
            client.unmount_and_close().await?;
            Ok(())
        }
        (None, Some(mac)) => {
            let (mut tcp_client, bt_client) =
                establish_bt_wifi_session(&mac, &local_id, config, tcp_port, p2p, true).await?;
            let status = tcp_client
                .query_server_status(Duration::from_secs(8))
                .await?;
            println!("Galaxy Storage Share (ksmbd) status: {status:?}");
            let _ = tcp_client.unmount_and_close().await;
            bt_client.close().await;
            Ok(())
        }
        _ => bail!("specify exactly one of --peer <ip:port> or --bt-peer <MAC>"),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_storage_mount(
    keys_path: &Path,
    peer: Option<String>,
    bt_peer: Option<String>,
    tcp_port: u16,
    p2p: bool,
    auto_p2p_fallback: bool,
    mode: MountMode,
    mount_point: Option<PathBuf>,
    consent_timeout_secs: u64,
) -> Result<()> {
    let (_bundle, local_mac, config) = load_ctx(keys_path)?;
    let local_id = format_bt_mac(&local_mac);

    match (peer, bt_peer) {
        (Some(peer_str), None) => {
            let addr: SocketAddr = peer_str.parse().context("invalid --peer address")?;
            let conn = McfConnection::connect_and_auth(addr, config, |_| true).await?;
            mount_loop(
                StorageShareClient::new(conn, local_id),
                mode,
                mount_point.as_deref(),
                consent_timeout_secs,
            )
            .await
        }
        (None, Some(mac)) => {
            let (tcp_client, bt_client) = establish_bt_wifi_session(
                &mac,
                &local_id,
                config,
                tcp_port,
                p2p,
                auto_p2p_fallback,
            )
            .await?;
            let res = mount_loop_continuity(
                tcp_client,
                mode,
                mount_point.as_deref(),
                consent_timeout_secs,
            )
            .await;
            bt_client.close().await;
            res
        }
        _ => bail!("specify exactly one of --peer <ip:port> or --bt-peer <MAC>"),
    }
}

async fn mount_loop_continuity(
    mut client: ContinuityTcpClient,
    mode: MountMode,
    mount_point: Option<&Path>,
    consent_timeout_secs: u64,
) -> Result<()> {
    println!("Requesting Samsung Storage Share credentials (check phone for first-time consent prompt)...");
    let creds = client
        .request_credentials(Duration::from_secs(consent_timeout_secs))
        .await?;
    println!(
        "Galaxy ksmbd ready: {} (user={})",
        creds.smb_uri(),
        creds.user
    );

    let handle = match mode {
        MountMode::Gio => GioMountDriver.mount(&creds, mount_point)?,
        MountMode::Cifs => CifsMountDriver.mount(&creds, mount_point)?,
    };
    println!(
        "Mounted Samsung Storage Share at {} — press Ctrl+C to cleanly unmount and stop ksmbd.",
        handle.target
    );

    let mut keepalive = tokio::time::interval(Duration::from_secs(25));
    keepalive.tick().await;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Unmounting Samsung Storage Share...");
                break;
            }
            _ = keepalive.tick() => {
                if let Err(e) = client.send_keep_alive().await {
                    warn!(error = %e, "Storage Share keep-alive failed");
                    break;
                }
            }
        }
    }

    match mode {
        MountMode::Gio => {
            let _ = GioMountDriver.unmount(&handle);
        }
        MountMode::Cifs => {
            let _ = CifsMountDriver.unmount(&handle);
        }
    }
    client.unmount_and_close().await?;
    println!("Unmounted and stopped ksmbd cleanly.");
    Ok(())
}

async fn mount_loop<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut client: StorageShareClient<S>,
    mode: MountMode,
    mount_point: Option<&Path>,
    consent_timeout_secs: u64,
) -> Result<()> {
    client.open_session().await?;
    println!("Requesting Samsung Storage Share credentials (check phone for first-time consent prompt)...");
    let creds = client
        .request_credentials(Duration::from_secs(consent_timeout_secs))
        .await?;
    println!(
        "Galaxy ksmbd ready: {} (user={})",
        creds.smb_uri(),
        creds.user
    );

    let handle = match mode {
        MountMode::Gio => GioMountDriver.mount(&creds, mount_point)?,
        MountMode::Cifs => CifsMountDriver.mount(&creds, mount_point)?,
    };
    println!(
        "Mounted Samsung Storage Share at {} — press Ctrl+C to cleanly unmount and stop ksmbd.",
        handle.target
    );

    let mut keepalive = tokio::time::interval(Duration::from_secs(25));
    keepalive.tick().await;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Unmounting Samsung Storage Share...");
                break;
            }
            _ = keepalive.tick() => {
                if let Err(e) = client.send_keep_alive().await {
                    warn!(error = %e, "Storage Share keep-alive failed");
                    break;
                }
            }
        }
    }

    match mode {
        MountMode::Gio => {
            let _ = GioMountDriver.unmount(&handle);
        }
        MountMode::Cifs => {
            let _ = CifsMountDriver.unmount(&handle);
        }
    }
    client.unmount_and_close().await?;
    println!("Unmounted and stopped ksmbd cleanly.");
    Ok(())
}
