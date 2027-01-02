mod cmd_bt;
mod cmd_clip_media;
mod cmd_keys;
mod cmd_login;
mod cmd_net;
mod cmd_storage;
mod ipc;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum StorageMountMode {
    /// Rootless GVFS mount (`gio mount smb://...`, works in Dolphin/Thunar/Nautilus).
    Gio,
    /// Kernel SMB3 mount (`sudo mount -t cifs`) to a custom `--mount-point`.
    Cifs,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum TransportMode {
    /// mDNS/TCP on normal Wi-Fi + pure-Bluetooth (BLE 0x0075 + RFCOMM) fallback.
    Hybrid,
    /// Pure Bluetooth only (zero mDNS/LAN sockets, ideal for school/company Wi-Fi).
    Bt,
    /// LAN mDNS/TCP only (no Bluetooth radio).
    Lan,
}

#[derive(Debug, Parser)]
#[command(
    name = "mcf-cli",
    version,
    about = "Samsung MCF Linux client (Phase 0 Auth/Transport + Phase 1 Copy & Paste)"
)]
struct Cli {
    /// Path to Samsung Cloud key bundle JSON (defaults to ~/.config/samsung-mcf-linux/keys.json).
    #[arg(long, global = true)]
    keys: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Sign in with Samsung Account and provision ~/.config/samsung-mcf-linux/keys.json (0600).
    Login {
        /// Local Linux Bluetooth MAC address (AA:BB:CC:DD:EE:FF) to register in Samsung Cloud.
        #[arg(long)]
        bt_mac: String,
        /// Friendly device name reported to Samsung Cloud.
        #[arg(long, default_value = "Linux PC")]
        device_name: String,
        /// Optional destination path (defaults to --keys or ~/.config/samsung-mcf-linux/keys.json).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional Samsung Cloud device ID (defaults to linux-<BTMAC>).
        #[arg(long)]
        device_id: Option<String>,
        /// Optional custom Samsung Account master OAuth client_id (defaults to WINSDK yfrtglt53o -> delegates to boz0m1awhe).
        #[arg(long)]
        client_id: Option<String>,
        /// Optional custom OAuth redirect URI (defaults to http://localhost:8100).
        #[arg(long)]
        redirect_uri: Option<String>,
        /// Optional Samsung Account email/username (used if callback omits retValue).
        #[arg(long)]
        username: Option<String>,
        /// Do not auto-open the OAuth URL via xdg-open.
        #[arg(long, default_value_t = false)]
        no_browser: bool,
        /// Direct Samsung Account OAuth access token (skip interactive browser login; requires --uid).
        #[arg(long)]
        access_token: Option<String>,
        /// Samsung Account UID (`x-sc-uid`) paired with --access-token.
        #[arg(long)]
        uid: Option<String>,
    },
    /// Import and validate a Samsung Cloud key bundle JSON file.
    ImportKeys {
        /// Source key bundle JSON file to validate and import.
        #[arg(long)]
        input: PathBuf,
        /// Optional destination path (defaults to --keys or ~/.config/samsung-mcf-linux/keys.json).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional local Bluetooth MAC (AA:BB:CC:DD:EE:FF) to store in the bundle.
        #[arg(long)]
        bt_mac: Option<String>,
    },
    /// Discover Samsung MCF peers on LAN via _mcfds._tcp.local. mDNS.
    Discover {
        /// Discovery timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
    /// Passively watch hardware-filtered Samsung 0x0075 BLE advertisements (0% active scan).
    BtScan {
        /// How many seconds to listen for matching Samsung Account BLE events.
        #[arg(long, default_value_t = 15)]
        timeout_secs: u64,
    },
    /// Run a 3-way NIST P-256 ECDH + AES-256-GCM MCF authentication test (TCP or BT RFCOMM).
    AuthTest {
        /// Connect to a remote LAN peer (e.g. 192.168.1.50:41234).
        #[arg(long, conflicts_with_all = ["listen", "bt_peer", "bt_listen"])]
        peer: Option<String>,
        /// Listen as TCP responder on the given bind address (e.g. 0.0.0.0:0).
        #[arg(long, conflicts_with_all = ["peer", "bt_peer", "bt_listen"])]
        listen: Option<String>,
        /// Connect to a paired Galaxy peer over BT Classic RFCOMM (e.g. AA:BB:CC:DD:EE:FF).
        #[arg(long, conflicts_with_all = ["peer", "listen", "bt_listen"])]
        bt_peer: Option<String>,
        /// Listen as BT Classic RFCOMM responder (UUID 3A622E58-C035-4A26-928C-5601DDE7C657).
        #[arg(long, default_value_t = false, conflicts_with_all = ["peer", "listen", "bt_peer"])]
        bt_listen: bool,
        /// Allow any peer BT MAC even if absent from DeviceInfoList.
        #[arg(long, default_value_t = false)]
        allow_any_peer: bool,
    },
    /// Run the lightweight Copy & Paste daemon (hybrid mDNS+BT, pure-BT, or LAN-only).
    ClipboardDaemon {
        /// Transport mode: hybrid (default: mDNS on Wi-Fi + BT fallback), bt (pure Bluetooth), or lan.
        #[arg(long, value_enum, default_value_t = TransportMode::Hybrid)]
        transport: TransportMode,
        /// Optional paired Galaxy peer BT MAC(s) to push local copies to on-demand over RFCOMM.
        #[arg(long = "bt-peer")]
        bt_peers: Vec<String>,
        /// TCP bind address (0.0.0.0:0 selects an ephemeral port advertised via mDNS).
        #[arg(long, default_value = "0.0.0.0:0")]
        bind: String,
        /// Hostname label for mDNS advertisement.
        #[arg(long, default_value = "samsung-mcf-linux")]
        host_name: String,
        /// Allow any peer BT MAC even if absent from DeviceInfoList.
        #[arg(long, default_value_t = false)]
        allow_any_peer: bool,
    },
    /// Query Galaxy Storage Share (ksmbd) status over BT RFCOMM or LAN TCP.
    StorageStatus {
        /// Remote LAN peer address (e.g. 192.168.1.50:41234).
        #[arg(long, conflicts_with = "bt_peer")]
        peer: Option<String>,
        /// Remote paired Galaxy peer BT MAC (e.g. 11:22:33:44:55:66).
        #[arg(long, conflicts_with = "peer")]
        bt_peer: Option<String>,
        /// Local TCP port to advertise in Wi-Fi ClientConnect APInfo (0 = ephemeral).
        #[arg(long, default_value_t = 0)]
        tcp_port: u16,
        /// Force Samsung Wi-Fi Direct / P2P (NETWORK_TYPE_WIFI_P2P = 13) for AP-isolated Wi-Fi.
        #[arg(long, default_value_t = false)]
        p2p: bool,
    },
    /// Mount a Galaxy phone/tablet's native Storage Share (ksmbd SMB3) on Linux.
    StorageMount {
        /// Remote LAN peer address (e.g. 192.168.1.50:41234).
        #[arg(long, conflicts_with = "bt_peer")]
        peer: Option<String>,
        /// Remote paired Galaxy peer BT MAC (e.g. 11:22:33:44:55:66).
        #[arg(long, conflicts_with = "peer")]
        bt_peer: Option<String>,
        /// Local TCP port to advertise in Wi-Fi ClientConnect APInfo (0 = ephemeral).
        #[arg(long, default_value_t = 0)]
        tcp_port: u16,
        /// Force Samsung Wi-Fi Direct / P2P (NETWORK_TYPE_WIFI_P2P = 13) for AP-isolated Wi-Fi.
        #[arg(long, default_value_t = false)]
        p2p: bool,
        /// Disable automatic fallback to Wi-Fi Direct when LAN/Hotspot fails (e.g. AP isolation).
        #[arg(long, default_value_t = false)]
        no_p2p_fallback: bool,
        /// Mount driver: gio (rootless GVFS, default) or cifs (kernel SMB3, requires --mount-point).
        #[arg(long, value_enum, default_value_t = StorageMountMode::Gio)]
        mount_mode: StorageMountMode,
        /// Target mount directory (required for --mount-mode cifs).
        #[arg(long)]
        mount_point: Option<PathBuf>,
        /// Seconds to wait for first-time consent approval on the Galaxy phone.
        #[arg(long, default_value_t = 45)]
        consent_timeout_secs: u64,
    },
    /// Pull a clip from a paired Galaxy peer over BT RFCOMM (tests post-auth AES-256-CBC + CopyPaste).
    PullClip {
        /// Remote paired Galaxy peer BT MAC (e.g. 11:22:33:44:55:66).
        #[arg(long)]
        bt_peer: String,
        /// Clip sequence ID to request (0..=255).
        #[arg(long, default_value_t = 1)]
        clip_id: u8,
    },
    /// Send a text or HTML clip to an authenticated MCF peer over LAN TCP or BT RFCOMM.
    SendClip {
        /// Remote LAN peer address (e.g. 192.168.1.50:41234).
        #[arg(long, conflicts_with = "bt_peer")]
        peer: Option<String>,
        /// Remote paired Galaxy peer BT MAC (e.g. AA:BB:CC:DD:EE:FF) for pure-BT RFCOMM.
        #[arg(long, conflicts_with = "peer")]
        bt_peer: Option<String>,
        /// Plain text to send (if omitted, reads current system clipboard).
        #[arg(long)]
        text: Option<String>,
        /// Optional HTML payload to send alongside --text.
        #[arg(long)]
        html: Option<String>,
        /// Timeout in seconds waiting for the peer to fetch clip metadata.
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
        /// Allow any peer BT MAC even if absent from DeviceInfoList.
        #[arg(long, default_value_t = false)]
        allow_any_peer: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let keys_path = cmd_keys::resolve_keys_path(cli.keys);

    match cli.command {
        Commands::Login {
            bt_mac,
            device_name,
            out,
            device_id,
            client_id,
            redirect_uri,
            username,
            no_browser,
            access_token,
            uid,
        } => {
            cmd_login::run_login(
                out.as_deref().unwrap_or(&keys_path),
                cmd_login::LoginArgs {
                    bt_mac,
                    device_name,
                    device_id,
                    client_id,
                    redirect_uri,
                    username,
                    no_browser,
                    access_token,
                    uid,
                },
            )
            .await
        }
        Commands::ImportKeys { input, out, bt_mac } => {
            cmd_keys::run_import_keys(&input, out.as_deref().unwrap_or(&keys_path), bt_mac)
        }
        Commands::Discover { timeout_secs } => cmd_keys::run_discover(&keys_path, timeout_secs),
        Commands::BtScan { timeout_secs } => cmd_bt::run_bt_scan(&keys_path, timeout_secs).await,
        Commands::AuthTest {
            peer,
            listen,
            bt_peer,
            bt_listen,
            allow_any_peer,
        } => {
            cmd_net::run_auth_test(&keys_path, peer, listen, bt_peer, bt_listen, allow_any_peer)
                .await
        }
        Commands::ClipboardDaemon {
            transport,
            bt_peers,
            bind,
            host_name,
            allow_any_peer,
        } => {
            cmd_net::run_clipboard_daemon(
                &keys_path,
                transport,
                bt_peers,
                &bind,
                &host_name,
                allow_any_peer,
            )
            .await
        }
        Commands::StorageStatus {
            peer,
            bt_peer,
            tcp_port,
            p2p,
        } => cmd_storage::run_storage_status(&keys_path, peer, bt_peer, tcp_port, p2p).await,
        Commands::StorageMount {
            peer,
            bt_peer,
            tcp_port,
            p2p,
            no_p2p_fallback,
            mount_mode,
            mount_point,
            consent_timeout_secs,
        } => {
            let mode = match mount_mode {
                StorageMountMode::Gio => mcf_storage::MountMode::Gio,
                StorageMountMode::Cifs => mcf_storage::MountMode::Cifs,
            };
            cmd_storage::run_storage_mount(
                &keys_path,
                peer,
                bt_peer,
                tcp_port,
                p2p,
                !no_p2p_fallback,
                mode,
                mount_point,
                consent_timeout_secs,
            )
            .await
        }
        Commands::PullClip { bt_peer, clip_id } => {
            cmd_bt::run_pull_clip(&keys_path, &bt_peer, clip_id).await
        }
        Commands::SendClip {
            peer,
            bt_peer,
            text,
            html,
            timeout_secs,
            allow_any_peer,
        } => {
            cmd_net::run_send_clip(
                &keys_path,
                peer,
                bt_peer,
                text,
                html,
                timeout_secs,
                allow_any_peer,
            )
            .await
        }
    }
}
