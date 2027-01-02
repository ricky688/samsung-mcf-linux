//! Samsung Native Storage Share (`appId = 10`, `HandlerId::Client = 6`)
//! control protocol and native Linux SMB3 (`gio mount` / `mount.cifs`) drivers.

pub mod continuity;
pub mod mount;
pub mod p2p;
pub mod protocol;
pub mod session;

pub use continuity::{ContinuityTcpClient, TRAFFIC_TYPE_ENCRYPTED_TCP};

pub use mount::{CifsMountDriver, GioMountDriver, MountDriver, MountHandle, MountMode};
pub use p2p::{
    build_p2p_offer_ap_info, detect_nm_p2p_device, detect_p2p_device_mac,
    detect_p2p_interface_ap_info, NmP2pDriver, P2pGroupHandle, WifiP2pDriver, WpaGoP2pDriver,
    P2P_GO_HELPER_PATH,
};
pub use protocol::{
    build_client_connect_command, build_client_connect_command_with_role,
    build_client_disconnect_command, build_create_network_request_command,
    build_create_network_response_command, build_simple_message_command, decode_simple_message, ApInfo, ApNetworkInfo,
    AvailableNetworkInfo, CreateNetworkInfo, SmbCredentials, SmbCredentialsStatus,
    SmbServerStatus, StorageShareMessage, CLIENT_CMD_CONNECT, CLIENT_CMD_CREATE_NETWORK,
    CLIENT_CMD_DISCONNECT, CLIENT_CMD_SIMPLE_MESSAGE, NETWORK_ROLE_GROUP_CLIENT,
    NETWORK_ROLE_GROUP_OWNER, NETWORK_ROLE_GUEST, NETWORK_ROLE_HOTSPOT_AP,
    NETWORK_ROLE_HOTSPOT_STA, NETWORK_ROLE_STA, NETWORK_TOPOLOGY_MESH, NETWORK_TYPE_BT,
    NETWORK_TYPE_WIFI_LAN, NETWORK_TYPE_WIFI_P2P, STORAGE_SHARE_APP_ID,
};
pub use session::{detect_local_wifi_ap_info, StorageShareClient, StorageShareError};
