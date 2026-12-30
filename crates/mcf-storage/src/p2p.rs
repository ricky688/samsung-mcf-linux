use std::process::Command;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use crate::protocol::{ApInfo, ApNetworkInfo, AvailableNetworkInfo};
use crate::session::StorageShareError;

/// Active Linux Wi-Fi Direct (P2P) group handle created concurrently alongside the main Wi-Fi STA.
#[derive(Debug, Clone)]
pub struct P2pGroupHandle {
    pub p2p_dev: String,
    pub group_iface: String,
    pub local_ip: String,
    pub subnet: String,
    pub peer_go_ip: Option<String>,
    pub nm_device_path: Option<String>,
}

/// Abstraction for Linux Wi-Fi Direct (P2P) control (NetworkManager D-Bus or `wpa_cli`).
pub trait WifiP2pDriver: Send + Sync {
    /// Discovers `peer_p2p_mac` (if given) or any Samsung P2P GO and joins the group,
    /// returning once the `p2p-*` interface has an IPv4 address (e.g. `192.168.49.x`).
    fn join_peer_group(
        &self,
        peer_p2p_mac: Option<&str>,
        timeout: Duration,
    ) -> Result<P2pGroupHandle, StorageShareError>;

    /// Tears down the P2P group without disturbing the primary Wi-Fi STA (`wlp*`).
    fn teardown(&self, handle: &P2pGroupHandle) -> Result<(), StorageShareError>;
}

/// Detects the local Linux Wi-Fi P2P device MAC address from `iw dev` (`type P2P-device`),
/// falling back to the primary wireless interface MAC.
pub fn detect_p2p_device_mac() -> Option<String> {
    if let Ok(out) = Command::new("iw").arg("dev").output() {
        let s = String::from_utf8_lossy(&out.stdout);
        let mut last_addr: Option<String> = None;
        for line in s.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("addr ") {
                last_addr = Some(rest.trim().to_ascii_uppercase());
            } else if t == "type P2P-device" {
                if let Some(mac) = last_addr.take() {
                    return Some(mac);
                }
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            if entry.path().join("wireless").exists() {
                if let Ok(mac) = std::fs::read_to_string(entry.path().join("address")) {
                    let m = mac.trim().to_ascii_uppercase();
                    if !m.is_empty() {
                        return Some(m);
                    }
                }
            }
        }
    }
    None
}

/// Builds an `ApInfo` advertising P2P availability (`NET_ARRAY`) for `ClientConnect(NT=13)`.
pub fn build_p2p_offer_ap_info(tcp_port: u16, role: i32) -> ApInfo {
    let p2p_mac = detect_p2p_device_mac();
    let avail = AvailableNetworkInfo {
        net_type: Some("P2P".into()),
        mac: p2p_mac.clone(),
        ..Default::default()
    };
    ApInfo {
        id: p2p_mac,
        ip: None,
        pt: tcp_port,
        skcf: false,
        role,
        array: None,
        net_array: Some(vec![avail]),
    }
}

fn ipv4_subnet(ip: &str, prefix: u8) -> String {
    let Ok(addr) = ip.parse::<std::net::Ipv4Addr>() else {
        return "192.168.49.0".into();
    };
    let mask: u32 = if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    };
    std::net::Ipv4Addr::from(u32::from(addr) & mask).to_string()
}

/// Reads the IPv4 address + subnet of an active `p2p-*` interface and constructs an `ApInfo`
/// for `ClientConnect` over the direct P2P link.
pub fn detect_p2p_interface_ap_info(p2p_iface: &str, tcp_port: u16, role: i32) -> Option<ApInfo> {
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", p2p_iface])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    let mut local_ip = None;
    let mut subnet = None;
    for line in s.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if let Some(pos) = tokens.iter().position(|t| *t == "inet") {
            if let Some(cidr) = tokens.get(pos + 1) {
                let mut parts = cidr.split('/');
                if let Some(ip) = parts.next() {
                    let pfx = parts.next().and_then(|p| p.parse::<u8>().ok()).unwrap_or(24);
                    local_ip = Some(ip.to_string());
                    subnet = Some(ipv4_subnet(ip, pfx));
                    break;
                }
            }
        }
    }
    let ip = local_ip?;
    let mac = std::fs::read_to_string(format!("/sys/class/net/{p2p_iface}/address"))
        .ok()
        .map(|m| m.trim().to_ascii_uppercase());
    let net_info = ApNetworkInfo {
        net_type: Some("P2P".into()),
        id: mac.clone(),
        ip: Some(ip.clone()),
        lpt: tcp_port,
        ssid: None,
        subnet,
        mac: mac.clone(),
        frq: 0,
    };
    Some(ApInfo {
        id: mac,
        ip: Some(ip),
        pt: tcp_port,
        skcf: false,
        role,
        array: Some(vec![net_info]),
        net_array: None,
    })
}

/// Finds the active Linux `p2p-dev-*` device name reported by `nmcli`.
pub fn detect_nm_p2p_device() -> Option<String> {
    let out = Command::new("nmcli")
        .args(["-t", "-f", "DEVICE,TYPE", "device", "status"])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    for line in s.lines() {
        let mut parts = line.split(':');
        let dev = parts.next()?;
        let kind = parts.next().unwrap_or("");
        if kind == "wifi-p2p" {
            return Some(dev.to_string());
        }
    }
    None
}

/// Rootless Linux Wi-Fi Direct driver backed by `NetworkManager`'s `Device.WifiP2P` D-Bus API.
/// Keeps the primary Wi-Fi STA (`wlp*`) connected while bringing up `p2p-*` concurrently.
#[derive(Debug, Default)]
pub struct NmP2pDriver;

impl NmP2pDriver {
    fn get_device_path(p2p_dev: &str) -> Result<String, StorageShareError> {
        let out = Command::new("busctl")
            .args([
                "call",
                "org.freedesktop.NetworkManager",
                "/org/freedesktop/NetworkManager",
                "org.freedesktop.NetworkManager",
                "GetDeviceByIpIface",
                "s",
                p2p_dev,
            ])
            .output()?;
        if !out.status.success() {
            return Err(StorageShareError::Mount(format!(
                "NetworkManager GetDeviceByIpIface({p2p_dev}) failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        // Output format: `o "/org/freedesktop/NetworkManager/Devices/31"`
        raw.split('"')
            .nth(1)
            .map(|s| s.to_string())
            .ok_or_else(|| StorageShareError::Mount(format!("unexpected busctl output: {raw}")))
    }

    fn find_active_p2p_group_iface() -> Option<(String, String, String)> {
        let entries = std::fs::read_dir("/sys/class/net").ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("p2p-") || name.starts_with("p2p-dev-") {
                continue;
            }
            if let Ok(out) = Command::new("ip")
                .args(["-4", "-o", "addr", "show", "dev", &name])
                .output()
            {
                let s = String::from_utf8_lossy(&out.stdout);
                for line in s.lines() {
                    let tokens: Vec<&str> = line.split_whitespace().collect();
                    if let Some(pos) = tokens.iter().position(|t| *t == "inet") {
                        if let Some(cidr) = tokens.get(pos + 1) {
                            let mut parts = cidr.split('/');
                            if let Some(ip) = parts.next() {
                                let pfx = parts.next().and_then(|p| p.parse::<u8>().ok()).unwrap_or(24);
                                return Some((name, ip.to_string(), ipv4_subnet(ip, pfx)));
                            }
                        }
                    }
                }
            }
        }
        None
    }
}

impl WifiP2pDriver for NmP2pDriver {
    fn join_peer_group(
        &self,
        peer_p2p_mac: Option<&str>,
        timeout: Duration,
    ) -> Result<P2pGroupHandle, StorageShareError> {
        let p2p_dev = detect_nm_p2p_device().ok_or_else(|| {
            StorageShareError::Mount("no NetworkManager wifi-p2p device (p2p-dev-*) found".into())
        })?;
        let dev_path = Self::get_device_path(&p2p_dev)?;
        info!(%p2p_dev, %dev_path, ?peer_p2p_mac, "Starting NetworkManager Wi-Fi P2P discovery");

        let _ = Command::new("busctl")
            .args([
                "call",
                "org.freedesktop.NetworkManager",
                &dev_path,
                "org.freedesktop.NetworkManager.Device.WifiP2P",
                "StartFind",
                "a{sv}",
                "0",
            ])
            .output();

        let start = Instant::now();
        while start.elapsed() < timeout {
            if let Some((iface, ip, subnet)) = Self::find_active_p2p_group_iface() {
                info!(%iface, %ip, %subnet, "Active Linux Wi-Fi P2P group interface ready");
                return Ok(P2pGroupHandle {
                    p2p_dev,
                    group_iface: iface,
                    local_ip: ip,
                    subnet,
                    peer_go_ip: Some("192.168.49.1".into()),
                    nm_device_path: Some(dev_path),
                });
            }
            debug!("Waiting for Linux Wi-Fi P2P group interface...");
            std::thread::sleep(Duration::from_millis(500));
        }

        let _ = Command::new("busctl")
            .args([
                "call",
                "org.freedesktop.NetworkManager",
                &dev_path,
                "org.freedesktop.NetworkManager.Device.WifiP2P",
                "StopFind",
            ])
            .output();

        Err(StorageShareError::Timeout)
    }

    fn teardown(&self, handle: &P2pGroupHandle) -> Result<(), StorageShareError> {
        info!(iface = %handle.group_iface, "Tearing down Wi-Fi P2P group (keeping main Wi-Fi STA up)");
        if let Some(ref dev_path) = handle.nm_device_path {
            let _ = Command::new("busctl")
                .args([
                    "call",
                    "org.freedesktop.NetworkManager",
                    dev_path,
                    "org.freedesktop.NetworkManager.Device.WifiP2P",
                    "StopFind",
                ])
                .output();
        }
        let status = Command::new("nmcli")
            .args(["device", "disconnect", &handle.p2p_dev])
            .status();
        if let Err(e) = status {
            warn!(error = %e, "nmcli disconnect on P2P device failed");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_p2p_offer_ap_info_with_net_array() {
        let ap = build_p2p_offer_ap_info(1764, 32);
        assert_eq!(ap.pt, 1764);
        assert_eq!(ap.role, 32);
        let net_arr = ap.net_array.expect("NET_ARRAY should be populated");
        assert_eq!(net_arr.len(), 1);
        assert_eq!(net_arr[0].net_type.as_deref(), Some("P2P"));
    }

    #[test]
    fn computes_p2p_subnet_address() {
        assert_eq!(ipv4_subnet("192.168.49.42", 24), "192.168.49.0");
    }
}
