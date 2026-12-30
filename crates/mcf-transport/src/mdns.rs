use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rand::RngCore;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::crypto::{aes256_gcm_decrypt, aes256_gcm_encrypt};
use crate::TransportError;

pub const MCF_MDNS_SERVICE_TYPE: &str = "_mcfds._tcp.local.";
pub const MDNS_TXT_DEVICE_ID_KEY: &str = "DEVICE_ID";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredMcfPeer {
    pub bt_mac: [u8; 6],
    pub ip: IpAddr,
    pub port: u16,
    pub instance_name: String,
}

/// Encodes `(instance_iv_hex_upper, device_id_ct_hex_upper)` matching `MDNSAgent::CreateAdvertisementService`.
pub fn encode_mdns_device_id(
    user_aes_key: &[u8; 32],
    bt_mac: &[u8; 6],
) -> Result<(String, String), TransportError> {
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    let ct = aes256_gcm_encrypt(user_aes_key, &iv, bt_mac)?;
    Ok((hex::encode_upper(iv), hex::encode_upper(ct)))
}

/// Decodes mDNS `Instance` (12B hex IV) + TXT `DEVICE_ID` (AES-256-GCM ciphertext hex) -> 6-byte BT MAC,
/// matching `MDNSHelper::ProcessService`.
pub fn decode_mdns_device_id(
    user_aes_key: &[u8; 32],
    instance_iv_hex: &str,
    device_id_hex: &str,
) -> Result<[u8; 6], TransportError> {
    let iv_vec = hex::decode(instance_iv_hex.trim())
        .map_err(|e| TransportError::Protocol(format!("invalid mDNS IV hex: {e}")))?;
    let iv: [u8; 12] = iv_vec
        .try_into()
        .map_err(|_| TransportError::Protocol("mDNS IV must be 12 bytes".into()))?;
    let ct = hex::decode(device_id_hex.trim())
        .map_err(|e| TransportError::Protocol(format!("invalid mDNS DEVICE_ID hex: {e}")))?;
    let pt = aes256_gcm_decrypt(user_aes_key, &iv, &ct)?;
    pt.try_into()
        .map_err(|_| TransportError::Protocol("decrypted mDNS DEVICE_ID must be 6 bytes".into()))
}

pub struct McfMdnsAdvertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

impl McfMdnsAdvertiser {
    pub fn start(
        user_aes_key: &[u8; 32],
        bt_mac: &[u8; 6],
        port: u16,
        host_name: &str,
    ) -> Result<Self, TransportError> {
        let (instance_iv, device_id_hex) = encode_mdns_device_id(user_aes_key, bt_mac)?;
        let daemon = ServiceDaemon::new().map_err(|e| TransportError::Mdns(e.to_string()))?;
        let mut props = HashMap::new();
        props.insert(MDNS_TXT_DEVICE_ID_KEY.to_string(), device_id_hex);
        let host_fqdn = if host_name.ends_with(".local.") {
            host_name.to_string()
        } else {
            format!("{host_name}.local.")
        };
        let info = ServiceInfo::new(MCF_MDNS_SERVICE_TYPE, &instance_iv, &host_fqdn, "", port, props)
            .map_err(|e| TransportError::Mdns(e.to_string()))?
            .enable_addr_auto();
        let fullname = info.get_fullname().to_string();
        daemon.register(info).map_err(|e| TransportError::Mdns(e.to_string()))?;
        Ok(Self { daemon, fullname })
    }

    pub fn stop(self) -> Result<(), TransportError> {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
        Ok(())
    }
}

/// Browses `_mcfds._tcp.local.` for `timeout` and decrypts peers matching `user_aes_key`.
pub fn discover_mdns_peers(
    user_aes_key: &[u8; 32],
    timeout: Duration,
) -> Result<Vec<DiscoveredMcfPeer>, TransportError> {
    let daemon = ServiceDaemon::new().map_err(|e| TransportError::Mdns(e.to_string()))?;
    let rx = daemon
        .browse(MCF_MDNS_SERVICE_TYPE)
        .map_err(|e| TransportError::Mdns(e.to_string()))?;
    let deadline = Instant::now() + timeout;
    let mut peers = Vec::new();

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem.min(Duration::from_millis(200))) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                let instance = info
                    .get_fullname()
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .to_string();
                if let Some(dev_id) = info.get_property_val_str(MDNS_TXT_DEVICE_ID_KEY) {
                    if let Ok(bt_mac) = decode_mdns_device_id(user_aes_key, &instance, dev_id) {
                        if let Some(ip) = info.get_addresses().iter().next().copied() {
                            peers.push(DiscoveredMcfPeer {
                                bt_mac,
                                ip,
                                port: info.get_port(),
                                instance_name: instance,
                            });
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(_) => {}
        }
    }
    let _ = daemon.shutdown();
    Ok(peers)
}
