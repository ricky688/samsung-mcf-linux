use anyhow::{Context, Result};
use mcf_cloud::{generate_account_hash, normalize_bt_mac, CloudKeyBundle};
use mcf_transport::{discover_mdns_peers, format_bt_mac};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn resolve_keys_path(override_path: Option<PathBuf>) -> PathBuf {
    if let Some(p) = override_path {
        return p;
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg)
            .join("samsung-mcf-linux")
            .join("keys.json");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".config")
            .join("samsung-mcf-linux")
            .join("keys.json");
    }
    PathBuf::from("keys.json")
}

pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn save_bundle_secure(bundle: &CloudKeyBundle, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    bundle
        .save_to_file(dest)
        .with_context(|| format!("failed to save key bundle to {}", dest.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set 0600 permissions on {}", dest.display()))?;
    }
    Ok(())
}

pub fn print_bundle_summary(label: &str, bundle: &CloudKeyBundle, dest: &Path) {
    let bloom = generate_account_hash(&bundle.user_fingerprint, now_epoch_ms());
    println!("{label} -> {}", dest.display());
    println!("  GUID:               {}", bundle.guid);
    println!("  Revision:           {}", bundle.revision);
    println!("  AES keys in bundle: {}", bundle.user_aes_keys.len());
    println!("  Registered devices: {}", bundle.device_info_list.len());
    if let Some(mac) = &bundle.this_device_bt_mac {
        println!("  Local BT MAC:       {mac}");
    }
    println!(
        "  BLE ExAccountHash:  {} (fpChecksum=0x{:02X}, slot={})",
        hex::encode_upper(bloom.ex_account_hash),
        bloom.fingerprint_checksum,
        bloom.rotation_slot
    );
}

pub fn run_import_keys(input: &Path, dest: &Path, bt_mac: Option<String>) -> Result<()> {
    let mut bundle = CloudKeyBundle::load_from_file(input)
        .with_context(|| format!("failed to load key bundle from {}", input.display()))?;

    if let Some(mac) = bt_mac {
        bundle.this_device_bt_mac = Some(normalize_bt_mac(&mac));
    }

    let _active_key = bundle
        .active_aes256_key()
        .context("bundle does not contain a valid, unexpired AES-256 UserAesKey")?;

    save_bundle_secure(&bundle, dest)?;
    print_bundle_summary("Imported Samsung Cloud key bundle", &bundle, dest);
    Ok(())
}

pub fn run_discover(keys_path: &Path, timeout_secs: u64) -> Result<()> {
    let bundle = CloudKeyBundle::load_from_file(keys_path)
        .with_context(|| format!("failed to load key bundle from {}", keys_path.display()))?;
    let active_key = bundle.active_aes256_key()?;

    println!(
        "Browsing _mcfds._tcp.local. for {}s...",
        timeout_secs
    );
    let peers = discover_mdns_peers(&active_key, Duration::from_secs(timeout_secs))?;
    if peers.is_empty() {
        println!("No matching Samsung MCF peers found on LAN.");
        return Ok(());
    }

    for peer in peers {
        let mac_str = format_bt_mac(&peer.bt_mac);
        let known = bundle.is_my_device(&mac_str);
        println!(
            "  {}  {}:{}  known_device={}  iv={}",
            mac_str, peer.ip, peer.port, known, peer.instance_name
        );
    }
    Ok(())
}
