use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use bluer::adv::{Advertisement, AdvertisementHandle, Type as AdvType};
use bluer::{
    Adapter, AdapterEvent, Address, DeviceEvent, DeviceProperty, DiscoveryFilter,
    DiscoveryTransport, Session,
};
use futures::StreamExt;
use mcf_cloud::generate_current_and_previous;
use tokio::sync::mpsc;
use tracing::{debug, info};

use crate::ble::{
    decode_command_adv_ltvs, decode_ext_adv_ltvs, parse_ltv_entries, BleLtvEntry, ParsedExtAdv,
    SAMSUNG_COMPANY_ID,
};
use crate::TransportError;

/// Maximum duration for a burst-only BLE `0x0075` advertisement after a local copy.
pub const DEFAULT_ADV_BURST_SECS: u64 = 10;

/// Cooldown per `(bt_hint_or_addr, copy_paste_seq)` so duplicate BLE packets do not re-trigger RFCOMM.
pub const DEFAULT_EVENT_COOLDOWN_SECS: u64 = 4;

/// A verified Samsung MCF BLE `0x0075` advertisement from a device sharing our Samsung Account.
#[derive(Debug, Clone)]
pub struct BleMcfEvent {
    pub address: Address,
    pub device_type: u8,
    pub bt_mac_hint: Option<[u8; 2]>,
    pub has_copy_paste_ltv: bool,
    pub copy_paste_seq: Option<u8>,
}

/// Checks whether `parsed` matches either the current or previous 12-hour `AccountHash` window.
pub fn matches_account_hash(
    user_fingerprint: &str,
    now_epoch_ms: i64,
    parsed: &ParsedExtAdv,
) -> bool {
    let (curr, prev) = generate_current_and_previous(user_fingerprint, now_epoch_ms);
    let matches_slot = |slot: &mcf_cloud::AccountHashBloom| {
        slot.ex_account_hash == parsed.account_hash
            && (parsed.fp_checksum == slot.fingerprint_checksum || parsed.fp_checksum == 0)
    };
    matches_slot(&curr) || matches_slot(&prev)
}

/// Extracts `(has_copy_paste_ltv, sequence_number)` from decoded BLE LTV bytes.
/// `DataType = 0x02` (`EVENT_CONTEXT`) with `[HandlerId=0x02, seq, clip_type, flag]`.
pub fn detect_copy_paste_ltv(ltv_payload: &[u8]) -> (bool, Option<u8>) {
    extract_copy_paste_from_entries(&parse_ltv_entries(ltv_payload))
}

fn extract_copy_paste_from_entries(entries: &[BleLtvEntry]) -> (bool, Option<u8>) {
    for entry in entries {
        if entry.data_type == 0x02 && entry.value.len() >= 2 && entry.value[0] == 0x02 {
            return (true, Some(entry.value[1]));
        }
    }
    (false, None)
}

fn extract_bt_mac_hint(entries: &[BleLtvEntry]) -> Option<[u8; 2]> {
    for entry in entries {
        if entry.data_type == 0x04 && entry.value.len() >= 3 {
            return Some([entry.value[1], entry.value[2]]);
        }
    }
    None
}

/// Decodes either Legacy (`02 18 <verDev> <A1|B1> ...`) or Extended (`02 18 <fp> <pktInfo> <verDev> ... 21 10 ...`)
/// Samsung MCF `0x0075` manufacturer payload using `AccountEncodeDecode`.
pub fn decode_mcf_ble_payload(
    user_fingerprint: &str,
    address: Address,
    raw: &[u8],
) -> Option<BleMcfEvent> {
    let (device_type, entries) = if let Ok(ltvs) = decode_command_adv_ltvs(user_fingerprint, raw) {
        (raw.get(2).copied().unwrap_or(0) & 0x0F, ltvs)
    } else if let Ok(ltvs) = decode_ext_adv_ltvs(user_fingerprint, raw) {
        (raw.get(4).copied().unwrap_or(0) & 0x0F, ltvs)
    } else {
        return None;
    };
    let (has_copy_paste_ltv, copy_paste_seq) = extract_copy_paste_from_entries(&entries);
    let bt_mac_hint = extract_bt_mac_hint(&entries);
    Some(BleMcfEvent {
        address,
        device_type,
        bt_mac_hint,
        has_copy_paste_ltv,
        copy_paste_seq,
    })
}

/// Event-driven BLE LE discovery monitor for Samsung `0x0075` MCF advertisements (`02 18`).
/// Uses LE-only discovery (`DiscoveryTransport::Le`, `duplicate_data: true`) with D-Bus
/// `ManufacturerData` property watchers so repeated copies on a Galaxy phone wake immediately
/// at near-zero CPU and zero extra phone battery drain.
pub struct BleMcfMonitor {
    _session: Session,
    rx: mpsc::Receiver<BleMcfEvent>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for BleMcfMonitor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl BleMcfMonitor {
    pub async fn start(user_fingerprint: String) -> Result<Self, TransportError> {
        let session = Session::new()
            .await
            .map_err(|e| TransportError::Bluetooth(format!("BlueZ session failed: {e}")))?;
        let adapter = session
            .default_adapter()
            .await
            .map_err(|e| TransportError::Bluetooth(format!("default_adapter failed: {e}")))?;

        adapter
            .set_discovery_filter(DiscoveryFilter {
                transport: DiscoveryTransport::Le,
                duplicate_data: true,
                ..Default::default()
            })
            .await
            .map_err(|e| TransportError::Bluetooth(format!("set_discovery_filter failed: {e}")))?;

        let mut events = adapter
            .discover_devices_with_changes()
            .await
            .map_err(|e| TransportError::Bluetooth(format!("LE discovery failed: {e}")))?;

        let (tx, rx) = mpsc::channel(32);
        let adapter_bg = adapter.clone();
        let task = tokio::spawn(async move {
            let mut watchers: HashMap<Address, tokio::task::JoinHandle<()>> = HashMap::new();
            while let Some(ev) = events.next().await {
                match ev {
                    AdapterEvent::DeviceAdded(addr) => {
                        if let std::collections::hash_map::Entry::Vacant(slot) =
                            watchers.entry(addr)
                        {
                            let adapter_c = adapter_bg.clone();
                            let fp_c = user_fingerprint.clone();
                            let tx_c = tx.clone();
                            slot.insert(tokio::spawn(async move {
                                watch_device_mfd(adapter_c, addr, fp_c, tx_c).await;
                            }));
                        }
                    }
                    AdapterEvent::DeviceRemoved(addr) => {
                        if let Some(w) = watchers.remove(&addr) {
                            w.abort();
                        }
                    }
                    _ => {}
                }
            }
            for (_, w) in watchers {
                w.abort();
            }
        });

        Ok(Self {
            _session: session,
            rx,
            task,
        })
    }

    pub async fn recv(&mut self) -> Option<BleMcfEvent> {
        self.rx.recv().await
    }

    pub fn try_recv(&mut self) -> Option<BleMcfEvent> {
        self.rx.try_recv().ok()
    }
}

async fn watch_device_mfd(
    adapter: Adapter,
    addr: Address,
    user_fingerprint: String,
    tx: mpsc::Sender<BleMcfEvent>,
) {
    let Ok(dev) = adapter.device(addr) else {
        return;
    };
    let mut last_clip_seq: Option<(u8, Instant)> = None;
    let mut last_non_clip: Option<Instant> = None;

    let mut emit_if_match = |mfd: &HashMap<u16, Vec<u8>>| -> Option<BleMcfEvent> {
        let raw = mfd.get(&SAMSUNG_COMPANY_ID)?;
        let ev = decode_mcf_ble_payload(&user_fingerprint, addr, raw)?;
        let now = Instant::now();
        if let Some(seq) = ev.copy_paste_seq {
            if let Some((prev_seq, ts)) = last_clip_seq {
                if prev_seq == seq && now.duration_since(ts) < Duration::from_secs(60) {
                    return None;
                }
            }
            last_clip_seq = Some((seq, now));
            return Some(ev);
        }
        if let Some(ts) = last_non_clip {
            if now.duration_since(ts) < Duration::from_secs(DEFAULT_EVENT_COOLDOWN_SECS) {
                return None;
            }
        }
        last_non_clip = Some(now);
        Some(ev)
    };

    if let Ok(Some(mfd)) = dev.manufacturer_data().await {
        if let Some(ev) = emit_if_match(&mfd) {
            if tx.send(ev).await.is_err() {
                return;
            }
        }
    }

    let Ok(mut events) = dev.events().await else {
        return;
    };
    while let Some(DeviceEvent::PropertyChanged(prop)) = events.next().await {
        if let DeviceProperty::ManufacturerData(mfd) = prop {
            if let Some(ev) = emit_if_match(&mfd) {
                debug!(addr = %addr, seq = ?ev.copy_paste_seq, "BLE CopyPaste update");
                if tx.send(ev).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Burst-only BLE `0x0075` advertiser. Starts on local copy and automatically unregisters
/// after `duration` (default 10s) or immediately when `stop()` / `Drop` is called.
pub struct BleExtAdvBurst {
    _session: Session,
    _handle: AdvertisementHandle,
}

impl BleExtAdvBurst {
    pub async fn start(payload: Vec<u8>, duration: Duration) -> Result<Self, TransportError> {
        let session = Session::new()
            .await
            .map_err(|e| TransportError::Bluetooth(format!("BlueZ session failed: {e}")))?;
        let adapter = session
            .default_adapter()
            .await
            .map_err(|e| TransportError::Bluetooth(format!("default_adapter failed: {e}")))?;

        let mut manufacturer_data = BTreeMap::new();
        manufacturer_data.insert(SAMSUNG_COMPANY_ID, payload);

        let adv = Advertisement {
            advertisement_type: AdvType::Peripheral,
            manufacturer_data,
            duration: Some(duration),
            timeout: Some(duration),
            discoverable: Some(false),
            ..Default::default()
        };
        let handle = adapter
            .advertise(adv)
            .await
            .map_err(|e| TransportError::Bluetooth(format!("BLE advertise failed: {e}")))?;
        info!(secs = duration.as_secs(), "Started burst-only BLE 0x0075 advertisement");
        Ok(Self {
            _session: session,
            _handle: handle,
        })
    }

    pub fn stop(self) {
        drop(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::{build_command_adv_payload, build_ext_adv_payload, parse_ext_adv_payload, BleLtvEntry};
    use mcf_cloud::{generate_account_hash, ROTATION_INTERVAL_MS};

    #[test]
    fn matches_current_and_previous_account_hash_and_copy_paste_ltv() {
        let fp = "deadbeef0123456789abcdef";
        let now_ms = 1_750_000_000_000i64;
        let curr = generate_account_hash(fp, now_ms);
        let prev = generate_account_hash(fp, now_ms - ROTATION_INTERVAL_MS);

        let ltv = BleLtvEntry::new(0x02, vec![0x02, 7, 0x01, 0x00]);
        let raw_curr = build_ext_adv_payload(
            curr.fingerprint_checksum,
            &curr.ex_account_hash,
            false,
            std::slice::from_ref(&ltv),
        )
        .unwrap();
        let parsed_curr = parse_ext_adv_payload(&raw_curr).unwrap();
        assert!(matches_account_hash(fp, now_ms, &parsed_curr));
        assert_eq!(detect_copy_paste_ltv(&parsed_curr.ltv_payload), (true, Some(7)));

        let raw_prev =
            build_ext_adv_payload(prev.fingerprint_checksum, &prev.ex_account_hash, false, &[ltv])
                .unwrap();
        let parsed_prev = parse_ext_adv_payload(&raw_prev).unwrap();
        assert!(matches_account_hash(fp, now_ms, &parsed_prev));

        let wrong_fp = "000000000000000000000000";
        assert!(!matches_account_hash(wrong_fp, now_ms, &parsed_curr));
    }

    #[test]
    fn decodes_legacy_ble_copy_paste_and_mac_hint() {
        let fp = "81cf5bb77fa3c4f70123456789abcdef0123456789abcdef0123456789abcdef";
        let hash = [0xAB, 0x00, 0x53, 0xBB, 0xB5];
        let mac = [0x80, 0x07, 0x94, 0xDD, 0x58, 0x1C];
        let copy_ltv = BleLtvEntry::new(0x02, vec![0x02, 0xCF, 0x01, 0x02]);
        let wire = build_command_adv_payload(fp, &hash, &mac, 0x29, &[copy_ltv]).unwrap();

        let ev = decode_mcf_ble_payload(fp, Address::new([1, 2, 3, 4, 5, 6]), &wire)
            .expect("should decode matching account");
        assert!(ev.has_copy_paste_ltv);
        assert_eq!(ev.copy_paste_seq, Some(0xCF));
        assert_eq!(ev.bt_mac_hint, Some([0x58, 0x1C]));
    }
}
