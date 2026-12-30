use crate::TransportError;
use sha2::{Digest, Sha256};

pub const SAMSUNG_COMPANY_ID: u16 = 0x0075;
pub const SEC_BLE_VER: u8 = 0x02;
pub const SERVICE_ID_MCF: u8 = 0x18;
pub const DEVICE_TYPE_PC: u8 = 0x05;
pub const FRAME_VERSION_6: u8 = 0x06;
pub const FRAME_VER_DEV_TYPE_PC: u8 = (FRAME_VERSION_6 << 4) | DEVICE_TYPE_PC; // 0x65
pub const PACKET_INFO_FAMILY_BIT: u8 = 0x40;
pub const CONTINUITY_MSG_SPP_UUID: &str = "3A622E58-C035-4A26-928C-5601DDE7C657";

/// Single BLE LTV entry: 1-byte header `(len << 4) | (data_type & 0x0F)` + `value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleLtvEntry {
    pub data_type: u8,
    pub value: Vec<u8>,
}

impl BleLtvEntry {
    pub fn new(data_type: u8, value: Vec<u8>) -> Self {
        Self { data_type, value }
    }

    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        if self.value.len() > 0x0F {
            return Err(TransportError::Protocol(format!(
                "BLE LTV value too long: {} > 15",
                self.value.len()
            )));
        }
        let header = ((self.value.len() as u8) << 4) | (self.data_type & 0x0F);
        let mut out = Vec::with_capacity(1 + self.value.len());
        out.push(header);
        out.extend_from_slice(&self.value);
        Ok(out)
    }
}

/// Builds Samsung MCF Extended Adv manufacturer payload (after Company ID `0x0075`)
/// matching `BlePacketMaker::BuildExBasePayload`:
/// `[0x02, 0x18, fpChecksum, pktInfo, 0x65, exAccountHash[8], (0x21, 0x10, ltvSize, ltvs...)?]`.
pub fn build_ext_adv_payload(
    fp_checksum: u8,
    ex_account_hash: &[u8; 8],
    is_family: bool,
    ltv_entries: &[BleLtvEntry],
) -> Result<Vec<u8>, TransportError> {
    let mut ltv_bytes = Vec::new();
    for entry in ltv_entries {
        ltv_bytes.extend_from_slice(&entry.encode()?);
    }

    let pkt_info = if is_family || ltv_bytes.is_empty() {
        PACKET_INFO_FAMILY_BIT
    } else {
        0x00
    };

    let mut out = Vec::with_capacity(16 + ltv_bytes.len());
    out.push(SEC_BLE_VER);
    out.push(SERVICE_ID_MCF);
    out.push(fp_checksum);
    out.push(pkt_info);
    out.push(FRAME_VER_DEV_TYPE_PC);
    out.extend_from_slice(ex_account_hash);

    if !ltv_bytes.is_empty() {
        out.push(0x21); // EX_ADV_DATA_INDEX_INFO_LEN_TYPE
        out.push(0x10); // EX_ADV_DATA_INDEX_INFO_ACCOUNT_LTV_START_INDEX
        out.push(ltv_bytes.len() as u8);
        out.extend_from_slice(&ltv_bytes);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedExtAdv {
    pub fp_checksum: u8,
    pub packet_info: u8,
    pub frame_version: u8,
    pub device_type: u8,
    pub account_hash: [u8; 8],
    pub ltv_payload: Vec<u8>,
}

pub fn parse_ext_adv_payload(data: &[u8]) -> Result<ParsedExtAdv, TransportError> {
    if data.len() < 13 || data[0] != SEC_BLE_VER || data[1] != SERVICE_ID_MCF {
        return Err(TransportError::Protocol("not a valid Samsung MCF ExtAdv payload".into()));
    }
    let mut account_hash = [0u8; 8];
    account_hash.copy_from_slice(&data[5..13]);
    let ltv_payload = if data.len() >= 16 && data[13] == 0x21 {
        let len = data[15] as usize;
        data.get(16..16 + len).unwrap_or(&[]).to_vec()
    } else {
        Vec::new()
    };
    Ok(ParsedExtAdv {
        fp_checksum: data[2],
        packet_info: data[3],
        frame_version: (data[4] & 0xF0) >> 4,
        device_type: data[4] & 0x0F,
        account_hash,
        ltv_payload,
    })
}

/// Decodes a sequence of Samsung BLE LTV records (`(len << 4) | (type & 0x0F)` + `value`).
pub fn parse_ltv_entries(mut data: &[u8]) -> Vec<BleLtvEntry> {
    let mut entries = Vec::new();
    while let Some((&header, rest)) = data.split_first() {
        let len = ((header & 0xF0) >> 4) as usize;
        let data_type = header & 0x0F;
        if rest.len() < len {
            break;
        }
        entries.push(BleLtvEntry {
            data_type,
            value: rest[..len].to_vec(),
        });
        data = &rest[len..];
    }
    entries
}

/// Computes the 32-byte `BaseAccountHelper.mEncodeTable` = `SHA-256(hex_decode(user_fingerprint))`.
/// Falls back to `SHA-256(user_fingerprint.as_bytes())` if `user_fingerprint` is not valid hex.
pub fn derive_encode_table(user_fingerprint: &str) -> [u8; 32] {
    let raw = hex::decode(user_fingerprint).unwrap_or_else(|_| user_fingerprint.as_bytes().to_vec());
    let digest = Sha256::digest(&raw);
    let mut table = [0u8; 32];
    table.copy_from_slice(&digest);
    table
}

/// Exact Samsung `BaseAccountHelper.AccountEncodeDecode` symmetric XOR cipher verified against
/// live Galaxy S24 Ultra packets and `WindowsMCFCore.exe` CIL:
/// `key_idx = XOR(data[hash_offset..hash_offset+hash_len]) % 32`,
/// `for i in start_offset..data.len() { data[i] ^= table[(key_idx + i) % 32]; }`.
pub fn account_encode_decode(
    table: &[u8; 32],
    data: &mut [u8],
    hash_offset: usize,
    hash_len: usize,
    start_offset: usize,
) {
    if data.len() < hash_offset + hash_len || data.len() <= start_offset {
        return;
    }
    let xor_sum = data[hash_offset..hash_offset + hash_len]
        .iter()
        .fold(0u8, |acc, &b| acc ^ b);
    let key_idx = (xor_sum as usize) % table.len();
    for (i, byte) in data.iter_mut().enumerate().skip(start_offset) {
        *byte ^= table[(key_idx + i) % table.len()];
    }
}

/// Builds an encoded `CommandPacket.adv_payload` (`02 18 65 A1 <5B account_hash> <XOR-encoded LTVs>`)
/// matching live Galaxy S24 Ultra / Tab S10+ `ContinuityBleAdv` packets.
pub fn build_command_adv_payload(
    user_fingerprint: &str,
    legacy_account_hash: &[u8; 5],
    local_bt_mac: &[u8; 6],
    pkt_seq: u8,
    ltv_entries: &[BleLtvEntry],
) -> Result<Vec<u8>, TransportError> {
    let mut buf = Vec::with_capacity(32);
    buf.push(SEC_BLE_VER);
    buf.push(SERVICE_ID_MCF);
    buf.push(FRAME_VER_DEV_TYPE_PC);
    // BaseContextData (HasAccountId=true, no BSSIDHash): len=10 (0xA), type=1 -> 0xA1
    buf.push(0xA1);
    buf.extend_from_slice(legacy_account_hash);
    // BaseContext fields (5 bytes, XOR-encoded starting at offset 9):
    // CoC_Channel (0x0080), DeviceState (0x0A = screen on), NetworkState (0x0F), Feature (0x13 = Continuity)
    buf.extend_from_slice(&[0x00, 0x80, 0x0A, 0x0F, 0x13]);
    for entry in ltv_entries {
        buf.extend_from_slice(&entry.encode()?);
    }
    // Device trailer LTV: len=3, type=4 (0x34), [pkt_seq, bt_mac[4], bt_mac[5]]
    buf.extend_from_slice(&[0x34, pkt_seq, local_bt_mac[4], local_bt_mac[5]]);

    let table = derive_encode_table(user_fingerprint);
    account_encode_decode(&table, &mut buf, 4, 5, 9);
    Ok(buf)
}

/// Decodes an incoming `CommandPacket.adv_payload` (`02 18 <verDev> <A1|B1> <5B hash> <XOR-encoded...>`)
/// and returns its parsed LTV entries (excluding the leading `BaseContextData`).
pub fn decode_command_adv_ltvs(
    user_fingerprint: &str,
    raw: &[u8],
) -> Result<Vec<BleLtvEntry>, TransportError> {
    if raw.len() < 14 || raw[0] != SEC_BLE_VER || raw[1] != SERVICE_ID_MCF {
        return Err(TransportError::Protocol("not a valid CommandPacket adv_payload".into()));
    }
    let base_lt = raw[3];
    if (base_lt & 0x0F) != 0x01 {
        return Err(TransportError::Protocol("adv_payload missing BaseContextData (type=1)".into()));
    }
    let base_len = ((base_lt & 0xF0) >> 4) as usize;
    let ltv_start = 4 + base_len;
    if raw.len() < ltv_start {
        return Err(TransportError::Protocol("adv_payload shorter than BaseContextData".into()));
    }
    let mut decoded = raw.to_vec();
    let table = derive_encode_table(user_fingerprint);
    account_encode_decode(&table, &mut decoded, 4, 5, 9);
    // Validate decrypted BaseContextData starts with sane CoC/state bytes (e.g., 0x0080 or 0x0000)
    // to reject random third-party Samsung devices on different accounts.
    if decoded.len() < 11 || (decoded[9] != 0x00 && decoded[9] != 0x01) {
        return Err(TransportError::Protocol("adv_payload XOR decode did not match account".into()));
    }
    Ok(parse_ltv_entries(&decoded[ltv_start..]))
}

/// Decodes an incoming Extended BLE `0x0075` advertisement
/// (`02 18 <fp> <pktInfo> <verDev> <8B hash> 21 10 <len> <XOR-encoded LTVs>`)
/// and returns its parsed LTV entries.
pub fn decode_ext_adv_ltvs(
    user_fingerprint: &str,
    raw: &[u8],
) -> Result<Vec<BleLtvEntry>, TransportError> {
    if raw.len() < 18 || raw[0] != SEC_BLE_VER || raw[1] != SERVICE_ID_MCF || raw[13] != 0x21 {
        return Err(TransportError::Protocol("not a valid Samsung MCF ExtAdv payload".into()));
    }
    let ltv_len = raw[15] as usize;
    if raw.len() < 16 + ltv_len {
        return Err(TransportError::Protocol("ExtAdv shorter than declared LTV length".into()));
    }
    let mut decoded = raw[..16 + ltv_len].to_vec();
    let table = derive_encode_table(user_fingerprint);
    account_encode_decode(&table, &mut decoded, 5, 8, 16);
    let entries = parse_ltv_entries(&decoded[16..]);
    // Must start with BaseContextData (type=1) to prove XOR table matched our account
    if entries.first().map(|e| e.data_type) != Some(0x01) {
        return Err(TransportError::Protocol("ExtAdv XOR decode did not match account".into()));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_adv_payload_roundtrip_with_xor_table() {
        let fp = "81cf5bb77fa3c4f70123456789abcdef0123456789abcdef0123456789abcdef";
        let hash = [0xA7, 0x31, 0x52, 0xBB, 0xB5];
        let mac = [0x64, 0x57, 0xBA, 0x53, 0x4A, 0x2A];
        let copy_ltv = BleLtvEntry::new(0x02, vec![0x02, 0x07, 0x01, 0x02]);

        let wire = build_command_adv_payload(
            fp,
            &hash,
            &mac,
            1,
            std::slice::from_ref(&copy_ltv),
        )
        .unwrap();
        assert_eq!(&wire[0..4], &[0x02, 0x18, 0x65, 0xA1]);
        assert_eq!(&wire[4..9], &hash);

        let decoded = decode_command_adv_ltvs(fp, &wire).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], copy_ltv);
        assert_eq!(decoded[1], BleLtvEntry::new(0x04, vec![0x01, 0x4A, 0x2A]));
    }
}
