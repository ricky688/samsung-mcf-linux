use sha2::{Digest, Sha256};

/// Rotation period from `BaseAccountHelper.INTERVAL = 0x2932E00` (12 hours in ms).
pub const ROTATION_INTERVAL_MS: i64 = 0x0293_2E00;

/// 64-bit Bloom filter matching `BaseAccountHelper::mBloomFilter` for 8-byte ExtAdv `AccountHash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountHashBloom {
    pub rotation_slot: i64,
    pub ex_account_hash: [u8; 8],
    pub legacy_account_hash: [u8; 5],
    pub fingerprint_checksum: u8,
}

/// Computes the 12-hour rotating 8-byte Extended Adv `AccountHash`, 5-byte
/// legacy `AccountHash`, and 1-byte `FingerprintChecksum` from `user_fingerprint`.
pub fn generate_account_hash(user_fingerprint: &str, epoch_ms: i64) -> AccountHashBloom {
    let rotation_slot = epoch_ms.div_euclid(ROTATION_INTERVAL_MS);

    let fp_digest = Sha256::digest(user_fingerprint.as_bytes());
    let fingerprint_checksum = fp_digest[0];

    let mut bits = [0u8; 8];
    // Insert 4 salted SHA-256 bit positions into the 64-bit Bloom filter
    for round in 0u8..4 {
        let mut hasher = Sha256::new();
        hasher.update(user_fingerprint.as_bytes());
        hasher.update(rotation_slot.to_be_bytes());
        hasher.update([round]);
        let digest = hasher.finalize();
        let bit_idx = (digest[0] as usize) & 0x3F;
        bits[bit_idx / 8] |= 1u8 << (bit_idx % 8);
    }

    let mut legacy = [0u8; 5];
    legacy.copy_from_slice(&bits[..5]);

    AccountHashBloom {
        rotation_slot,
        ex_account_hash: bits,
        legacy_account_hash: legacy,
        fingerprint_checksum,
    }
}

/// Returns `(current, previous)` rotation hashes to handle 12h boundary skew.
pub fn generate_current_and_previous(
    user_fingerprint: &str,
    epoch_ms: i64,
) -> (AccountHashBloom, AccountHashBloom) {
    let cur = generate_account_hash(user_fingerprint, epoch_ms);
    let prev = generate_account_hash(user_fingerprint, epoch_ms - ROTATION_INTERVAL_MS);
    (cur, prev)
}
