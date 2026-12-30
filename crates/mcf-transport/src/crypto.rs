use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::TransportError;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Standard X.509 SPKI DER prefix for NIST P-256 (`prime256v1`) uncompressed public key (27 bytes + 64B X||Y = 91B).
pub const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// 28-byte Android SPKI prefix from `WindowsMCFCore.exe` `EcdhHelper::_androidPrefix` (`I_0022EE70`).
pub const ANDROID_SPKI_PREFIX: [u8; 28] = [
    0x30, 0x5A, 0x30, 0x14, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x09, 0x2B,
    0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// AES-256-GCM (12-byte IV, 16-byte tag appended, no AAD) matching `MCFCommons.Crypto.CryptoManager::Encrypt`.
pub fn aes256_gcm_encrypt(
    key: &[u8; 32],
    iv: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| TransportError::Crypto(e.to_string()))?;
    cipher
        .encrypt(Nonce::from_slice(iv), plaintext)
        .map_err(|e| TransportError::Crypto(e.to_string()))
}

/// AES-256-GCM decryption matching `MCFCommons.Crypto.CryptoManager::Decrypt`.
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    iv: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| TransportError::Crypto(e.to_string()))?;
    cipher
        .decrypt(Nonce::from_slice(iv), ciphertext)
        .map_err(|e| TransportError::Crypto(e.to_string()))
}

/// AES-256-CBC + PKCS7 with 16-byte random IV prepended (`[16B IV] || ciphertext`),
/// matching `Cryptography::EncryptionByte` for post-auth `CommandPacket.Payload` & `Chunk.Content`.
pub fn aes256_cbc_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut iv);
    Ok(aes256_cbc_encrypt_with_iv(key, &iv, plaintext))
}

pub fn aes256_cbc_encrypt_with_iv(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let ct = Aes256CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    out
}

/// AES-256-CBC + PKCS7 decryption expecting `[16B IV] || ciphertext`.
pub fn aes256_cbc_decrypt(key: &[u8; 32], iv_and_ct: &[u8]) -> Result<Vec<u8>, TransportError> {
    if iv_and_ct.len() < 32 {
        return Err(TransportError::Crypto("AES-CBC payload shorter than 32 bytes".into()));
    }
    let (iv, ct) = iv_and_ct.split_at(16);
    Aes256CbcDec::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|e| TransportError::Crypto(format!("AES-CBC decrypt failed: {e}")))
}

/// Ephemeral NIST P-256 (`prime256v1`) ECDH keypair matching `EcdhHelper`.
pub struct EcdhKeyPair {
    secret: EphemeralSecret,
    pub_raw_xy: [u8; 64],
}

impl EcdhKeyPair {
    pub fn generate() -> Self {
        let secret = EphemeralSecret::random(&mut rand::thread_rng());
        let pubkey = PublicKey::from(&secret);
        let uncompressed = pubkey.to_encoded_point(false);
        let mut pub_raw_xy = [0u8; 64];
        pub_raw_xy.copy_from_slice(&uncompressed.as_bytes()[1..65]);
        Self { secret, pub_raw_xy }
    }

    /// Returns 91-byte standard `prime256v1` SubjectPublicKeyInfo DER (Windows `EcdhHelper::GetPubKey`).
    pub fn public_key_spki(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(P256_SPKI_PREFIX.len() + 64);
        out.extend_from_slice(&P256_SPKI_PREFIX);
        out.extend_from_slice(&self.pub_raw_xy);
        out
    }

    /// Returns 92-byte Android-prefixed SPKI bytes (`ANDROID_SPKI_PREFIX || X || Y`).
    pub fn public_key_android_spki(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ANDROID_SPKI_PREFIX.len() + 64);
        out.extend_from_slice(&ANDROID_SPKI_PREFIX);
        out.extend_from_slice(&self.pub_raw_xy);
        out
    }

    /// Parses remote public key (91B P-256 SPKI, 92B Android SPKI, 65B SEC1 `0x04||X||Y`, or 64B raw `X||Y`)
    /// and computes the 32-byte raw ECDH shared secret (`EcdhHelper::GetSecret`).
    pub fn derive_shared_secret(&self, remote_pub: &[u8]) -> Result<[u8; 32], TransportError> {
        let raw_xy: &[u8] = if remote_pub.len() == 91 && remote_pub.starts_with(&P256_SPKI_PREFIX) {
            &remote_pub[27..]
        } else if remote_pub.len() == 92 && remote_pub.starts_with(&ANDROID_SPKI_PREFIX) {
            &remote_pub[28..]
        } else if remote_pub.len() == 65 && remote_pub[0] == 0x04 {
            &remote_pub[1..]
        } else if remote_pub.len() == 64 {
            remote_pub
        } else {
            return Err(TransportError::Crypto(format!(
                "unsupported remote ECDH pubkey length: {}",
                remote_pub.len()
            )));
        };

        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..].copy_from_slice(raw_xy);
        let point = EncodedPoint::from_bytes(sec1)
            .map_err(|e| TransportError::Crypto(format!("invalid EC point: {e}")))?;
        let remote_key = Option::<PublicKey>::from(PublicKey::from_encoded_point(&point))
            .ok_or_else(|| TransportError::Crypto("remote EC point not on P-256".into()))?;

        let shared = self.secret.diffie_hellman(&remote_key);
        let mut out = [0u8; 32];
        out.copy_from_slice(shared.raw_secret_bytes());
        Ok(out)
    }
}

/// First 6 bytes of `SHA-256(nonce)`, matching `AuthHandler::GetRemoteNonceHash`.
pub fn nonce_hash_6(nonce: &[u8]) -> [u8; 6] {
    let digest = Sha256::digest(nonce);
    let mut out = [0u8; 6];
    out.copy_from_slice(&digest[..6]);
    out
}

/// Per-app 32-byte session key derivation matching `SessionKeyGenerator::GetAppWiseSessionKey`:
/// `SHA-256([secret[0] + app_id, secret[1..32]])`.
pub fn derive_app_session_key(secret_key: &[u8; 32], app_id: i32) -> [u8; 32] {
    let mut buf = *secret_key;
    buf[0] = buf[0].wrapping_add(app_id as u8);
    let digest = Sha256::digest(buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
