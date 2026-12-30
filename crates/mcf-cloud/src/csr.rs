use base64::Engine as _;
use pkcs8::EncodePrivateKey;
use pkcs8::EncodePublicKey;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::RsaPrivateKey;
use sha2::Sha256;

use crate::CloudError;

pub const RSA_KEY_BITS: usize = 2048;

#[derive(Debug, Clone)]
pub struct GeneratedPki {
    pub private_key_pem: String,
    pub csr_pem: String,
    /// Stripped Base64 CSR body matching `CertificateHelper::truncateHeaderFooter`.
    pub csr_base64: String,
}

/// Generates a pure-software RSA-2048 keypair and RFC 2986 PKCS#10 SHA256withRSA CSR
/// (`C=KR, O=Samsung Electronics, OU=CSP, CN=<device_id>`) matching
/// `MCFCommons.Cert.CertificateGenerator::GeneratePki`.
pub fn generate_pki(device_id: &str) -> Result<GeneratedPki, CloudError> {
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, RSA_KEY_BITS)
        .map_err(|e| CloudError::Crypto(e.to_string()))?;
    let pub_spki_der = priv_key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| CloudError::Crypto(e.to_string()))?;

    let priv_pem = priv_key
        .to_pkcs8_pem(pkcs8::LineEnding::LF)
        .map_err(|e| CloudError::Crypto(e.to_string()))?
        .to_string();

    let cri = build_certification_request_info(device_id, pub_spki_der.as_bytes());
    let signing_key = SigningKey::<Sha256>::new(priv_key);
    let sig = signing_key.sign_with_rng(&mut rng, &cri).to_bytes();

    // sha256WithRSAEncryption OID 1.2.840.113549.1.1.11 + NULL
    let sig_alg = der_seq(&[
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
        &[0x05, 0x00],
    ]);
    let sig_bits = der_bit_string(&sig);
    let csr_der = der_seq(&[&cri, &sig_alg, &sig_bits]);

    let csr_base64 = base64::engine::general_purpose::STANDARD.encode(&csr_der);
    let csr_pem = format!(
        "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
        csr_base64
    );

    Ok(GeneratedPki {
        private_key_pem: priv_pem,
        csr_pem,
        csr_base64,
    })
}

fn build_certification_request_info(cn: &str, spki_der: &[u8]) -> Vec<u8> {
    let version = [0x02, 0x01, 0x00]; // INTEGER 0
    let subject = der_seq(&[
        &der_rdn(&[0x55, 0x04, 0x06], 0x13, b"KR"),                  // C
        &der_rdn(&[0x55, 0x04, 0x0A], 0x0C, b"Samsung Electronics"), // O
        &der_rdn(&[0x55, 0x04, 0x0B], 0x0C, b"CSP"),                 // OU
        &der_rdn(&[0x55, 0x04, 0x03], 0x0C, cn.as_bytes()),          // CN
    ]);
    let attrs = [0xA0, 0x00]; // empty [0] IMPLICIT Attributes
    der_seq(&[&version, &subject, spki_der, &attrs])
}

fn der_rdn(oid: &[u8], val_tag: u8, val: &[u8]) -> Vec<u8> {
    let oid_tlv = der_tlv(0x06, oid);
    let val_tlv = der_tlv(val_tag, val);
    let seq = der_seq(&[&oid_tlv, &val_tlv]);
    der_tlv(0x31, &seq)
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 5);
    out.push(tag);
    let len = val.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(val);
    out
}
