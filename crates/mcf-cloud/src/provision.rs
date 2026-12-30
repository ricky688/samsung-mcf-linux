use crate::{
    generate_pki, CloudError, CloudKeyBundle, GenCertDeviceInfo, GenerateCertRequest, GeneratedPki,
    RegisterDeviceRequest, SamsungAccountCredentials, SamsungCloudClient,
};

#[derive(Debug, Clone)]
pub struct ProvisionedBundle {
    pub bundle: CloudKeyBundle,
    pub pki: GeneratedPki,
}

/// Executes the `SCACloudService` provisioning sequence against `play.samsungcloud.com`:
/// 1. Generate pure-software RSA-2048 keypair + PKCS#10 CSR (`CertificateGenerator::GeneratePki`).
/// 2. `POST /identity/v2/user/register` (`SCServiceRegistration`).
/// 3. `POST /certificate/v2/certificates?kcid=KC01` (`SCGenerateCert`) with CSR & `btAddress`.
/// 4. If `userAesKeys` is empty in the generate response, `GET /certificate/v2/certificates?kcid=KC01` (`SCRetrieveCert`).
pub async fn provision_device_bundle(
    client: &SamsungCloudClient,
    creds: &SamsungAccountCredentials,
    bt_mac: &str,
    device_name: &str,
) -> Result<ProvisionedBundle, CloudError> {
    let mut active_creds = creds.clone();
    let pki = generate_pki(&active_creds.device_id)?;

    let reg_req = RegisterDeviceRequest::for_linux_pc(device_name);
    let reg_resp = client.register_device(&active_creds, &reg_req).await?;
    if let Some(sc_token) = reg_resp.cloud_access_token() {
        active_creds.access_token = sc_token.to_string();
    }
    if let Some(dvc_id) = reg_resp.dvc_id.filter(|s| !s.is_empty()) {
        active_creds.device_id = dvc_id;
    }

    let cert_req = GenerateCertRequest {
        csr: pki.csr_base64.clone(),
        device: GenCertDeviceInfo::for_linux_pc(device_name, bt_mac),
    };
    let mut bundle = client.generate_certificate(&active_creds, &cert_req).await?;
    if bundle.user_aes_keys.is_empty() {
        bundle = client.retrieve_certificate(&active_creds, None).await?;
    }
    bundle.this_device_bt_mac = Some(bt_mac.to_uppercase());

    Ok(ProvisionedBundle { bundle, pki })
}
