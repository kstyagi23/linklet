use std::time::Duration;

use chrono::{DateTime, Utc};
use linklet_core::{
    DesiredState, EnrollmentResponse, RotationResponse, WorkerHeartbeat, WorkerScope,
    validate_desired_state, validate_id,
};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use reqwest::{Certificate, Client, Identity, Response, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::parse_x509_certificate;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::store::ProtectedStore;
use crate::{NodeError, Result};

const MAX_RESPONSE: usize = 4 * 1024 * 1024;
const IDENTITY_FILE: &str = "identity.json";
const ROTATION_FILE: &str = "rotation-pending.json";

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub worker_id: String,
    pub organization_id: String,
    pub worker_url: String,
    pub private_key_pem: String,
    pub certificate_pem: String,
    pub ca_certificate_pem: String,
}

impl Credentials {
    pub fn scope(&self) -> WorkerScope {
        WorkerScope {
            worker_id: self.worker_id.clone(),
            organization_id: self.organization_id.clone(),
        }
    }

    pub fn validate(&self) -> Result {
        validate_id(&self.worker_id)?;
        validate_id(&self.organization_id)?;
        validate_remote_url(&self.worker_url, false)?;
        validate_certificate(&self.private_key_pem, &self.certificate_pem, Utc::now())?;
        Certificate::from_pem(self.ca_certificate_pem.as_bytes())
            .map_err(|_| NodeError::InvalidCertificate)?;
        Ok(())
    }

    pub fn load(store: &ProtectedStore) -> Result<Self> {
        let credentials: Self = store
            .read_json(IDENTITY_FILE)?
            .ok_or(NodeError::InvalidConfiguration)?;
        credentials.validate()?;
        Ok(credentials)
    }

    pub fn expires_at(&self) -> Result<DateTime<Utc>> {
        let (_, pem) = parse_x509_pem(self.certificate_pem.as_bytes())
            .map_err(|_| NodeError::InvalidCertificate)?;
        let (_, certificate) =
            parse_x509_certificate(&pem.contents).map_err(|_| NodeError::InvalidCertificate)?;
        DateTime::from_timestamp(certificate.validity().not_after.timestamp(), 0)
            .ok_or(NodeError::InvalidCertificate)
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PendingIdentity {
    name: String,
    control_plane_url: String,
    private_key_pem: String,
    csr_pem: String,
    certificate_pem: Option<String>,
}

pub fn validate_remote_url(value: &str, insecure_loopback_dev: bool) -> Result<Url> {
    let url = Url::parse(value).map_err(|_| NodeError::InvalidConfiguration)?;
    if url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(NodeError::InvalidConfiguration);
    }
    if url.scheme() == "https" {
        return Ok(url);
    }
    let loopback = url
        .host_str()
        .and_then(|host| {
            host.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .ok()
        })
        .is_some_and(|ip| ip.is_loopback());
    if url.scheme() != "http" || !insecure_loopback_dev || !loopback {
        return Err(NodeError::InvalidConfiguration);
    }
    Ok(url)
}

fn csr(name: &str, control_plane_url: &str) -> Result<PendingIdentity> {
    if name.is_empty() || name.len() > 64 || !name.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        return Err(NodeError::InvalidConfiguration);
    }
    let key = KeyPair::generate().map_err(|_| NodeError::InvalidCertificate)?;
    let mut params =
        CertificateParams::new(Vec::<String>::new()).map_err(|_| NodeError::InvalidCertificate)?;
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, name);
    params.distinguished_name = distinguished_name;
    let request = params
        .serialize_request(&key)
        .map_err(|_| NodeError::InvalidCertificate)?;
    Ok(PendingIdentity {
        name: name.into(),
        control_plane_url: control_plane_url.into(),
        private_key_pem: key.serialize_pem(),
        csr_pem: request.pem().map_err(|_| NodeError::InvalidCertificate)?,
        certificate_pem: None,
    })
}

pub fn validate_certificate(key_pem: &str, certificate_pem: &str, now: DateTime<Utc>) -> Result {
    let key = KeyPair::from_pem(key_pem).map_err(|_| NodeError::InvalidCertificate)?;
    let (remaining, pem) =
        parse_x509_pem(certificate_pem.as_bytes()).map_err(|_| NodeError::InvalidCertificate)?;
    if !remaining.iter().all(u8::is_ascii_whitespace) || pem.label != "CERTIFICATE" {
        return Err(NodeError::InvalidCertificate);
    }
    let (_, certificate) =
        parse_x509_certificate(&pem.contents).map_err(|_| NodeError::InvalidCertificate)?;
    if certificate.public_key().raw != key.public_key_der()
        || certificate.validity().not_after.timestamp() <= now.timestamp()
        || certificate.validity().not_before.timestamp() > now.timestamp() + 5
        || certificate
            .basic_constraints()
            .map_err(|_| NodeError::InvalidCertificate)?
            .is_some_and(|constraints| constraints.value.ca)
        || !certificate
            .extended_key_usage()
            .map_err(|_| NodeError::InvalidCertificate)?
            .is_some_and(|usage| usage.value.client_auth)
    {
        return Err(NodeError::InvalidCertificate);
    }
    Ok(())
}

pub struct ControlClient {
    client: Client,
    base: Url,
}

impl ControlClient {
    pub fn new(credentials: &Credentials) -> Result<Self> {
        credentials.validate()?;
        let base = validate_remote_url(&credentials.worker_url, false)?;
        let identity_pem = Zeroizing::new(format!(
            "{}\n{}",
            credentials.certificate_pem, credentials.private_key_pem
        ));
        let identity = Identity::from_pem(identity_pem.as_bytes())
            .map_err(|_| NodeError::InvalidCertificate)?;
        let certificate = Certificate::from_pem(credentials.ca_certificate_pem.as_bytes())
            .map_err(|_| NodeError::InvalidCertificate)?;
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .retry(reqwest::retry::never())
            .tls_built_in_root_certs(false)
            .add_root_certificate(certificate)
            .identity(identity)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("linklet-node/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| NodeError::InvalidConfiguration)?;
        Ok(Self { client, base })
    }

    pub async fn heartbeat(&self, heartbeat: &WorkerHeartbeat) -> Result<DesiredState> {
        let response = self
            .client
            .post(
                self.base
                    .join("/worker/v1/heartbeat")
                    .map_err(|_| NodeError::InvalidConfiguration)?,
            )
            .json(heartbeat)
            .send()
            .await
            .map_err(|_| NodeError::Network)?;
        strict_response(response).await
    }

    pub async fn desired_state(&self) -> Result<DesiredState> {
        let response = self
            .client
            .get(
                self.base
                    .join("/worker/v1/desired-state")
                    .map_err(|_| NodeError::InvalidConfiguration)?,
            )
            .send()
            .await
            .map_err(|_| NodeError::Network)?;
        strict_response(response).await
    }

    async fn rotate(&self, csr_pem: &str) -> Result<RotationResponse> {
        #[derive(Serialize)]
        struct Request<'a> {
            csr_pem: &'a str,
        }
        let response = self
            .client
            .post(
                self.base
                    .join("/worker/v1/rotate")
                    .map_err(|_| NodeError::InvalidConfiguration)?,
            )
            .json(&Request { csr_pem })
            .send()
            .await
            .map_err(|_| NodeError::Network)?;
        strict_response(response).await
    }
}

pub async fn enroll(
    store: &ProtectedStore,
    control_plane_url: &str,
    name: &str,
    token: Zeroizing<String>,
    enrollment_ca_pem: Option<&[u8]>,
    insecure_loopback_dev: bool,
) -> Result<Credentials> {
    let url = validate_remote_url(control_plane_url, insecure_loopback_dev)?;
    if !(16..=512).contains(&token.len())
        || token
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || !byte.is_ascii())
    {
        return Err(NodeError::InvalidToken);
    }
    if store.read_private(IDENTITY_FILE)?.is_some() {
        return Err(NodeError::InvalidConfiguration);
    }
    let pending: PendingIdentity = match store.read_json("enrollment-pending.json")? {
        Some(pending) => pending,
        None => {
            let pending = csr(name, control_plane_url)?;
            store.write_json("enrollment-pending.json", &pending)?;
            pending
        }
    };
    if pending.name != name || pending.control_plane_url != control_plane_url {
        return Err(NodeError::InvalidConfiguration);
    }
    let mut builder = Client::builder()
        .https_only(url.scheme() == "https")
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15));
    if let Some(ca) = enrollment_ca_pem {
        builder = builder.tls_built_in_root_certs(false).add_root_certificate(
            Certificate::from_pem(ca).map_err(|_| NodeError::InvalidCertificate)?,
        );
    }
    let client = builder
        .build()
        .map_err(|_| NodeError::InvalidConfiguration)?;
    #[derive(Serialize)]
    struct EnrollmentRequest<'a> {
        registration_token: &'a str,
        name: &'a str,
        csr_pem: &'a str,
    }
    // Exactly one request. An ambiguous response never retries or logs the one-time token.
    let response = client
        .post(
            url.join("/api/v1/workers/enroll")
                .map_err(|_| NodeError::InvalidConfiguration)?,
        )
        .json(&EnrollmentRequest {
            registration_token: &token,
            name,
            csr_pem: &pending.csr_pem,
        })
        .send()
        .await
        .map_err(|_| NodeError::Network)?;
    let response: EnrollmentResponse = strict_response(response).await?;
    let credentials = Credentials {
        worker_id: response.worker_id,
        organization_id: response.organization_id,
        worker_url: response.worker_url,
        private_key_pem: pending.private_key_pem.clone(),
        certificate_pem: response.certificate_pem,
        ca_certificate_pem: response.ca_certificate_pem,
    };
    credentials.validate()?;
    // Atomically retain the signed identity even if the listener is temporarily unreachable.
    store.write_json(IDENTITY_FILE, &credentials)?;
    store.remove("enrollment-pending.json")?;
    Ok(credentials)
}

pub async fn rotate_credentials(store: &ProtectedStore, old: &Credentials) -> Result<Credentials> {
    let mut pending: PendingIdentity = match store.read_json(ROTATION_FILE)? {
        Some(pending) => pending,
        None => {
            let pending = csr("Linklet Node", &old.worker_url)?;
            store.write_json(ROTATION_FILE, &pending)?;
            pending
        }
    };
    if pending.control_plane_url != old.worker_url {
        return Err(NodeError::InvalidConfiguration);
    }
    if pending.certificate_pem.is_none() {
        let response = ControlClient::new(old)?.rotate(&pending.csr_pem).await?;
        validate_certificate(
            &pending.private_key_pem,
            &response.certificate_pem,
            Utc::now(),
        )?;
        pending.certificate_pem = Some(response.certificate_pem);
        // Persist the replacement before probing it: its first request revokes the old cert.
        store.write_json(ROTATION_FILE, &pending)?;
    }
    let replacement = Credentials {
        worker_id: old.worker_id.clone(),
        organization_id: old.organization_id.clone(),
        worker_url: old.worker_url.clone(),
        private_key_pem: pending.private_key_pem.clone(),
        certificate_pem: pending
            .certificate_pem
            .clone()
            .ok_or(NodeError::InvalidCertificate)?,
        ca_certificate_pem: old.ca_certificate_pem.clone(),
    };
    let snapshot = ControlClient::new(&replacement)?.desired_state().await?;
    validate_desired_state(&snapshot, &replacement.scope(), Utc::now())?;
    store.write_json(IDENTITY_FILE, &replacement)?;
    store.remove(ROTATION_FILE)?;
    Ok(replacement)
}

pub async fn strict_response<T: DeserializeOwned>(mut response: Response) -> Result<T> {
    if !response.status().is_success() {
        return Err(NodeError::RemoteRejected);
    }
    if response
        .content_length()
        .is_some_and(|size| size > MAX_RESPONSE as u64)
    {
        return Err(NodeError::InvalidResponse);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| NodeError::Network)? {
        if bytes.len() + chunk.len() > MAX_RESPONSE {
            return Err(NodeError::InvalidResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| NodeError::InvalidResponse)
}

pub fn backoff(attempt: u32, jitter_unit: f64) -> Duration {
    let base = 2_f64.powi(attempt.min(5) as i32);
    let jitter = 0.8 + jitter_unit.clamp(0.0, 1.0) * 0.4;
    Duration::from_secs_f64((base * jitter).clamp(1.0, 30.0))
}
