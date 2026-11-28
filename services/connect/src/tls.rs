use std::{
    io::BufReader,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;

use crate::{ConnectError, Result, model::SecretString, store::ProtectedStore};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsIdentity {
    certificate_pem: String,
    private_key_pem: SecretString,
}

pub fn initialize(store: &ProtectedStore) -> Result<Arc<ServerConfig>> {
    let identity = match store.load::<TlsIdentity>("ipc-tls.json")? {
        Some(identity) => identity,
        None => {
            let key = KeyPair::generate().map_err(|_| ConnectError::new("storage_failed"))?;
            let mut params = CertificateParams::new(Vec::<String>::new())
                .map_err(|_| ConnectError::new("storage_failed"))?;
            params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
            params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(3650);
            let certificate = params
                .self_signed(&key)
                .map_err(|_| ConnectError::new("storage_failed"))?;
            let identity = TlsIdentity {
                certificate_pem: certificate.pem(),
                private_key_pem: SecretString::new(key.serialize_pem()),
            };
            store.save("ipc-tls.json", &identity)?;
            identity
        }
    };
    let certificates =
        rustls_pemfile::certs(&mut BufReader::new(identity.certificate_pem.as_bytes()))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|_| ConnectError::new("storage_failed"))?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        identity.private_key_pem.expose().as_bytes(),
    ))
    .map_err(|_| ConnectError::new("storage_failed"))?
    .ok_or_else(|| ConnectError::new("storage_failed"))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| ConnectError::new("storage_failed"))?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|_| ConnectError::new("storage_failed"))?;
    store.publish_ipc_certificate(identity.certificate_pem.as_bytes())?;
    Ok(Arc::new(config))
}

pub async fn serve(
    listener: TcpListener,
    router: Router,
    config: Arc<ServerConfig>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    if !listener
        .local_addr()
        .map_err(|_| ConnectError::new("configuration_invalid"))?
        .ip()
        .is_loopback()
    {
        return Err(ConnectError::new("configuration_invalid"));
    }
    let acceptor = TlsAcceptor::from(config);
    let permits = Arc::new(Semaphore::new(64));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { break; }
            }
            accepted = listener.accept() => {
                let (stream, address) = accepted.map_err(|_| ConnectError::new("backend_unavailable"))?;
                if !address.ip().is_loopback() { continue; }
                let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                let acceptor = acceptor.clone(); let router = router.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(stream)).await else { return; };
                    let service = TowerToHyperService::new(router);
                    let _ = http1::Builder::new().timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5)).keep_alive(false)
                        .serve_connection(TokioIo::new(tls), service).await;
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
