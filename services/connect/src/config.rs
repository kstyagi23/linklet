use std::{net::IpAddr, path::PathBuf, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use url::Url;

use crate::{ConnectError, Result};

pub const IPC_ADDRESS: &str = "127.0.0.1:43129";
pub const IPC_BODY_LIMIT: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Linux,
    Macos,
}

impl Platform {
    pub fn current() -> Result<Self> {
        match std::env::consts::OS {
            "windows" => Ok(Self::Windows),
            "linux" => Ok(Self::Linux),
            "macos" => Ok(Self::Macos),
            _ => Err(ConnectError::new("unsupported_plan")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Macos => "macos",
        }
    }

    pub fn interface(self) -> &'static str {
        match self {
            Self::Windows => "LinkletConnect",
            Self::Linux => "llconnect",
            Self::Macos => "utun",
        }
    }
}

pub fn default_token_path() -> Result<PathBuf> {
    default_token_path_for(Platform::current()?, |key| {
        std::env::var_os(key).map(PathBuf::from)
    })
}

pub fn default_token_path_for(
    platform: Platform,
    env: impl Fn(&str) -> Option<PathBuf>,
) -> Result<PathBuf> {
    let path = match platform {
        Platform::Windows => {
            env("LOCALAPPDATA").map(|p| p.join("Linklet").join("Connect").join("ipc.token"))
        }
        Platform::Linux => env("XDG_STATE_HOME")
            .filter(|p| p.is_absolute())
            .map(|p| p.join("linklet").join("connect").join("ipc.token"))
            .or_else(|| env("HOME").map(|p| p.join(".local/state/linklet/connect/ipc.token"))),
        Platform::Macos => {
            env("HOME").map(|p| p.join("Library/Application Support/Linklet/Connect/ipc.token"))
        }
    };
    path.filter(|p| p.is_absolute())
        .ok_or_else(|| ConnectError::new("configuration_invalid"))
}

#[derive(Clone, Debug)]
pub struct BackendConfig {
    pub server_url: Url,
    pub trusted_ca: Option<PathBuf>,
    pub insecure_loopback: bool,
    pub signing_public_key: String,
    pub signing_key_id: String,
}

impl BackendConfig {
    pub fn validate(&self, simulation: bool) -> Result<()> {
        let url = &self.server_url;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(url.path(), "" | "/")
            || url.host_str().is_none()
            || self.signing_key_id.is_empty()
            || self.signing_key_id.len() > 128
            || !self
                .signing_key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || STANDARD
                .decode(&self.signing_public_key)
                .map_or(true, |key| key.len() != 32)
        {
            return Err(ConnectError::new("configuration_invalid"));
        }
        if url.scheme() == "https" {
            if self.insecure_loopback {
                return Err(ConnectError::new("configuration_invalid"));
            }
            return Ok(());
        }
        let literal_loopback = url
            .host_str()
            .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback());
        if !simulation || !self.insecure_loopback || url.scheme() != "http" || !literal_loopback {
            return Err(ConnectError::new("configuration_invalid"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct ServiceConfig {
    pub backend: BackendConfig,
    pub platform: Platform,
    pub simulation: bool,
    pub provisioning_timeout: Duration,
    pub poll_interval: Duration,
    pub monitor_interval: Duration,
    pub renewal_margin: Duration,
}

impl ServiceConfig {
    pub fn validate(&self) -> Result<()> {
        self.backend.validate(self.simulation)?;
        if self.provisioning_timeout.is_zero()
            || self.provisioning_timeout > Duration::from_secs(60)
            || self.poll_interval.is_zero()
            || self.monitor_interval.is_zero()
            || self.monitor_interval > Duration::from_secs(2)
            || self.renewal_margin > Duration::from_secs(30)
        {
            return Err(ConnectError::new("configuration_invalid"));
        }
        Ok(())
    }
}
