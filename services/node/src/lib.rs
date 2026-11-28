pub mod command;
pub mod firewall;
pub mod reconcile;
pub mod store;
pub mod transport;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("unsupported_platform: production Node networking requires Linux")]
    UnsupportedPlatform,
    #[error("protected_storage_unavailable")]
    ProtectedStorageUnavailable,
    #[error("invalid_configuration")]
    InvalidConfiguration,
    #[error("{0}")]
    Validation(#[from] linklet_core::ValidationError),
    #[error("protected_state_io_failed")]
    Storage,
    #[error("invalid_restart_state")]
    InvalidRestartState,
    #[error("unmanaged_network_object_collision")]
    OwnershipCollision,
    #[error("ipv4_forwarding_not_enabled")]
    ForwardingDisabled,
    #[error("network_tool_{reason}: {tool}")]
    Tool {
        tool: command::Tool,
        reason: command::ToolFailure,
    },
    #[error("reconciliation_deadline_exceeded")]
    Deadline,
    #[error("clock_changed_reauthorization_required")]
    ClockChanged,
    #[error("safe_rollback_failed")]
    Rollback,
    #[error("control_plane_request_failed")]
    Network,
    #[error("control_plane_rejected_request")]
    RemoteRejected,
    #[error("invalid_control_plane_response")]
    InvalidResponse,
    #[error("invalid_worker_certificate")]
    InvalidCertificate,
    #[error("enrollment_token_invalid")]
    InvalidToken,
}

pub type Result<T = ()> = std::result::Result<T, NodeError>;

impl NodeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::ProtectedStorageUnavailable => "protected_storage_unavailable",
            Self::InvalidConfiguration => "invalid_configuration",
            Self::Validation(error) => error.code,
            Self::Storage => "protected_state_io_failed",
            Self::InvalidRestartState => "invalid_restart_state",
            Self::OwnershipCollision => "ownership_collision",
            Self::ForwardingDisabled => "forwarding_disabled",
            Self::Tool { .. } => "network_tool_failed",
            Self::Deadline => "reconciliation_deadline_exceeded",
            Self::ClockChanged => "clock_changed_reauthorization_required",
            Self::Rollback => "rollback_failed",
            Self::Network => "control_plane_unavailable",
            Self::RemoteRejected => "control_plane_rejected",
            Self::InvalidResponse => "invalid_control_plane_response",
            Self::InvalidCertificate => "invalid_certificate",
            Self::InvalidToken => "invalid_token",
        }
    }
}

pub fn require_linux() -> Result {
    if cfg!(target_os = "linux") {
        Ok(())
    } else {
        Err(NodeError::UnsupportedPlatform)
    }
}
