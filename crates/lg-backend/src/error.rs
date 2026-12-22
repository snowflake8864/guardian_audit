use lg_core::BackendKind;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BackendError {
    #[error("force=true requires a configured backend preference")]
    ForceRequiresPreference,
    #[error("configured backend {0:?} is unavailable")]
    ForcedBackendUnavailable(BackendKind),
    #[error("configured backend {0:?} failed to attach: {1}")]
    ForcedBackendAttachFailed(BackendKind, String),
    #[error("no available capture backend")]
    NoBackendAvailable,
}
