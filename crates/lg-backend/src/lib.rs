//! Capture backend selection, capability probing and fallback management.
//!
//! Priority is fixed: BPF -> driver -> user-space. Per-channel routing is
//! supported: a channel can use a different available backend than the primary.

pub mod audit_only;
pub mod error;
pub mod manager;

#[cfg(feature = "legacy")]
pub mod legacy;

pub use audit_only::AuditOnlyBackend;
pub use error::BackendError;
pub use manager::{BackendManager, BackendSelection, ALL_CHANNELS};
