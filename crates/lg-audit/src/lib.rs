//! Tamper-evident audit chain (hash chained JSON lines).

pub mod chain;
pub mod error;

pub use chain::{compute_hash, verify_chain, AuditChain, VerifyReport, GENESIS_HASH};
pub use error::AuditError;
