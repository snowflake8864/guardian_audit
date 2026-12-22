//! LeakGuard endpoint agent (P0/P1 user-space pipeline).
//!
//! The library is intentionally decoupled from the legacy OSEC/MagicArmor agent so
//! it can be tested standalone and then wired into the existing main crate.

pub mod config;
pub mod extract;
pub mod pipeline;
pub mod responder;
pub mod scan;

pub use config::{
    AgentConfig, AgentSection, AuditSection, ClassifierSection, DetectSection, PolicySection,
    RunMode,
};
pub use pipeline::{Pipeline, ProcessOutcome};
