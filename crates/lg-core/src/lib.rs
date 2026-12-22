//! LeakGuard core domain model and extension traits.
//!
//! This crate is the stable contract shared by detection, policy, audit and the agent.
//! Keep it dependency-light and version all serializable structures.

pub mod audit;
pub mod backend;
pub mod classifier;
pub mod detection;
pub mod error;
pub mod event;
pub mod ids;
pub mod policy;
pub mod traits;
pub mod verdict;

/// Wire/audit schema version. Bump on breaking changes.
pub const SCHEMA_VERSION: u16 = 1;

pub use audit::{AuditFinding, AuditRecord};
pub use backend::{BackendKind, Capability, CaptureBackend, Hook};
pub use classifier::{
    is_egress_event, ClassifierGate, ClassifierTrigger, ContentClassifier, ModelInfo,
};
pub use detection::{
    CatalogEntry, Detection, DetectionMode, Evidence, Family, RiskAssessment, SensitivityLabel,
};
pub use error::{CoreError, CoreResult};
pub use event::{Channel, ContentRef, Context, Event, Object, Operation, Subject};
pub use ids::{ClassificationId, EventId, Hash, HostId, PolicyId, RequestId, RuleId};
pub use policy::{
    Action, Basis, Decision, EnforcementMode, GrayConfig, MatchRule, Policy, ResponseConfig,
    ResponseLevel,
};
pub use traits::{
    ActionOutcome, Analyzer, AuditSink, Collector, ExtractedContent, Extractor, PolicyEngine,
    Responder,
};
pub use verdict::{Verdict, VerdictDecision};
