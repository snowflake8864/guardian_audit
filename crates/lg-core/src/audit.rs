use crate::event::{Channel, Operation};
use crate::ids::{ClassificationId, EventId, Hash, HostId, PolicyId};
use crate::policy::{Action, EnforcementMode, ResponseLevel};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub classification: ClassificationId,
    pub confidence: f32,
    pub masked_value: String,
    pub fingerprint: Hash,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub schema_version: u16,
    pub event_id: EventId,
    pub ts_millis: u64,
    pub host: HostId,
    pub uid: u32,
    pub user: Option<String>,
    pub pid: u32,
    pub exe: Option<String>,
    pub operation: Operation,
    pub channel: Channel,
    pub object_path: Option<String>,
    pub object_hash: Option<String>,
    pub findings: Vec<AuditFinding>,
    pub risk_score: u8,
    pub risk_reasons: Vec<String>,
    pub context_tags: Vec<String>,
    pub level: ResponseLevel,
    pub action: Action,
    pub enforcement_mode: EnforcementMode,
    pub blocked: bool,
    pub enforcement_error: Option<String>,
    pub degrade: bool,
    pub policy_id: Option<PolicyId>,
    pub policy_version: Option<u32>,
    pub model_version: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}
