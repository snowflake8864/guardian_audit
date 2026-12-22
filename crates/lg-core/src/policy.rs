use crate::event::{Channel, Operation};
use crate::ids::{ClassificationId, PolicyId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ResponseLevel {
    L1,
    L2,
    L3,
    L4,
}

impl Default for ResponseLevel {
    fn default() -> Self {
        Self::L1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Action {
    Allow,
    Audit,
    Alert,
    Block,
    ApproveFlow,
    Quarantine,
}

impl Default for Action {
    fn default() -> Self {
        Self::Audit
    }
}

impl Action {
    pub fn is_enforcing(&self) -> bool {
        matches!(self, Self::Block | Self::ApproveFlow | Self::Quarantine)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    PreIo,
    Reactive,
    DomPreSend,
}

impl Default for EnforcementMode {
    fn default() -> Self {
        Self::Reactive
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchRule {
    #[serde(default)]
    pub classifications: Vec<ClassificationId>,
    #[serde(default)]
    pub channels: Vec<Channel>,
    #[serde(default)]
    pub operations: Vec<Operation>,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub context_tags: Vec<String>,
    #[serde(default)]
    pub min_confidence: Option<f32>,
    #[serde(default)]
    pub min_risk_score: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseConfig {
    pub level: ResponseLevel,
    pub action: Action,
    #[serde(default)]
    pub enforcement_mode: Option<EnforcementMode>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrayConfig {
    #[serde(default)]
    pub only_alert: bool,
    #[serde(default)]
    pub sample_rate: Option<f32>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub id: PolicyId,
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub priority: i32,
    #[serde(rename = "match")]
    pub match_rule: MatchRule,
    pub response: ResponseConfig,
    #[serde(default)]
    pub gray: GrayConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Basis {
    pub kind: String,
    pub detail: String,
}

impl Basis {
    pub fn new(kind: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub level: ResponseLevel,
    pub action: Action,
    pub policy_id: Option<PolicyId>,
    pub policy_version: Option<u32>,
    pub basis: Vec<Basis>,
    pub enforcement_mode: EnforcementMode,
    pub degrade: bool,
    pub blocked: bool,
    pub enforcement_error: Option<String>,
}

impl Decision {
    pub fn allow_default() -> Self {
        Self {
            level: ResponseLevel::L1,
            action: Action::Allow,
            policy_id: None,
            policy_version: None,
            basis: vec![Basis::new("default", "no_detections")],
            enforcement_mode: EnforcementMode::Reactive,
            degrade: false,
            blocked: false,
            enforcement_error: None,
        }
    }

    pub fn audit_default() -> Self {
        Self {
            level: ResponseLevel::L1,
            action: Action::Audit,
            policy_id: None,
            policy_version: None,
            basis: vec![Basis::new("default", "no_policy_matched")],
            enforcement_mode: EnforcementMode::Reactive,
            degrade: false,
            blocked: false,
            enforcement_error: None,
        }
    }
}
