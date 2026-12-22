use crate::ids::{ClassificationId, Hash};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityLabel {
    Public,
    Internal,
    Confidential,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Pii,
    SensitivePersonal,
    Financial,
    Credential,
    BusinessData,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionMode {
    Checksum,
    Pattern,
    Context,
    Fingerprint,
    SemanticRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub rule_id: String,
    pub detail: String,
    pub span: Option<(usize, usize)>,
    pub model_version: Option<String>,
}

impl Evidence {
    pub fn new(rule_id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            detail: detail.into(),
            span: None,
            model_version: None,
        }
    }

    pub fn with_span(mut self, span: (usize, usize)) -> Self {
        self.span = Some(span);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    pub data_types: Vec<ClassificationId>,
    pub label: SensitivityLabel,
    pub confidence: f32,
    pub masked_value: String,
    pub fingerprint: Hash,
    pub evidence: Vec<Evidence>,
}

impl Detection {
    pub fn primary(&self) -> Option<&ClassificationId> {
        self.data_types.first()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub classification: ClassificationId,
    pub family: Family,
    pub sensitivity: SensitivityLabel,
    pub base_confidence: u8,
    pub frameworks: Vec<String>,
    pub detection_mode: DetectionMode,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub score: u8,
    pub reasons: Vec<String>,
    pub tags: Vec<String>,
}
