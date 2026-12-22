use crate::audit::AuditRecord;
use crate::detection::{Detection, RiskAssessment};
use crate::error::CoreResult;
use crate::event::{Channel, ContentRef, Event};
use crate::policy::{Action, Decision};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedContent {
    pub text: String,
    pub mime: Option<String>,
    pub truncated: bool,
    pub content_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionOutcome {
    pub action: Action,
    pub executed: bool,
    pub blocked: bool,
    pub detail: Option<String>,
}

pub trait Collector: Send + Sync {
    fn name(&self) -> Channel;
    fn collect(&self) -> CoreResult<Vec<Event>>;
}

pub trait Extractor: Send + Sync {
    fn supports(&self, content: &ContentRef) -> bool;
    fn extract(&self, content: &ContentRef) -> CoreResult<ExtractedContent>;
}

pub trait Analyzer: Send + Sync {
    fn name(&self) -> &str;
    fn analyze(&self, event: &Event, content: &ExtractedContent) -> CoreResult<Vec<Detection>>;
}

pub trait PolicyEngine: Send + Sync {
    fn evaluate(
        &self,
        event: &Event,
        detections: &[Detection],
        risk: &RiskAssessment,
    ) -> Decision;
}

pub trait Responder: Send + Sync {
    fn apply(&self, event: &Event, decision: &Decision) -> CoreResult<ActionOutcome>;
}

pub trait AuditSink {
    fn write(&mut self, record: &mut AuditRecord) -> CoreResult<()>;
}
