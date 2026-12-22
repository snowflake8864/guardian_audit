use crate::detection::Detection;
use crate::error::CoreResult;
use crate::event::Event;
use crate::traits::ExtractedContent;
use serde::{Deserialize, Serialize};

/// Descriptor of a local model used for classification. Recorded with
/// detections/audit so verdicts stay traceable across model versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelInfo {
    pub model_id: String,
    pub version: String,
    #[serde(default)]
    pub quantization: Option<String>,
    #[serde(default)]
    pub checksum: Option<String>,
}

impl ModelInfo {
    pub fn new(model_id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            model_id: model_id.into(),
            version: version.into(),
            quantization: None,
            checksum: None,
        }
    }

    /// Stable label for evidence/audit, e.g. `onnx-mini:v1.2`.
    pub fn version_tag(&self) -> String {
        format!("{}:v{}", self.model_id, self.version)
    }
}

/// Optional local AI content classifier (e.g. ONNX text classifier).
///
/// Importers must keep this off the synchronous verdict critical path: the
/// deterministic rules/checksum analyzers stay the always-on baseline, and
/// classifier failures/timeouts must degrade back to them. Implementations
/// receive already-extracted content and must not persist raw text.
pub trait ContentClassifier: Send + Sync {
    /// Model descriptor for audit and observability.
    fn model_info(&self) -> ModelInfo;

    /// Classify already-extracted content into LeakGuard detections.
    /// Returned detections should carry model evidence/version. Errors must not
    /// embed raw content because they may be recorded in decision basis/audit.
    fn classify(&self, event: &Event, content: &ExtractedContent) -> CoreResult<Vec<Detection>>;
}

/// When the optional classifier stage should run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClassifierTrigger {
    /// Run on every event that reaches the pipeline.
    Always,
    /// Run on outbound/egress events only.
    Egress,
    /// Default: run on outbound events where deterministic rules are
    /// inconclusive (no hits, or only low-confidence hits).
    #[default]
    SuspiciousEgress,
}

impl ClassifierTrigger {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClassifierTrigger::Always => "always",
            ClassifierTrigger::Egress => "egress",
            ClassifierTrigger::SuspiciousEgress => "suspicious_egress",
        }
    }
}

/// Trigger gate for the optional classifier stage.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClassifierGate {
    pub trigger: ClassifierTrigger,
    /// Deterministic detections at or above this confidence skip the
    /// `SuspiciousEgress` classifier call.
    pub min_rule_confidence: f32,
}

impl Default for ClassifierGate {
    fn default() -> Self {
        Self {
            trigger: ClassifierTrigger::SuspiciousEgress,
            min_rule_confidence: 0.85,
        }
    }
}

impl ClassifierGate {
    pub fn new(trigger: ClassifierTrigger, min_rule_confidence: f32) -> Self {
        Self {
            trigger,
            min_rule_confidence,
        }
    }

    pub fn always() -> Self {
        Self {
            trigger: ClassifierTrigger::Always,
            min_rule_confidence: 0.0,
        }
    }

    pub fn should_classify(&self, event: &Event, detections: &[Detection]) -> bool {
        match self.trigger {
            ClassifierTrigger::Always => true,
            ClassifierTrigger::Egress => is_egress_event(event),
            ClassifierTrigger::SuspiciousEgress => {
                if !is_egress_event(event) {
                    return false;
                }
                if detections.is_empty() {
                    return true;
                }
                let max_confidence = detections
                    .iter()
                    .map(|detection| detection.confidence)
                    .fold(0.0f32, f32::max);
                max_confidence < self.min_rule_confidence
            }
        }
    }
}

/// Conservative egress classification for gating an optional local classifier.
///
/// - Network events count as egress unless tagged `network_inbound`.
/// - Usb / Ui / Clipboard / Print are egress channels.
/// - File events only count when they can move/emit data
///   (Write / Copy / Upload / Paste / Rename).
pub fn is_egress_event(event: &Event) -> bool {
    match event.channel {
        crate::event::Channel::Network => !event
            .context
            .tags
            .iter()
            .any(|tag| tag == "network_inbound"),
        crate::event::Channel::Usb
        | crate::event::Channel::Ui
        | crate::event::Channel::Clipboard
        | crate::event::Channel::Print => true,
        crate::event::Channel::Fs => matches!(
            event.operation,
            crate::event::Operation::Write
                | crate::event::Operation::Copy
                | crate::event::Operation::Upload
                | crate::event::Operation::Paste
                | crate::event::Operation::Rename
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::SensitivityLabel;
    use crate::event::{Channel, Context, Object, Operation};
    use crate::ids::{ClassificationId, EventId, Hash, HostId};

    fn event(channel: Channel, operation: Operation) -> Event {
        Event::new(
            EventId::from("evt-1"),
            HostId::from("host-a"),
            channel,
            operation,
            Object::default(),
        )
    }

    fn detection(confidence: f32) -> Detection {
        Detection {
            data_types: vec![ClassificationId::from("BANK_CARD")],
            label: SensitivityLabel::Confidential,
            confidence,
            masked_value: "****1111".to_string(),
            fingerprint: Hash::from("fp"),
            evidence: vec![],
        }
    }

    #[test]
    fn classifies_egress_channels_and_conservative_fs_ops() {
        assert!(is_egress_event(&event(Channel::Network, Operation::Connect)));
        assert!(is_egress_event(&event(Channel::Clipboard, Operation::Paste)));
        assert!(is_egress_event(&event(Channel::Fs, Operation::Write)));
        assert!(is_egress_event(&event(Channel::Fs, Operation::Copy)));
        assert!(is_egress_event(&event(Channel::Fs, Operation::Upload)));
        assert!(is_egress_event(&event(Channel::Fs, Operation::Rename)));
        assert!(!is_egress_event(&event(Channel::Fs, Operation::Read)));
        assert!(!is_egress_event(&event(Channel::Fs, Operation::Delete)));

        let mut inbound = event(Channel::Network, Operation::Other);
        inbound.context = Context {
            tags: vec!["network_inbound".to_string()],
            ..Default::default()
        };
        assert!(!is_egress_event(&inbound));
    }

    #[test]
    fn suspicious_egress_gate_requires_egress_and_inconclusive_rules() {
        let gate = ClassifierGate::default();
        assert_eq!(gate.trigger, ClassifierTrigger::SuspiciousEgress);
        assert_eq!(gate.min_rule_confidence, 0.85);

        let upload = event(Channel::Network, Operation::Upload);
        let read = event(Channel::Fs, Operation::Read);

        assert!(gate.should_classify(&upload, &[]));
        assert!(!gate.should_classify(&upload, &[detection(0.90)]));
        assert!(gate.should_classify(&upload, &[detection(0.80)]));
        assert!(!gate.should_classify(&read, &[]));
        assert!(!gate.should_classify(&upload, &[detection(0.85)]));
    }

    #[test]
    fn always_and_egress_triggers() {
        let read = event(Channel::Fs, Operation::Read);
        let write = event(Channel::Fs, Operation::Write);
        let strong = [detection(0.99)];

        let always = ClassifierGate::always();
        assert!(always.should_classify(&read, &strong));

        let egress = ClassifierGate::new(ClassifierTrigger::Egress, 0.85);
        assert!(egress.should_classify(&write, &strong));
        assert!(!egress.should_classify(&read, &strong));
    }
}
