use lg_core::{
    ContentClassifier, CoreError, CoreResult, Detection, Event, ExtractedContent, ModelInfo,
};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Test double for `ContentClassifier`: returns configured detections,
/// optionally fails with a configured error, and counts invocations.
pub struct FakeClassifier {
    info: ModelInfo,
    hits: Vec<Detection>,
    error: Option<String>,
    calls: AtomicUsize,
}

impl FakeClassifier {
    pub fn new() -> Self {
        Self {
            info: ModelInfo::new("fake-classifier", "0.1.0"),
            hits: Vec::new(),
            error: None,
            calls: AtomicUsize::new(0),
        }
    }

    pub fn with_model(mut self, info: ModelInfo) -> Self {
        self.info = info;
        self
    }

    pub fn with_hit(mut self, hit: Detection) -> Self {
        self.hits.push(hit);
        self
    }

    pub fn with_hits(mut self, hits: impl IntoIterator<Item = Detection>) -> Self {
        self.hits = hits.into_iter().collect();
        self
    }

    pub fn with_error(mut self, message: impl Into<String>) -> Self {
        self.error = Some(message.into());
        self
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Default for FakeClassifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentClassifier for FakeClassifier {
    fn model_info(&self) -> ModelInfo {
        self.info.clone()
    }

    fn classify(&self, _event: &Event, _content: &ExtractedContent) -> CoreResult<Vec<Detection>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(error) = &self.error {
            return Err(CoreError::Analysis(format!(
                "fake classifier: {}",
                error
            )));
        }
        Ok(self.hits.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lg_core::{
        Channel, ClassificationId, Evidence, Hash, HostId, Object, Operation,
        SensitivityLabel,
    };
    use std::sync::Arc;

    fn sample_event() -> Event {
        Event::new(
            lg_core::EventId::from("evt-1"),
            HostId::from("host-a"),
            Channel::Network,
            Operation::Upload,
            Object::default(),
        )
    }

    fn sample_content() -> ExtractedContent {
        ExtractedContent {
            text: "card=4111 1111 1111 1111".to_string(),
            mime: Some("text/plain".to_string()),
            truncated: false,
            content_hash: Some("content-hash".to_string()),
        }
    }

    fn sample_hit() -> Detection {
        Detection {
            data_types: vec![ClassificationId::from("BANK_CARD")],
            label: SensitivityLabel::Confidential,
            confidence: 0.91,
            masked_value: "************1111".to_string(),
            fingerprint: Hash::from("fp-1"),
            evidence: vec![Evidence {
                rule_id: "fake:bank_card".to_string(),
                detail: "configured fake hit".to_string(),
                span: None,
                model_version: Some("fake-classifier:v0.1.0".to_string()),
            }],
        }
    }

    #[test]
    fn default_model_info_is_stable() {
        let classifier = FakeClassifier::new();
        let info = classifier.model_info();
        assert_eq!(info.model_id, "fake-classifier");
        assert_eq!(info.version, "0.1.0");
        assert_eq!(info.quantization, None);
        assert_eq!(info.checksum, None);
        assert_eq!(info.version_tag(), "fake-classifier:v0.1.0");
    }

    #[test]
    fn returns_configured_hits_and_counts_calls() {
        let hit = sample_hit();
        let classifier = FakeClassifier::new()
            .with_model(ModelInfo {
                model_id: "onnx-mini".to_string(),
                version: "1.2".to_string(),
                quantization: Some("int8".to_string()),
                checksum: Some("abc123".to_string()),
            })
            .with_hit(hit.clone());
        assert_eq!(classifier.model_info().version_tag(), "onnx-mini:v1.2");
        assert_eq!(classifier.calls(), 0);

        let event = sample_event();
        let content = sample_content();
        let result = classifier.classify(&event, &content).unwrap();
        assert_eq!(result, vec![hit]);
        assert_eq!(classifier.calls(), 1);

        let second = classifier.classify(&event, &content).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(classifier.calls(), 2);
    }

    #[test]
    fn empty_configuration_returns_no_detections() {
        let classifier = FakeClassifier::default();
        let result = classifier
            .classify(&sample_event(), &sample_content())
            .unwrap();
        assert!(result.is_empty());
        assert_eq!(classifier.calls(), 1);
    }

    #[test]
    fn error_injection_returns_analysis_error() {
        let classifier = FakeClassifier::new().with_error("model file missing");
        let error = classifier
            .classify(&sample_event(), &sample_content())
            .unwrap_err();
        match error {
            CoreError::Analysis(message) => {
                assert!(message.contains("fake classifier: model file missing"));
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
        assert_eq!(classifier.calls(), 1);
    }

    #[test]
    fn usable_as_trait_object() {
        let classifier: Arc<dyn ContentClassifier> =
            Arc::new(FakeClassifier::new().with_hits([]));
        let result = classifier
            .classify(&sample_event(), &sample_content())
            .unwrap();
        assert!(result.is_empty());
    }
}
