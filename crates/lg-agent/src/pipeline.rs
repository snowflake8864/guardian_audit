use lg_core::{
    ActionOutcome, Analyzer, AuditFinding, AuditRecord, AuditSink, Basis, ClassificationId,
    ClassifierGate, ContentClassifier, CoreResult, Decision, Detection, Event, EventId,
    Extractor, Hash, PolicyEngine, Responder, RiskAssessment, SCHEMA_VERSION,
};
use lg_detect::assess_risk;
use std::collections::HashSet;

pub struct Pipeline<'a> {
    pub extractor: &'a dyn Extractor,
    pub analyzer: &'a dyn Analyzer,
    pub policy: &'a dyn PolicyEngine,
    pub responder: &'a dyn Responder,
    pub audit: &'a mut dyn AuditSink,
    pub model_version: Option<String>,
    /// Optional local AI classifier stage. Runs after the deterministic analyzer;
    /// failures degrade to deterministic results instead of failing the event.
    pub classifier: Option<&'a dyn ContentClassifier>,
    /// Trigger gate deciding whether the classifier is invoked for an event.
    pub classifier_gate: ClassifierGate,
}

#[derive(Debug, Clone)]
pub struct ProcessOutcome {
    pub event_id: EventId,
    pub detections: Vec<Detection>,
    pub risk: RiskAssessment,
    pub decision: Decision,
    pub outcome: ActionOutcome,
    pub audited: bool,
}

impl<'a> Pipeline<'a> {
    pub fn new(
        extractor: &'a dyn Extractor,
        analyzer: &'a dyn Analyzer,
        policy: &'a dyn PolicyEngine,
        responder: &'a dyn Responder,
        audit: &'a mut dyn AuditSink,
        model_version: Option<String>,
    ) -> Self {
        Self {
            extractor,
            analyzer,
            policy,
            responder,
            audit,
            model_version,
            classifier: None,
            classifier_gate: ClassifierGate::default(),
        }
    }

    /// Attach or clear the optional classifier stage. `Pipeline::new` keeps the
    /// deterministic-only behavior by default.
    pub fn with_classifier(
        mut self,
        classifier: Option<&'a dyn ContentClassifier>,
    ) -> Self {
        self.classifier = classifier;
        self
    }

    /// Configure when the optional classifier stage runs (defaults to
    /// `SuspiciousEgress`).
    pub fn with_classifier_gate(mut self, gate: ClassifierGate) -> Self {
        self.classifier_gate = gate;
        self
    }

    pub fn process(&mut self, event: &Event) -> CoreResult<ProcessOutcome> {
        let extracted = self.extractor.extract(&event.content)?;
        let mut detections = self.analyzer.analyze(event, &extracted)?;

        let mut classifier_error: Option<String> = None;
        let classifier_model_version = match self.classifier {
            Some(classifier)
                if !extracted.text.trim().is_empty()
                    && self.classifier_gate.should_classify(event, &detections) =>
            {
                let model_version = classifier.model_info().version_tag();
                match classifier.classify(event, &extracted) {
                    Ok(hits) => merge_classifier_hits(&mut detections, hits),
                    Err(error) => classifier_error = Some(error.to_string()),
                }
                Some(model_version)
            }
            _ => None,
        };

        let risk = assess_risk(event.object.path.as_deref(), event.channel, &detections);
        let mut decision = self.policy.evaluate(event, &detections, &risk);

        if let Some(error) = classifier_error {
            decision.degrade = true;
            decision
                .basis
                .push(Basis::new("classifier_degrade", error));
        }

        let outcome = self.responder.apply(event, &decision)?;

        let model_version = self
            .model_version
            .clone()
            .or(classifier_model_version);

        let should_audit = !detections.is_empty() || decision.policy_id.is_some();
        let mut audited = false;
        if should_audit {
            let mut record = build_audit_record(
                event,
                &detections,
                &risk,
                &decision,
                &outcome,
                &extracted,
                model_version,
            );
            self.audit.write(&mut record)?;
            audited = true;
        }

        Ok(ProcessOutcome {
            event_id: event.id.clone(),
            detections,
            risk,
            decision,
            outcome,
            audited,
        })
    }
}

/// Merge classifier hits into deterministic detections, skipping hits that
/// duplicate an existing (classification, fingerprint) pair.
fn merge_classifier_hits(detections: &mut Vec<Detection>, hits: Vec<Detection>) {
    let mut seen: HashSet<(ClassificationId, Hash)> = detections
        .iter()
        .flat_map(|detection| {
            detection
                .data_types
                .iter()
                .cloned()
                .map(move |class| (class, detection.fingerprint.clone()))
        })
        .collect();

    for hit in hits {
        if hit.data_types.is_empty() {
            continue;
        }
        let duplicate = hit
            .data_types
            .iter()
            .all(|class| seen.contains(&(class.clone(), hit.fingerprint.clone())));
        if duplicate {
            continue;
        }
        for class in &hit.data_types {
            seen.insert((class.clone(), hit.fingerprint.clone()));
        }
        detections.push(hit);
    }
}

fn build_audit_record(
    event: &Event,
    detections: &[Detection],
    risk: &RiskAssessment,
    decision: &Decision,
    outcome: &ActionOutcome,
    extracted: &lg_core::ExtractedContent,
    model_version: Option<String>,
) -> AuditRecord {
    let findings: Vec<AuditFinding> = detections
        .iter()
        .map(|detection| AuditFinding {
            classification: detection
                .data_types
                .first()
                .cloned()
                .unwrap_or_else(|| ClassificationId::from("UNKNOWN")),
            confidence: detection.confidence,
            masked_value: detection.masked_value.clone(),
            fingerprint: detection.fingerprint.clone(),
        })
        .collect();

    AuditRecord {
        schema_version: SCHEMA_VERSION,
        event_id: event.id.clone(),
        ts_millis: event.ts_millis,
        host: event.host.clone(),
        uid: event.subject.uid,
        user: event.subject.user.clone(),
        pid: event.subject.pid,
        exe: event.subject.exe.clone(),
        operation: event.operation,
        channel: event.channel,
        object_path: event.object.path.clone(),
        object_hash: extracted
            .content_hash
            .clone()
            .or_else(|| event.object.object_hash.clone()),
        findings,
        risk_score: risk.score,
        risk_reasons: risk.reasons.clone(),
        context_tags: risk.tags.clone(),
        level: decision.level,
        action: decision.action,
        enforcement_mode: decision.enforcement_mode,
        blocked: outcome.blocked,
        enforcement_error: if outcome.executed {
            None
        } else {
            outcome.detail.clone()
        },
        degrade: decision.degrade,
        policy_id: decision.policy_id.clone(),
        policy_version: decision.policy_version,
        model_version,
        prev_hash: String::new(),
        hash: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RunMode;
    use crate::extract::TextFileExtractor;
    use crate::responder::LocalResponder;
    use lg_ai::FakeClassifier;
    use lg_audit::{verify_chain, AuditChain};
    use lg_core::{
        Action, Channel, ClassificationId, ContentRef, Evidence, HostId, Object, Operation,
        SensitivityLabel,
    };
    use lg_detect::{fingerprint, DetectionEngine};
    use lg_policy::DefaultPolicyEngine;
    use std::fs;
    use std::path::Path;

    fn event_with(channel: Channel, operation: Operation, text: &str) -> Event {
        let mut event = Event::new(
            EventId::from("evt-1"),
            HostId::from("host-a"),
            channel,
            operation,
            Object {
                path: Some("/tmp/a.txt".to_string()),
                ..Default::default()
            },
        );
        event.content = ContentRef {
            inline_text: Some(text.to_string()),
            mime: Some("text/plain".to_string()),
            ..Default::default()
        };
        event
    }

    fn event_with_text(text: &str) -> Event {
        event_with(Channel::Fs, Operation::Read, text)
    }

    fn model_hit(
        class: &str,
        confidence: f32,
        masked_value: &str,
        value_fingerprint: &str,
    ) -> Detection {
        Detection {
            data_types: vec![ClassificationId::from(class)],
            label: SensitivityLabel::Confidential,
            confidence,
            masked_value: masked_value.to_string(),
            fingerprint: Hash::from(value_fingerprint),
            evidence: vec![Evidence {
                rule_id: "fake:model".to_string(),
                detail: "configured model hit".to_string(),
                span: None,
                model_version: Some("fake-classifier:v0.1.0".to_string()),
            }],
        }
    }

    fn read_records(path: &Path) -> Vec<AuditRecord> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn classifier_hits_merge_into_detection_policy_and_audit() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let extractor = TextFileExtractor::new(1024 * 1024);
        let analyzer = DetectionEngine::new();
        let policy = DefaultPolicyEngine::with_defaults();
        let responder = LocalResponder::new(RunMode::Observe);
        let mut audit = AuditChain::open(&audit_path).unwrap();
        let classifier = FakeClassifier::new().with_hit(model_hit(
            "BANK_CARD",
            0.91,
            "****************1111",
            "model-fp",
        ));

        let mut pipeline = Pipeline::new(
            &extractor,
            &analyzer,
            &policy,
            &responder,
            &mut audit,
            None,
        )
        .with_classifier(Some(&classifier));

        let outcome = pipeline
            .process(&event_with(
                Channel::Network,
                Operation::Upload,
                "plain text without deterministic matches",
            ))
            .unwrap();

        assert_eq!(classifier.calls(), 1);
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].data_types[0].as_str(), "BANK_CARD");
        assert!(outcome.risk.score > 0);
        assert_eq!(outcome.decision.action, Action::Alert);
        assert_eq!(
            outcome.decision.policy_id.as_ref().map(|id| id.as_str()),
            Some("default-sensitive-alert")
        );
        assert!(!outcome.decision.degrade);
        assert!(outcome.audited);

        let records = read_records(&audit_path);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].findings.len(), 1);
        assert_eq!(records[0].findings[0].classification.as_str(), "BANK_CARD");
        assert_eq!(
            records[0].model_version.as_deref(),
            Some("fake-classifier:v0.1.0")
        );
        assert!(!records[0].degrade);
        assert!(!records[0].blocked);
        assert_eq!(verify_chain(&audit_path).unwrap().records, 1);
    }

    #[test]
    fn duplicate_classifier_hit_is_deduplicated() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let extractor = TextFileExtractor::new(1024 * 1024);
        let analyzer = DetectionEngine::new();
        let policy = DefaultPolicyEngine::with_defaults();
        let responder = LocalResponder::new(RunMode::Observe);
        let mut audit = AuditChain::open(&audit_path).unwrap();
        let card_fingerprint = fingerprint("4111111111111111");
        let classifier = FakeClassifier::new().with_hit(model_hit(
            "BANK_CARD",
            0.99,
            "****************1111",
            &card_fingerprint,
        ));

        let mut pipeline = Pipeline::new(
            &extractor,
            &analyzer,
            &policy,
            &responder,
            &mut audit,
            None,
        )
        .with_classifier(Some(&classifier))
        .with_classifier_gate(ClassifierGate::always());

        let outcome = pipeline
            .process(&event_with_text("card=4111 1111 1111 1111"))
            .unwrap();

        assert_eq!(classifier.calls(), 1);
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].evidence[0].rule_id, "luhn_checksum");
        assert_eq!(outcome.risk.score, 35);
    }

    #[test]
    fn classifier_failure_degrades_and_keeps_deterministic_detections() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let extractor = TextFileExtractor::new(1024 * 1024);
        let analyzer = DetectionEngine::new();
        let policy = DefaultPolicyEngine::with_defaults();
        let responder = LocalResponder::new(RunMode::Observe);
        let mut audit = AuditChain::open(&audit_path).unwrap();
        let classifier = FakeClassifier::new().with_error("model file missing");

        let mut pipeline = Pipeline::new(
            &extractor,
            &analyzer,
            &policy,
            &responder,
            &mut audit,
            None,
        )
        .with_classifier(Some(&classifier))
        .with_classifier_gate(ClassifierGate::always());

        let outcome = pipeline
            .process(&event_with_text("card=4111 1111 1111 1111"))
            .unwrap();

        assert_eq!(classifier.calls(), 1);
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].evidence[0].rule_id, "luhn_checksum");
        assert!(outcome.decision.degrade);
        assert!(outcome
            .decision
            .basis
            .iter()
            .any(|basis| basis.kind == "classifier_degrade"
                && basis.detail.contains("model file missing")));
        assert_eq!(outcome.decision.action, Action::Alert);
        assert!(outcome.audited);

        let records = read_records(&audit_path);
        assert_eq!(records.len(), 1);
        assert!(records[0].degrade);
        assert_eq!(records[0].findings.len(), 1);
        assert_eq!(records[0].findings[0].classification.as_str(), "BANK_CARD");
        assert_eq!(
            records[0].model_version.as_deref(),
            Some("fake-classifier:v0.1.0")
        );
    }

    #[test]
    fn classifier_failure_without_detections_still_allows_event() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let extractor = TextFileExtractor::new(1024 * 1024);
        let analyzer = DetectionEngine::new();
        let policy = DefaultPolicyEngine::with_defaults();
        let responder = LocalResponder::new(RunMode::Observe);
        let mut audit = AuditChain::open(&audit_path).unwrap();
        let classifier = FakeClassifier::new().with_error("model unavailable");

        let mut pipeline = Pipeline::new(
            &extractor,
            &analyzer,
            &policy,
            &responder,
            &mut audit,
            None,
        )
        .with_classifier(Some(&classifier));

        let outcome = pipeline
            .process(&event_with(Channel::Network, Operation::Upload, "ordinary text"))
            .unwrap();

        assert!(outcome.detections.is_empty());
        assert_eq!(outcome.decision.action, Action::Allow);
        assert!(outcome.decision.degrade);
        assert!(outcome
            .decision
            .basis
            .iter()
            .any(|basis| basis.kind == "classifier_degrade"));
        assert!(!outcome.audited);
        assert!(!audit_path.exists());
    }

    #[test]
    fn without_classifier_existing_behavior_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let extractor = TextFileExtractor::new(1024 * 1024);
        let analyzer = DetectionEngine::new();
        let policy = DefaultPolicyEngine::with_defaults();
        let responder = LocalResponder::new(RunMode::Observe);
        let mut audit = AuditChain::open(&audit_path).unwrap();

        let mut pipeline = Pipeline::new(
            &extractor,
            &analyzer,
            &policy,
            &responder,
            &mut audit,
            Some("rules-v1".to_string()),
        );

        let outcome = pipeline
            .process(&event_with_text("card=4111 1111 1111 1111"))
            .unwrap();

        assert_eq!(outcome.detections.len(), 1);
        assert!(!outcome.decision.degrade);
        assert!(outcome.audited);
        let records = read_records(&audit_path);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].model_version.as_deref(), Some("rules-v1"));
        assert!(!records[0].degrade);
    }

    #[test]
    fn suspicious_egress_gate_skips_non_egress_and_confident_deterministic_events() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let extractor = TextFileExtractor::new(1024 * 1024);
        let analyzer = DetectionEngine::new();
        let policy = DefaultPolicyEngine::with_defaults();
        let responder = LocalResponder::new(RunMode::Observe);
        let mut audit = AuditChain::open(&audit_path).unwrap();
        let classifier = FakeClassifier::new().with_hit(model_hit(
            "HEALTH_DATA",
            0.95,
            "****",
            "model-fp",
        ));
        let mut pipeline = Pipeline::new(
            &extractor,
            &analyzer,
            &policy,
            &responder,
            &mut audit,
            None,
        )
        .with_classifier(Some(&classifier));

        // Non-egress Fs Read: classifier should not run.
        let outcome = pipeline
            .process(&event_with_text("card=4111 1111 1111 1111"))
            .unwrap();
        assert_eq!(classifier.calls(), 0);
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].data_types[0].as_str(), "BANK_CARD");

        // Egress event, but deterministic rule already has high confidence (0.90 >= 0.85).
        let outcome = pipeline
            .process(&event_with(
                Channel::Network,
                Operation::Upload,
                "card=4111 1111 1111 1111",
            ))
            .unwrap();
        assert_eq!(classifier.calls(), 0);
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].data_types[0].as_str(), "BANK_CARD");
        assert!(!outcome.decision.degrade);
    }

    #[test]
    fn suspicious_egress_gate_calls_classifier_for_low_confidence_egress() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let extractor = TextFileExtractor::new(1024 * 1024);
        let analyzer = DetectionEngine::new();
        let policy = DefaultPolicyEngine::with_defaults();
        let responder = LocalResponder::new(RunMode::Observe);
        let mut audit = AuditChain::open(&audit_path).unwrap();
        let classifier = FakeClassifier::new();
        let mut pipeline = Pipeline::new(
            &extractor,
            &analyzer,
            &policy,
            &responder,
            &mut audit,
            None,
        )
        .with_classifier(Some(&classifier));

        // CN_MOBILE deterministic confidence is 0.80 < min_rule_confidence 0.85.
        let outcome = pipeline
            .process(&event_with(
                Channel::Network,
                Operation::Upload,
                "phone=13800138000",
            ))
            .unwrap();

        assert_eq!(classifier.calls(), 1);
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].data_types[0].as_str(), "CN_MOBILE");
    }

    #[test]
    fn empty_content_skips_classifier() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let extractor = TextFileExtractor::new(1024 * 1024);
        let analyzer = DetectionEngine::new();
        let policy = DefaultPolicyEngine::with_defaults();
        let responder = LocalResponder::new(RunMode::Observe);
        let mut audit = AuditChain::open(&audit_path).unwrap();
        let classifier = FakeClassifier::new().with_hit(model_hit(
            "BANK_CARD",
            0.99,
            "****1111",
            "model-fp",
        ));
        let mut pipeline = Pipeline::new(
            &extractor,
            &analyzer,
            &policy,
            &responder,
            &mut audit,
            None,
        )
        .with_classifier(Some(&classifier));

        let outcome = pipeline
            .process(&event_with(Channel::Network, Operation::Upload, "   \n\t "))
            .unwrap();

        assert_eq!(classifier.calls(), 0);
        assert!(outcome.detections.is_empty());
        assert_eq!(outcome.decision.action, Action::Allow);
    }
}
