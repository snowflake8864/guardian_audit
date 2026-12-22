use crate::error::PolicyError;
use crate::loader::validate_policies;
use lg_core::{
    Action, Basis, Decision, Detection, EnforcementMode, Event, EventId, MatchRule, Policy,
    PolicyEngine, PolicyId, ResponseConfig, ResponseLevel, RiskAssessment,
};
use std::collections::BTreeSet;

#[derive(Debug, Clone)]
pub struct DefaultPolicyEngine {
    policies: Vec<Policy>,
}

impl DefaultPolicyEngine {
    pub fn new(policies: Vec<Policy>) -> Result<Self, PolicyError> {
        validate_policies(&policies)?;
        Ok(Self { policies })
    }

    pub fn with_defaults() -> Self {
        let policy = Policy {
            id: PolicyId::from("default-sensitive-alert"),
            version: 1,
            priority: 0,
            match_rule: MatchRule {
                min_confidence: Some(0.75),
                ..Default::default()
            },
            response: ResponseConfig {
                level: ResponseLevel::L1,
                action: Action::Alert,
                enforcement_mode: Some(EnforcementMode::Reactive),
            },
            gray: Default::default(),
        };
        Self {
            policies: vec![policy],
        }
    }

    pub fn policies(&self) -> &[Policy] {
        &self.policies
    }

    fn evaluate_inner(
        &self,
        event: &Event,
        detections: &[Detection],
        risk: &RiskAssessment,
    ) -> Decision {
        if detections.is_empty() {
            return Decision::allow_default();
        }

        let mut candidates: Vec<&Policy> = self
            .policies
            .iter()
            .filter(|policy| policy_matches(policy, event, detections, risk))
            .collect();
        if candidates.is_empty() {
            return Decision::audit_default();
        }

        candidates.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| specificity(b).cmp(&specificity(a)))
                .then_with(|| a.id.cmp(&b.id))
        });
        let policy = candidates[0];

        if let Some(rate) = policy.gray.sample_rate {
            if !sample_event(&event.id, rate) {
                let mut decision = Decision::audit_default();
                decision
                    .basis
                    .push(Basis::new("gray", format!("policy {} not sampled", policy.id)));
                return decision;
            }
        }

        let gray_only_alert = policy.gray.only_alert && policy.response.action.is_enforcing();
        let action = if gray_only_alert {
            Action::Alert
        } else {
            policy.response.action
        };
        let level = if gray_only_alert {
            ResponseLevel::L1
        } else {
            policy.response.level
        };

        let mut basis = vec![
            Basis::new("policy", format!("{} v{}", policy.id, policy.version)),
            Basis::new("risk_score", risk.score.to_string()),
        ];
        if !risk.reasons.is_empty() {
            basis.push(Basis::new("risk_reasons", risk.reasons.join("; ")));
        }
        if !risk.tags.is_empty() {
            basis.push(Basis::new("context_tags", risk.tags.join(",")));
        }
        let classes: Vec<String> = detections
            .iter()
            .flat_map(|detection| detection.data_types.iter().map(|c| c.to_string()))
            .collect();
        if !classes.is_empty() {
            basis.push(Basis::new("classifications", classes.join(",")));
        }
        if gray_only_alert {
            basis.push(Basis::new("gray", "only_alert"));
        }

        Decision {
            level,
            action,
            policy_id: Some(policy.id.clone()),
            policy_version: Some(policy.version),
            basis,
            enforcement_mode: policy.response.enforcement_mode.unwrap_or_default(),
            degrade: false,
            blocked: false,
            enforcement_error: None,
        }
    }
}

impl PolicyEngine for DefaultPolicyEngine {
    fn evaluate(
        &self,
        event: &Event,
        detections: &[Detection],
        risk: &RiskAssessment,
    ) -> Decision {
        self.evaluate_inner(event, detections, risk)
    }
}

fn policy_matches(
    policy: &Policy,
    event: &Event,
    detections: &[Detection],
    risk: &RiskAssessment,
) -> bool {
    if detections.is_empty() {
        return false;
    }
    let rule = &policy.match_rule;

    if !rule.classifications.is_empty() {
        let hit = detections.iter().any(|detection| {
            detection
                .data_types
                .iter()
                .any(|class| rule.classifications.contains(class))
        });
        if !hit {
            return false;
        }
    }

    if !rule.channels.is_empty() && !rule.channels.contains(&event.channel) {
        return false;
    }

    if !rule.operations.is_empty() && !rule.operations.contains(&event.operation) {
        return false;
    }

    if let Some(min_confidence) = rule.min_confidence {
        let max_confidence = detections
            .iter()
            .map(|detection| detection.confidence)
            .fold(0.0f32, f32::max);
        if max_confidence < min_confidence {
            return false;
        }
    }

    if let Some(min_risk_score) = rule.min_risk_score {
        if risk.score < min_risk_score {
            return false;
        }
    }

    if !rule.path_prefixes.is_empty() {
        let path = match event.object.path.as_deref() {
            Some(path) => path,
            None => return false,
        };
        if !rule
            .path_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix.as_str()))
        {
            return false;
        }
    }

    if !rule.context_tags.is_empty() {
        let tags: BTreeSet<&str> = risk.tags.iter().map(String::as_str).collect();
        if !rule
            .context_tags
            .iter()
            .all(|required| tags.contains(required.as_str()))
        {
            return false;
        }
    }

    true
}

fn specificity(policy: &Policy) -> usize {
    let rule = &policy.match_rule;
    usize::from(!rule.classifications.is_empty())
        + usize::from(!rule.channels.is_empty())
        + usize::from(!rule.operations.is_empty())
        + usize::from(!rule.path_prefixes.is_empty())
        + usize::from(!rule.context_tags.is_empty())
        + usize::from(rule.min_confidence.is_some())
        + usize::from(rule.min_risk_score.is_some())
}

fn sample_event(event_id: &EventId, rate: f32) -> bool {
    if rate >= 1.0 {
        return true;
    }
    if rate <= 0.0 {
        return false;
    }
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in event_id.as_str().as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let bucket = (hash >> 11) as f64 / (1u64 << 53) as f64;
    (bucket as f32) < rate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::load_policy_file;
    use lg_core::{
        Channel, ClassificationId, Detection, Hash, HostId, Object, Operation, SensitivityLabel,
    };

    fn engine_from_toml(source: &str) -> DefaultPolicyEngine {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, source).expect("write policy");
        let policies = load_policy_file(&path).expect("parse policy");
        DefaultPolicyEngine::new(policies).expect("build engine")
    }

    fn event(channel: Channel, path: &str) -> Event {
        Event::new(
            EventId::from("evt-1"),
            HostId::from("host-a"),
            channel,
            Operation::Read,
            Object {
                path: Some(path.to_string()),
                ..Default::default()
            },
        )
    }

    fn detection(class: &str, confidence: f32) -> Detection {
        Detection {
            data_types: vec![ClassificationId::from(class)],
            label: SensitivityLabel::Confidential,
            confidence,
            masked_value: "****1111".to_string(),
            fingerprint: Hash::from("fp"),
            evidence: vec![],
        }
    }

    fn risk(score: u8, tags: &[&str]) -> RiskAssessment {
        RiskAssessment {
            score,
            reasons: vec!["reason".to_string()],
            tags: tags.iter().map(|tag| tag.to_string()).collect(),
        }
    }

    #[test]
    fn higher_priority_policy_wins() {
        let engine = engine_from_toml(
            r#"
[[policy]]
id = "low"
priority = 1
match = { classifications = ["BANK_CARD"] }
response = { level = "L1", action = "Alert" }

[[policy]]
id = "high"
priority = 100
match = { classifications = ["BANK_CARD"] }
response = { level = "L2", action = "Block" }
"#,
        );
        let decision = engine.evaluate(
            &event(Channel::Fs, "/tmp/a.txt"),
            &[detection("BANK_CARD", 0.9)],
            &risk(30, &[]),
        );
        assert_eq!(decision.policy_id.unwrap().as_str(), "high");
        assert_eq!(decision.action, Action::Block);
        assert_eq!(decision.level, ResponseLevel::L2);
    }

    #[test]
    fn channel_mismatch_falls_back_to_audit() {
        let engine = engine_from_toml(
            r#"
[[policy]]
id = "usb-only"
match = { classifications = ["BANK_CARD"], channels = ["usb"] }
response = { level = "L2", action = "Block" }
"#,
        );
        let decision = engine.evaluate(
            &event(Channel::Fs, "/tmp/a.txt"),
            &[detection("BANK_CARD", 0.9)],
            &risk(30, &[]),
        );
        assert!(decision.policy_id.is_none());
        assert_eq!(decision.action, Action::Audit);
    }

    #[test]
    fn matches_confidence_path_and_context_tags() {
        let engine = engine_from_toml(
            r#"
[[policy]]
id = "guarded"
match = { classifications = ["CN_ID_CARD"], min_confidence = 0.9, path_prefixes = ["/data/"], context_tags = ["sensitive_filename", "co_occurrence"], min_risk_score = 50 }
response = { level = "L2", action = "Block", enforcement_mode = "pre_io" }
"#,
        );
        let det = [detection("CN_ID_CARD", 0.95)];
        let path = event(Channel::Fs, "/data/customers/list.txt");
        let matched = engine.evaluate(
            &path,
            &det,
            &risk(60, &["sensitive_filename", "co_occurrence"]),
        );
        assert_eq!(matched.action, Action::Block);
        assert_eq!(matched.enforcement_mode, EnforcementMode::PreIo);

        let mismatched = engine.evaluate(&path, &det, &risk(60, &["sensitive_filename"]));
        assert_eq!(mismatched.action, Action::Audit);
    }

    #[test]
    fn gray_only_alert_overrides_block() {
        let engine = engine_from_toml(
            r#"
[[policy]]
id = "gray"
match = { classifications = ["BANK_CARD"] }
response = { level = "L2", action = "Block" }
gray = { only_alert = true }
"#,
        );
        let decision = engine.evaluate(
            &event(Channel::Fs, "/tmp/a.txt"),
            &[detection("BANK_CARD", 0.9)],
            &risk(30, &[]),
        );
        assert_eq!(decision.action, Action::Alert);
        assert_eq!(decision.level, ResponseLevel::L1);
        assert!(decision.basis.iter().any(|b| b.kind == "gray"));
    }

    #[test]
    fn sample_rate_zero_disables_enforcement() {
        let engine = engine_from_toml(
            r#"
[[policy]]
id = "sampled"
match = { classifications = ["BANK_CARD"] }
response = { level = "L2", action = "Block" }
gray = { sample_rate = 0.0 }
"#,
        );
        let decision = engine.evaluate(
            &event(Channel::Fs, "/tmp/a.txt"),
            &[detection("BANK_CARD", 0.9)],
            &risk(30, &[]),
        );
        assert!(decision.policy_id.is_none());
        assert_eq!(decision.action, Action::Audit);
        assert!(decision.basis.iter().any(|b| b.detail.contains("not sampled")));
    }

    #[test]
    fn empty_detections_return_allow_default() {
        let engine = DefaultPolicyEngine::with_defaults();
        let decision = engine.evaluate(&event(Channel::Fs, "/tmp/a.txt"), &[], &risk(0, &[]));
        assert_eq!(decision.action, Action::Allow);
        assert!(decision.policy_id.is_none());
    }

    #[test]
    fn loader_rejects_duplicate_ids_and_bad_rate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bad.toml");
        std::fs::write(
            &path,
            r#"
[[policy]]
id = "dup"
match = { classifications = ["EMAIL"] }
response = { level = "L1", action = "Alert" }

[[policy]]
id = "dup"
match = { classifications = ["EMAIL"] }
response = { level = "L1", action = "Alert" }
"#,
        )
        .unwrap();
        assert!(load_policy_file(&path).is_err());

        std::fs::write(
            &path,
            r#"
[[policy]]
id = "bad-rate"
match = { classifications = ["EMAIL"] }
response = { level = "L1", action = "Alert" }
gray = { sample_rate = 2.0 }
"#,
        )
        .unwrap();
        assert!(load_policy_file(&path).is_err());
    }
}
