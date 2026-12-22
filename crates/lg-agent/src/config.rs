use lg_core::{ClassifierGate, ClassifierTrigger};
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    #[default]
    Observe,
    Protect,
    Learn,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AgentSection {
    pub mode: RunMode,
    pub host: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectSection {
    pub max_file_bytes: u64,
}

impl Default for DetectSection {
    fn default() -> Self {
        Self {
            max_file_bytes: 25 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PolicySection {
    pub dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AuditSection {
    pub path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClassifierSection {
    /// Optional local AI classifier stage (off by default).
    pub enabled: bool,
    /// Trigger gate: always | egress | suspicious_egress.
    pub trigger: ClassifierTrigger,
    /// Deterministic detections at or above this confidence are considered
    /// conclusive enough to skip the classifier under suspicious_egress.
    pub min_rule_confidence: f32,
    /// Path to the ONNX model file (required when enabled).
    pub model_path: Option<String>,
    /// Path to the WordPiece vocab.txt file (required when enabled).
    pub vocab_path: Option<String>,
    /// Model identifier recorded in evidence/audit.
    pub model_id: String,
    /// Model version recorded in evidence/audit.
    pub model_version: String,
    /// Output labels in model output-index order.
    pub labels: Vec<String>,
    /// Optional path to a newline-separated labels file (used when labels is empty).
    pub labels_file: Option<String>,
    /// Labels treated as benign (case-insensitive); not emitted as detections.
    pub ignore_labels: Vec<String>,
    /// Fixed sequence length for tokenization/model input.
    pub max_seq_len: usize,
    /// Minimum softmax probability for a label to become a detection.
    pub confidence_threshold: f32,
    /// Lowercase input text before WordPiece tokenization.
    pub lowercase: bool,
}

impl Default for ClassifierSection {
    fn default() -> Self {
        Self {
            enabled: false,
            trigger: ClassifierTrigger::SuspiciousEgress,
            min_rule_confidence: 0.85,
            model_path: None,
            vocab_path: None,
            model_id: "onnx-local".to_string(),
            model_version: "1".to_string(),
            labels: Vec::new(),
            labels_file: None,
            ignore_labels: vec![
                "BENIGN".to_string(),
                "SAFE".to_string(),
                "NORMAL".to_string(),
                "NON_SENSITIVE".to_string(),
            ],
            max_seq_len: 256,
            confidence_threshold: 0.5,
            lowercase: true,
        }
    }
}

impl ClassifierSection {
    pub fn gate(&self) -> ClassifierGate {
        ClassifierGate::new(self.trigger, self.min_rule_confidence)
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    pub agent: AgentSection,
    pub detect: DetectSection,
    pub policy: PolicySection,
    pub audit: AuditSection,
    pub classifier: ClassifierSection,
}

impl AgentConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&raw, &path.display().to_string())
    }

    pub fn from_toml_str(raw: &str, source_name: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(raw).map_err(|source| ConfigError::Parse {
            path: source_name.to_string(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let classifier = &self.classifier;
        let confidence = classifier.min_rule_confidence;
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(ConfigError::Invalid(
                "classifier.min_rule_confidence must be within 0..=1".to_string(),
            ));
        }
        if !classifier.confidence_threshold.is_finite()
            || !(0.0..=1.0).contains(&classifier.confidence_threshold)
        {
            return Err(ConfigError::Invalid(
                "classifier.confidence_threshold must be within 0..=1".to_string(),
            ));
        }
        if classifier.max_seq_len < 2 {
            return Err(ConfigError::Invalid(
                "classifier.max_seq_len must be >= 2".to_string(),
            ));
        }
        if classifier.model_id.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "classifier.model_id must not be empty".to_string(),
            ));
        }
        if classifier.model_version.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "classifier.model_version must not be empty".to_string(),
            ));
        }
        if classifier.enabled {
            let missing_path = classifier
                .model_path
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .is_none();
            if missing_path {
                return Err(ConfigError::Invalid(
                    "classifier.model_path is required when classifier is enabled".to_string(),
                ));
            }
            let missing_vocab = classifier
                .vocab_path
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .is_none();
            if missing_vocab {
                return Err(ConfigError::Invalid(
                    "classifier.vocab_path is required when classifier is enabled".to_string(),
                ));
            }
            let has_labels_file = classifier
                .labels_file
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .is_some();
            if classifier.labels.is_empty() && !has_labels_file {
                return Err(ConfigError::Invalid(
                    "classifier.labels or classifier.labels_file is required when classifier is enabled"
                        .to_string(),
                ));
            }
            if classifier.labels.iter().any(|label| label.trim().is_empty()) {
                return Err(ConfigError::Invalid(
                    "classifier.labels must not contain empty entries".to_string(),
                ));
            }
            if !classifier.labels.is_empty() {
                let all_ignored = classifier.labels.iter().all(|label| {
                    classifier
                        .ignore_labels
                        .iter()
                        .any(|ignored| label.trim().eq_ignore_ascii_case(ignored.trim()))
                });
                if all_ignored {
                    return Err(ConfigError::Invalid(
                        "classifier.ignore_labels must not ignore every configured label".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifier_defaults_are_disabled_with_suspicious_egress_gate() {
        let config = AgentConfig::default();
        assert!(!config.classifier.enabled);
        assert_eq!(config.classifier.trigger, ClassifierTrigger::SuspiciousEgress);
        assert_eq!(config.classifier.min_rule_confidence, 0.85);
        assert_eq!(config.classifier.model_id, "onnx-local");
        assert_eq!(config.classifier.model_version, "1");
        assert_eq!(config.classifier.max_seq_len, 256);
        assert_eq!(config.classifier.confidence_threshold, 0.5);
        assert!(config.classifier.lowercase);
        let gate = config.classifier.gate();
        assert_eq!(gate.trigger, ClassifierTrigger::SuspiciousEgress);
        assert_eq!(gate.min_rule_confidence, 0.85);
    }

    #[test]
    fn parses_classifier_section_and_rejects_bad_threshold() {
        let config = AgentConfig::from_toml_str(
            r#"
[classifier]
enabled = true
trigger = "egress"
min_rule_confidence = 0.9
model_path = "/var/lib/leakguard/models/classifier.onnx"
vocab_path = "/var/lib/leakguard/models/vocab.txt"
model_id = "dlp-small"
model_version = "2"
labels = ["BENIGN", "BANK_CARD"]
ignore_labels = ["BENIGN"]
max_seq_len = 128
confidence_threshold = 0.6
lowercase = false
"#,
            "test",
        )
        .unwrap();
        assert!(config.classifier.enabled);
        assert_eq!(config.classifier.trigger, ClassifierTrigger::Egress);
        assert_eq!(config.classifier.min_rule_confidence, 0.9);
        assert_eq!(config.classifier.model_id, "dlp-small");
        assert_eq!(config.classifier.model_version, "2");
        assert_eq!(config.classifier.labels, vec!["BENIGN", "BANK_CARD"]);
        assert_eq!(config.classifier.max_seq_len, 128);
        assert_eq!(config.classifier.confidence_threshold, 0.6);
        assert!(!config.classifier.lowercase);

        let err = AgentConfig::from_toml_str(
            r#"
[classifier]
enabled = true
model_path = "/var/lib/leakguard/models/classifier.onnx"
vocab_path = "/var/lib/leakguard/models/vocab.txt"
labels = ["BENIGN", "BANK_CARD"]
min_rule_confidence = 1.5
"#,
            "test",
        )
        .unwrap_err();
        assert!(err.to_string().contains("min_rule_confidence"));

        let err = AgentConfig::from_toml_str(
            r#"
[classifier]
trigger = "unknown_mode"
"#,
            "test",
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown"));
    }

    #[test]
    fn enabled_classifier_requires_model_vocab_and_labels() {
        let base = r#"
[classifier]
enabled = true
model_path = "/var/lib/leakguard/models/classifier.onnx"
vocab_path = "/var/lib/leakguard/models/vocab.txt"
labels = ["BENIGN", "BANK_CARD"]
ignore_labels = ["BENIGN"]
"#;
        assert!(AgentConfig::from_toml_str(base, "test").is_ok());

        let missing_model = base.replace(
            "model_path = \"/var/lib/leakguard/models/classifier.onnx\"\n",
            "",
        );
        let err = AgentConfig::from_toml_str(&missing_model, "test").unwrap_err();
        assert!(err.to_string().contains("model_path"));

        let missing_vocab = base.replace(
            "vocab_path = \"/var/lib/leakguard/models/vocab.txt\"\n",
            "",
        );
        let err = AgentConfig::from_toml_str(&missing_vocab, "test").unwrap_err();
        assert!(err.to_string().contains("vocab_path"));

        let no_labels = base
            .replace("labels = [\"BENIGN\", \"BANK_CARD\"]", "labels = []")
            .replace("ignore_labels = [\"BENIGN\"]", "");
        let err = AgentConfig::from_toml_str(&no_labels, "test").unwrap_err();
        assert!(err.to_string().contains("labels"));

        let all_ignored = base.replace(
            "ignore_labels = [\"BENIGN\"]",
            "ignore_labels = [\"BENIGN\", \"bank_card\"]",
        );
        let err = AgentConfig::from_toml_str(&all_ignored, "test").unwrap_err();
        assert!(err.to_string().contains("ignore"));

        let bad_threshold = base.replace(
            "ignore_labels = [\"BENIGN\"]",
            "ignore_labels = [\"BENIGN\"]\nconfidence_threshold = 1.2",
        );
        let err = AgentConfig::from_toml_str(&bad_threshold, "test").unwrap_err();
        assert!(err.to_string().contains("confidence_threshold"));
    }
}
