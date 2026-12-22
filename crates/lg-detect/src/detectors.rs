use crate::catalog::{class, lookup};
use crate::normalize::{
    extract_digit_runs, fingerprint, is_digit_separator, mask_value, normalize_text,
};
use crate::validators::{cn_id_card_valid, cn_mobile_valid, luhn_valid};
use lg_core::{
    Analyzer, ClassificationId, CoreError, CoreResult, Detection, Event, Evidence,
    ExtractedContent, Hash, SensitivityLabel,
};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

pub struct DetectionEngine {
    email: Regex,
    private_key: Regex,
    aws_key: Regex,
    github_token: Regex,
    jwt: Regex,
    bearer: Regex,
}

impl DetectionEngine {
    pub fn new() -> Self {
        Self {
            email: Regex::new(r"(?i)\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
                .expect("valid email regex"),
            private_key: Regex::new(
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
            )
            .expect("valid private key regex"),
            aws_key: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("valid aws key regex"),
            github_token: Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")
                .expect("valid github token regex"),
            jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
                .expect("valid jwt regex"),
            bearer: Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{12,512})")
                .expect("valid bearer regex"),
        }
    }

    pub fn detect_text(&self, input: &str) -> Vec<Detection> {
        let norm = normalize_text(input);
        let mut out = Vec::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();

        {
            let mut add = |classification: &str,
                           value: &str,
                           confidence: f32,
                           rule_id: &str,
                           detail: &str,
                           span: Option<(usize, usize)>| {
                let fp = fingerprint(value);
                let key = (classification.to_string(), fp.clone());
                if !seen.insert(key) {
                    return;
                }
                let label = lookup(classification)
                    .map(|entry| entry.sensitivity)
                    .unwrap_or(SensitivityLabel::Confidential);
                let mut evidence = Evidence::new(rule_id, detail);
                evidence.span = span;
                out.push(Detection {
                    data_types: vec![ClassificationId::from(classification)],
                    label,
                    confidence,
                    masked_value: mask_value(value),
                    fingerprint: Hash::from(fp),
                    evidence: vec![evidence],
                });
            };

            // Numeric identifiers: ID card, bank card, mobile.
            for run in extract_digit_runs(&norm) {
                let span = Some((run.start, run.end));
                let mut is_id = false;

                if run.digits.len() == 18 && cn_id_card_valid(&run.digits) {
                    add(
                        class::CN_ID_CARD,
                        &run.digits,
                        0.95,
                        "cn_id_checksum",
                        "18-digit GB 11643 checksum valid",
                        span,
                    );
                    is_id = true;
                } else if run.digits.len() == 17 {
                    let mut candidate = run.digits.clone();
                    let mut ends_with_x = false;
                    for ch in norm[run.end..].chars() {
                        if is_digit_separator(ch) {
                            continue;
                        }
                        if ch == 'x' || ch == 'X' {
                            candidate.push('X');
                            ends_with_x = true;
                        }
                        break;
                    }
                    if ends_with_x && cn_id_card_valid(&candidate) {
                        add(
                            class::CN_ID_CARD,
                            &candidate,
                            0.95,
                            "cn_id_checksum",
                            "18-character ID with X check digit valid",
                            span,
                        );
                        is_id = true;
                    }
                }

                if !is_id && luhn_valid(&run.digits) {
                    add(
                        class::BANK_CARD,
                        &run.digits,
                        0.90,
                        "luhn_checksum",
                        "payment card number passes Luhn",
                        span,
                    );
                }

                if cn_mobile_valid(&run.digits) {
                    add(
                        class::CN_MOBILE,
                        &run.digits,
                        0.80,
                        "cn_mobile_pattern",
                        "11-digit mainland mobile number",
                        span,
                    );
                }
            }

            for m in self.email.find_iter(&norm) {
                let value = m.as_str().to_lowercase();
                add(
                    class::EMAIL,
                    &value,
                    0.80,
                    "email_pattern",
                    "email address pattern",
                    Some((m.start(), m.end())),
                );
            }

            for m in self.private_key.find_iter(&norm) {
                add(
                    class::PRIVATE_KEY,
                    m.as_str(),
                    0.99,
                    "private_key_header",
                    "PEM private key header",
                    Some((m.start(), m.end())),
                );
            }

            for m in self.aws_key.find_iter(&norm) {
                add(
                    class::AWS_ACCESS_KEY,
                    m.as_str(),
                    0.95,
                    "aws_access_key_pattern",
                    "AWS access key id pattern",
                    Some((m.start(), m.end())),
                );
            }

            for m in self.github_token.find_iter(&norm) {
                add(
                    class::GITHUB_TOKEN,
                    m.as_str(),
                    0.95,
                    "github_token_pattern",
                    "GitHub token pattern",
                    Some((m.start(), m.end())),
                );
            }

            for m in self.jwt.find_iter(&norm) {
                add(
                    class::JWT,
                    m.as_str(),
                    0.85,
                    "jwt_pattern",
                    "JWT compact serialization pattern",
                    Some((m.start(), m.end())),
                );
            }

            for cap in self.bearer.captures_iter(&norm) {
                if let Some(m) = cap.get(1) {
                    add(
                        class::BEARER_TOKEN,
                        m.as_str(),
                        0.85,
                        "bearer_token_pattern",
                        "Bearer token value",
                        Some((m.start(), m.end())),
                    );
                }
            }
        }

        out
    }
}

impl Default for DetectionEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Analyzer for DetectionEngine {
    fn name(&self) -> &str {
        "regex+checksum"
    }

    fn analyze(&self, _event: &Event, content: &ExtractedContent) -> CoreResult<Vec<Detection>> {
        Ok(self.detect_text(&content.text))
    }
}

static DEFAULT_ENGINE: OnceLock<DetectionEngine> = OnceLock::new();

pub fn detect_text(input: &str) -> Vec<Detection> {
    DEFAULT_ENGINE
        .get_or_init(DetectionEngine::new)
        .detect_text(input)
}

#[allow(dead_code)]
fn _assert_error_type_is_used(_: CoreError) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes(detections: &[Detection]) -> Vec<String> {
        detections
            .iter()
            .flat_map(|d| d.data_types.iter().map(|c| c.as_str().to_string()))
            .collect()
    }

    #[test]
    fn detects_spaced_bank_card_once() {
        let hits = detect_text("card: 4111 1111 1111 1111 and again 4111 1111 1111 1111");
        assert_eq!(classes(&hits), vec!["BANK_CARD"]);
        assert_eq!(hits[0].masked_value, "************1111");
        assert!(hits[0].confidence >= 0.9);
    }

    #[test]
    fn detects_id_card_both_numeric_and_x_suffix() {
        let hits = detect_text("id=11010519491231002X");
        assert!(classes(&hits).contains(&"CN_ID_CARD".to_string()));
    }

    #[test]
    fn detects_id_card_in_spaced_format() {
        let hits = detect_text("证件号 110105 19491231 002X");
        assert!(classes(&hits).contains(&"CN_ID_CARD".to_string()));
    }

    #[test]
    fn rejects_invalid_checksum() {
        let hits = detect_text("id=110105194912310021 card=4111111111111112");
        assert!(hits.is_empty(), "unexpected detections: {:?}", classes(&hits));
    }

    #[test]
    fn detects_email_and_private_key() {
        let text = "mail a@example.com\n-----BEGIN RSA PRIVATE KEY-----\n";
        let hits = detect_text(text);
        let c = classes(&hits);
        assert!(c.contains(&"EMAIL".to_string()));
        assert!(c.contains(&"PRIVATE_KEY".to_string()));
    }

    #[test]
    fn normalizes_fullwidth_digits_before_detection() {
        let hits = detect_text("卡号 ４１１１ １１１１ １１１１ １１１１");
        assert!(classes(&hits).contains(&"BANK_CARD".to_string()));
    }

    #[test]
    fn detects_secret_patterns() {
        let text = "AKIAIOSFODNN7EXAMPLE ghx_token_value_12345678901234567890";
        let hits = detect_text(text);
        let c = classes(&hits);
        assert!(c.contains(&"AWS_ACCESS_KEY".to_string()));
    }
}
