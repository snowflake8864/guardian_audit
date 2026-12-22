use crate::catalog::class;
use lg_core::{Channel, Detection, RiskAssessment};
use std::collections::BTreeSet;

pub fn assess_risk(path: Option<&str>, channel: Channel, detections: &[Detection]) -> RiskAssessment {
    if detections.is_empty() {
        return RiskAssessment::default();
    }

    let mut score: u32 = 0;
    let mut reasons = Vec::new();
    let mut tags = BTreeSet::new();
    let mut seen_classes = BTreeSet::new();

    for detection in detections {
        for dt in &detection.data_types {
            if seen_classes.insert(dt.as_str().to_string()) {
                score += class_weight(dt.as_str());
                reasons.push(format!("classification:{}", dt.as_str()));
            }
        }
    }

    if seen_classes.len() >= 2 {
        score += 10;
        tags.insert("co_occurrence".to_string());
        reasons.push("multiple sensitive classes co-occur".to_string());
    }

    if let Some(path) = path {
        let lower = path.to_lowercase();
        let file_name = lower.rsplit('/').next().unwrap_or(&lower);

        const NAME_SIGNALS: &[&str] = &[
            "payroll", "salary", "customer", "client", "employee", "credentials", "password",
            "secret", "api_key", "finance", "financial", "bank", "payment", "personal", "pii",
            "database", "dump", "backup", "工资", "薪资", "客户", "员工", "财务", "银行", "密码",
            "密钥", "身份证", "个人信息", "合同", "名单",
        ];
        if NAME_SIGNALS.iter().any(|keyword| lower.contains(keyword)) {
            score += 15;
            tags.insert("sensitive_filename".to_string());
            reasons.push("sensitive filename keyword".to_string());
        }

        if let Some(ext) = file_name.rsplit('.').next() {
            const HIGH_VALUE: &[&str] = &["env", "pem", "key", "pfx", "p12", "kdbx", "sql", "dump", "bak"];
            if HIGH_VALUE.contains(&ext) {
                score += 15;
                tags.insert("high_value_extension".to_string());
                reasons.push(format!("high value extension: .{}", ext));
            }
        }
    }

    if detections.len() >= 10 {
        score += 5;
        tags.insert("bulk_data".to_string());
        reasons.push("bulk detections (>=10)".to_string());
    }
    if detections.len() >= 50 {
        score += 10;
        tags.insert("mass_data".to_string());
        reasons.push("mass detections (>=50)".to_string());
    }

    match channel {
        Channel::Usb => {
            score += 5;
            tags.insert("channel:usb".to_string());
        }
        Channel::Network => {
            tags.insert("channel:network".to_string());
        }
        _ => {}
    }

    RiskAssessment {
        score: score.min(100) as u8,
        reasons,
        tags: tags.into_iter().collect(),
    }
}

fn class_weight(class_name: &str) -> u32 {
    if class_name == class::PRIVATE_KEY {
        45
    } else if class_name == class::AWS_ACCESS_KEY || class_name == class::GITHUB_TOKEN {
        40
    } else if class_name == class::BANK_CARD || class_name == class::CN_ID_CARD {
        35
    } else if class_name == class::JWT || class_name == class::BEARER_TOKEN {
        30
    } else if class_name == class::CN_MOBILE {
        15
    } else if class_name == class::EMAIL {
        12
    } else {
        20
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::detect_text;

    #[test]
    fn multi_class_raises_risk_and_tags_co_occurrence() {
        let hits = detect_text("id=11010519491231002X card=4111111111111111");
        let risk = assess_risk(Some("/data/customers/export.txt"), Channel::Usb, &hits);
        assert!(risk.tags.contains(&"co_occurrence".to_string()));
        assert!(risk.tags.contains(&"sensitive_filename".to_string()));
        assert!(risk.score >= 60);
    }

    #[test]
    fn high_value_extension_is_tagged() {
        let hits = detect_text("AKIAIOSFODNN7EXAMPLE");
        let risk = assess_risk(Some("/app/.env"), Channel::Fs, &hits);
        assert!(risk.tags.contains(&"high_value_extension".to_string()));
    }

    #[test]
    fn empty_detections_produce_zero_risk() {
        let risk = assess_risk(Some("/tmp/a.txt"), Channel::Fs, &[]);
        assert_eq!(risk.score, 0);
        assert!(risk.reasons.is_empty());
    }
}
