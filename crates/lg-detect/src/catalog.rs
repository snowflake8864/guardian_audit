use lg_core::{CatalogEntry, ClassificationId, DetectionMode, Family, SensitivityLabel};

pub mod class {
    pub const CN_ID_CARD: &str = "CN_ID_CARD";
    pub const BANK_CARD: &str = "BANK_CARD";
    pub const CN_MOBILE: &str = "CN_MOBILE";
    pub const EMAIL: &str = "EMAIL";
    pub const PRIVATE_KEY: &str = "PRIVATE_KEY";
    pub const AWS_ACCESS_KEY: &str = "AWS_ACCESS_KEY";
    pub const GITHUB_TOKEN: &str = "GITHUB_TOKEN";
    pub const JWT: &str = "JWT";
    pub const BEARER_TOKEN: &str = "BEARER_TOKEN";
}

pub fn catalog() -> Vec<CatalogEntry> {
    let entry = |classification: &str,
                 family: Family,
                 sensitivity: SensitivityLabel,
                 base_confidence: u8,
                 frameworks: &[&str],
                 detection_mode: DetectionMode| CatalogEntry {
        classification: ClassificationId::from(classification),
        family,
        sensitivity,
        base_confidence,
        frameworks: frameworks.iter().map(|s| s.to_string()).collect(),
        detection_mode,
    };

    vec![
        entry(
            class::CN_ID_CARD,
            Family::Pii,
            SensitivityLabel::Confidential,
            90,
            &["PIPL", "GB/T 35273"],
            DetectionMode::Checksum,
        ),
        entry(
            class::BANK_CARD,
            Family::Financial,
            SensitivityLabel::Confidential,
            90,
            &["PIPL", "PCI-DSS"],
            DetectionMode::Checksum,
        ),
        entry(
            class::CN_MOBILE,
            Family::Pii,
            SensitivityLabel::Confidential,
            75,
            &["PIPL", "GB/T 35273"],
            DetectionMode::Pattern,
        ),
        entry(
            class::EMAIL,
            Family::Pii,
            SensitivityLabel::Internal,
            70,
            &["PIPL", "GB/T 35273"],
            DetectionMode::Pattern,
        ),
        entry(
            class::PRIVATE_KEY,
            Family::Credential,
            SensitivityLabel::Secret,
            99,
            &["PIPL", "PCI-DSS"],
            DetectionMode::Pattern,
        ),
        entry(
            class::AWS_ACCESS_KEY,
            Family::Credential,
            SensitivityLabel::Secret,
            95,
            &["PIPL", "PCI-DSS"],
            DetectionMode::Pattern,
        ),
        entry(
            class::GITHUB_TOKEN,
            Family::Credential,
            SensitivityLabel::Secret,
            95,
            &["PIPL", "PCI-DSS"],
            DetectionMode::Pattern,
        ),
        entry(
            class::JWT,
            Family::Credential,
            SensitivityLabel::Confidential,
            80,
            &["PIPL"],
            DetectionMode::Pattern,
        ),
        entry(
            class::BEARER_TOKEN,
            Family::Credential,
            SensitivityLabel::Confidential,
            80,
            &["PIPL"],
            DetectionMode::Pattern,
        ),
    ]
}

pub fn lookup(classification: &str) -> Option<CatalogEntry> {
    catalog()
        .into_iter()
        .find(|entry| entry.classification.as_str() == classification)
}
