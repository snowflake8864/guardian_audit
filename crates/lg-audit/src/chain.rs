use crate::error::AuditError;
use lg_core::{AuditRecord, AuditSink, CoreError};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Genesis previous-hash for the first audit record.
pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub records: usize,
    pub head_hash: String,
}

/// Append-only audit chain. A single chain instance should be the only writer.
pub struct AuditChain {
    path: PathBuf,
    last_hash: String,
}

impl AuditChain {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let last_hash = if path.exists() {
            let content = fs::read_to_string(&path)?;
            match content.lines().rev().find(|line| !line.trim().is_empty()) {
                Some(line) => {
                    let record: AuditRecord = serde_json::from_str(line)?;
                    record.hash
                }
                None => GENESIS_HASH.to_string(),
            }
        } else {
            GENESIS_HASH.to_string()
        };

        Ok(Self { path, last_hash })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }

    pub fn append(&mut self, mut record: AuditRecord) -> Result<AuditRecord, AuditError> {
        record.prev_hash = self.last_hash.clone();
        record.hash.clear();
        record.hash = compute_hash(&record)?;

        let line = serde_json::to_string(&record)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", line)?;
        file.flush()?;

        self.last_hash = record.hash.clone();
        Ok(record)
    }
}

impl AuditSink for AuditChain {
    fn write(&mut self, record: &mut AuditRecord) -> Result<(), CoreError> {
        let written = self
            .append(record.clone())
            .map_err(|error| CoreError::Audit(error.to_string()))?;
        *record = written;
        Ok(())
    }
}

/// Compute the record hash over canonical JSON with the hash field cleared.
pub fn compute_hash(record: &AuditRecord) -> Result<String, AuditError> {
    let mut canonical = record.clone();
    canonical.hash.clear();
    let json = serde_json::to_vec(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(&json);
    Ok(hex::encode(hasher.finalize()))
}

/// Verify an audit chain file end to end.
pub fn verify_chain(path: &Path) -> Result<VerifyReport, AuditError> {
    let content = fs::read_to_string(path)?;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0usize;

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        let record: AuditRecord = serde_json::from_str(line).map_err(|error| {
            AuditError::ChainBroken {
                line: line_no,
                reason: format!("invalid json: {}", error),
            }
        })?;
        if record.prev_hash != expected_prev {
            return Err(AuditError::ChainBroken {
                line: line_no,
                reason: format!(
                    "prev_hash mismatch (expected {}, got {})",
                    expected_prev, record.prev_hash
                ),
            });
        }
        let expected_hash = compute_hash(&record)?;
        if record.hash != expected_hash {
            return Err(AuditError::ChainBroken {
                line: line_no,
                reason: "hash mismatch (record tampered)".to_string(),
            });
        }
        expected_prev = record.hash.clone();
        count += 1;
    }

    Ok(VerifyReport {
        records: count,
        head_hash: expected_prev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lg_core::{
        Action, AuditFinding, Channel, ClassificationId, EnforcementMode, EventId, Hash, HostId,
        Operation, PolicyId, ResponseLevel,
    };

    fn sample_record(event_id: &str) -> AuditRecord {
        AuditRecord {
            schema_version: lg_core::SCHEMA_VERSION,
            event_id: EventId::from(event_id),
            ts_millis: 1_700_000_000_000,
            host: HostId::from("host-a"),
            uid: 1000,
            user: Some("alice".to_string()),
            pid: 42,
            exe: Some("/usr/bin/leakguard-agent".to_string()),
            operation: Operation::Read,
            channel: Channel::Fs,
            object_path: Some("/tmp/a.txt".to_string()),
            object_hash: Some("object-hash".to_string()),
            findings: vec![AuditFinding {
                classification: ClassificationId::from("BANK_CARD"),
                confidence: 0.9,
                masked_value: "****1111".to_string(),
                fingerprint: Hash::from("fp-1"),
            }],
            risk_score: 35,
            risk_reasons: vec!["classification:BANK_CARD".to_string()],
            context_tags: vec![],
            level: ResponseLevel::L1,
            action: Action::Alert,
            enforcement_mode: EnforcementMode::Reactive,
            blocked: false,
            enforcement_error: None,
            degrade: false,
            policy_id: Some(PolicyId::from("p1")),
            policy_version: Some(1),
            model_version: None,
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn appends_and_verifies_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");

        let mut chain = AuditChain::open(&path).unwrap();
        let first = chain.append(sample_record("e1")).unwrap();
        let second = chain.append(sample_record("e2")).unwrap();
        assert_eq!(first.prev_hash, GENESIS_HASH);
        assert_eq!(second.prev_hash, first.hash);
        assert_eq!(chain.last_hash(), second.hash.as_str());

        let report = verify_chain(&path).unwrap();
        assert_eq!(report.records, 2);
        assert_eq!(report.head_hash, second.hash);
    }

    #[test]
    fn reopens_and_continues_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");

        let second_hash = {
            let mut chain = AuditChain::open(&path).unwrap();
            chain.append(sample_record("e1")).unwrap();
            chain.append(sample_record("e2")).unwrap().hash
        };

        let mut reopened = AuditChain::open(&path).unwrap();
        assert_eq!(reopened.last_hash(), second_hash.as_str());
        let third = reopened.append(sample_record("e3")).unwrap();
        assert_eq!(third.prev_hash, second_hash);
        assert_eq!(verify_chain(&path).unwrap().records, 3);
    }

    #[test]
    fn detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        {
            let mut chain = AuditChain::open(&path).unwrap();
            chain.append(sample_record("e1")).unwrap();
            chain.append(sample_record("e2")).unwrap();
        }

        let content = fs::read_to_string(&path).unwrap();
        let tampered = content.replacen("****1111", "****2222", 1);
        fs::write(&path, tampered).unwrap();

        let error = verify_chain(&path).unwrap_err();
        assert!(matches!(error, AuditError::ChainBroken { .. }));
    }

    #[test]
    fn detects_broken_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        {
            let mut chain = AuditChain::open(&path).unwrap();
            chain.append(sample_record("e1")).unwrap();
            chain.append(sample_record("e2")).unwrap();
        }

        let content = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(String::from).collect();
        let mut record: AuditRecord = serde_json::from_str(&lines[1]).unwrap();
        record.prev_hash = "ff".repeat(32);
        lines[1] = serde_json::to_string(&record).unwrap();
        fs::write(&path, lines.join("\n") + "\n").unwrap();

        assert!(matches!(
            verify_chain(&path).unwrap_err(),
            AuditError::ChainBroken { .. }
        ));
    }
}
