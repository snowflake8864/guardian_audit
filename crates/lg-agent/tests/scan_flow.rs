use lg_audit::verify_chain;
use lg_core::AuditRecord;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const POLICY_ALERT: &str = r#"
[[policy]]
id = "sensitive-alert"
version = 1
priority = 100
match = { classifications = ["CN_ID_CARD", "BANK_CARD"], min_confidence = 0.8 }
response = { level = "L1", action = "Alert", enforcement_mode = "reactive" }
"#;

const POLICY_BLOCK: &str = r#"
[[policy]]
id = "sensitive-block"
version = 1
priority = 100
match = { classifications = ["CN_ID_CARD", "BANK_CARD"], min_confidence = 0.8 }
response = { level = "L2", action = "Block", enforcement_mode = "reactive" }
"#;

struct Fixture {
    _dir: tempfile::TempDir,
    data_dir: PathBuf,
    audit: PathBuf,
    config: PathBuf,
}

fn fixture(policy_toml: &str, mode: &str) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(
        data_dir.join("customer_list.txt"),
        "id=11010519491231002X\ncard=4111 1111 1111 1111\n",
    )
    .unwrap();

    let policy_dir = dir.path().join("policies.d");
    fs::create_dir_all(&policy_dir).unwrap();
    fs::write(policy_dir.join("sensitive.toml"), policy_toml).unwrap();

    let audit = dir.path().join("audit.jsonl");
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        format!(
            "[agent]\nmode = \"{}\"\n[detect]\nmax_file_bytes = 1048576\n[policy]\ndir = \"{}\"\n[audit]\npath = \"{}\"\n",
            mode,
            policy_dir.display(),
            audit.display()
        ),
    )
    .unwrap();

    Fixture {
        _dir: dir,
        data_dir,
        audit,
        config,
    }
}

fn run_scan(fx: &Fixture) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_leakguard-agent"))
        .args([
            "scan",
            fx.data_dir.to_str().unwrap(),
            "--config",
            fx.config.to_str().unwrap(),
        ])
        .output()
        .unwrap()
}

#[test]
fn observe_scan_detects_masks_and_writes_verifiable_audit() {
    let fx = fixture(POLICY_ALERT, "observe");
    let output = run_scan(&fx);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("DETECT"), "stdout: {}", stdout);
    assert!(stdout.contains("CN_ID_CARD"), "stdout: {}", stdout);
    assert!(stdout.contains("BANK_CARD"), "stdout: {}", stdout);

    let audit_text = fs::read_to_string(&fx.audit).unwrap();
    assert!(!audit_text.contains("11010519491231002X"));
    assert!(!audit_text.contains("4111111111111111"));
    assert!(!audit_text.contains("4111 1111 1111 1111"));
    assert!(audit_text.contains("002X"));
    assert!(audit_text.contains("****1111"));

    let records: Vec<AuditRecord> = audit_text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 1);
    let classes: Vec<String> = records[0]
        .findings
        .iter()
        .map(|f| f.classification.as_str().to_string())
        .collect();
    assert!(classes.contains(&"CN_ID_CARD".to_string()));
    assert!(classes.contains(&"BANK_CARD".to_string()));
    assert!(!records[0].blocked);
    assert_eq!(
        records[0].policy_id.as_ref().map(|p| p.as_str()),
        Some("sensitive-alert")
    );

    let report = verify_chain(&fx.audit).unwrap();
    assert_eq!(report.records, 1);

    let verify = Command::new(env!("CARGO_BIN_EXE_leakguard-agent"))
        .args(["verify-audit", fx.audit.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(verify.status.success());

    let tampered = audit_text.replacen("****1111", "****9999", 1);
    fs::write(&fx.audit, tampered).unwrap();
    let verify_bad = Command::new(env!("CARGO_BIN_EXE_leakguard-agent"))
        .args(["verify-audit", fx.audit.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!verify_bad.status.success());
}

#[test]
fn block_policy_in_observe_mode_is_not_enforced() {
    let fx = fixture(POLICY_BLOCK, "observe");
    let output = run_scan(&fx);
    assert!(output.status.success());

    let audit_text = fs::read_to_string(&fx.audit).unwrap();
    let record: AuditRecord = serde_json::from_str(audit_text.lines().next().unwrap()).unwrap();
    assert!(!record.blocked);
    assert!(record
        .enforcement_error
        .as_deref()
        .unwrap_or("")
        .contains("skipped"));
}

#[test]
fn block_policy_in_protect_mode_reports_not_implemented() {
    let fx = fixture(POLICY_BLOCK, "protect");
    let output = run_scan(&fx);
    assert!(output.status.success());

    let audit_text = fs::read_to_string(&fx.audit).unwrap();
    let record: AuditRecord = serde_json::from_str(audit_text.lines().next().unwrap()).unwrap();
    assert!(!record.blocked);
    assert_eq!(
        record.enforcement_error.as_deref(),
        Some("enforcement_not_implemented")
    );
}
