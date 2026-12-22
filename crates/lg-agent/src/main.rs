use leakguard_agent::config::{AgentConfig, RunMode};
use leakguard_agent::extract::TextFileExtractor;
use leakguard_agent::pipeline::Pipeline;
use leakguard_agent::responder::LocalResponder;
use leakguard_agent::scan::FileSystemCollector;
use lg_audit::{verify_chain, AuditChain};
use lg_core::{Collector, Extractor, HostId};
use lg_detect::DetectionEngine;
use lg_policy::{load_policy_dir, DefaultPolicyEngine};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const DEFAULT_CONFIG_PATH: &str = "/etc/leakguard/config.toml";
const DEFAULT_AUDIT_PATH: &str = "leakguard-audit.jsonl";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_help();
        return ExitCode::SUCCESS;
    }

    match args[1].as_str() {
        "scan" => cmd_scan(&args[2..]),
        "verify-audit" => cmd_verify(&args[2..]),
        "help" | "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown command: {other}");
            print_help();
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!(
        "leakguard-agent {}\n\nUSAGE:\n  leakguard-agent scan <path> [--config <file>] [--audit <file>]\n  leakguard-agent verify-audit <file>\n  leakguard-agent help\n\nMODES:\n  observe (default): detect + audit only, never enforce\n  protect: real enforcement will be added in a later phase",
        env!("CARGO_PKG_VERSION")
    );
}

struct ScanArgs {
    path: Option<String>,
    config: Option<String>,
    audit: Option<String>,
}

fn parse_scan_args(args: &[String]) -> Result<ScanArgs, String> {
    let mut parsed = ScanArgs {
        path: None,
        config: None,
        audit: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                parsed.config = Some(args.get(i).ok_or("missing value for --config")?.clone());
            }
            "--audit" => {
                i += 1;
                parsed.audit = Some(args.get(i).ok_or("missing value for --audit")?.clone());
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown option: {value}"));
            }
            value => {
                if parsed.path.is_some() {
                    return Err(format!("unexpected extra argument: {value}"));
                }
                parsed.path = Some(value.to_string());
            }
        }
        i += 1;
    }
    Ok(parsed)
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let parsed = match parse_scan_args(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("argument error: {error}");
            return ExitCode::from(2);
        }
    };
    let root = match parsed.path {
        Some(path) => PathBuf::from(path),
        None => {
            eprintln!("missing scan path");
            return ExitCode::from(2);
        }
    };

    match run_scan(&root, parsed.config.as_deref(), parsed.audit.as_deref()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("scan failed: {error}");
            ExitCode::from(2)
        }
    }
}

fn run_scan(root: &Path, config_override: Option<&str>, audit_override: Option<&str>) -> Result<ExitCode, String> {
    let config = resolve_config(config_override)?;

    let policies = match config.policy.dir.as_deref() {
        Some(dir) => load_policy_dir(Path::new(dir)).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let policy_engine = if policies.is_empty() {
        DefaultPolicyEngine::with_defaults()
    } else {
        DefaultPolicyEngine::new(policies).map_err(|e| e.to_string())?
    };

    let audit_path = audit_override
        .map(PathBuf::from)
        .or_else(|| config.audit.path.as_ref().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_AUDIT_PATH));

    let host = HostId::from(
        config
            .agent
            .host
            .clone()
            .unwrap_or_else(local_hostname),
    );

    let collector = FileSystemCollector::new(root.to_path_buf(), host);
    let events = collector.collect().map_err(|e| e.to_string())?;

    let extractor = TextFileExtractor::new(config.detect.max_file_bytes);
    let analyzer = DetectionEngine::new();
    let responder = LocalResponder::new(config.agent.mode);
    let mut audit = AuditChain::open(&audit_path).map_err(|e| e.to_string())?;

    let mut inspected = 0usize;
    let mut findings = 0usize;
    let mut audited = 0usize;
    let mut errors = 0usize;

    for event in &events {
        if !extractor.supports(&event.content) {
            continue;
        }
        inspected += 1;
        let mut pipeline = Pipeline::new(
            &extractor,
            &analyzer,
            &policy_engine,
            &responder,
            &mut audit,
            None,
        );
        match pipeline.process(event) {
            Ok(outcome) => {
                findings += outcome.detections.len();
                if outcome.audited {
                    audited += 1;
                }
                let path = event.object.path.as_deref().unwrap_or("-");
                if outcome.detections.is_empty() {
                    println!("OK path={} action={:?}", path, outcome.decision.action);
                } else {
                    for detection in &outcome.detections {
                        let class = detection
                            .data_types
                            .first()
                            .map(|c| c.as_str())
                            .unwrap_or("UNKNOWN");
                        println!(
                            "DETECT path={} classification={} confidence={:.2} masked={} action={:?} policy={}",
                            path,
                            class,
                            detection.confidence,
                            detection.masked_value,
                            outcome.decision.action,
                            outcome
                                .decision
                                .policy_id
                                .as_ref()
                                .map(|p| p.as_str())
                                .unwrap_or("-")
                        );
                    }
                    if !outcome.outcome.executed {
                        println!(
                            "ENFORCE_SKIPPED path={} action={:?} detail={}",
                            path,
                            outcome.decision.action,
                            outcome.outcome.detail.as_deref().unwrap_or("-")
                        );
                    }
                }
            }
            Err(error) => {
                errors += 1;
                eprintln!("ERROR path={} {}", event.object.path.as_deref().unwrap_or("-"), error);
            }
        }
    }

    println!(
        "SUMMARY scanned={} inspected={} findings={} audited={} errors={} audit={}",
        events.len(),
        inspected,
        findings,
        audited,
        errors,
        audit_path.display()
    );

    if errors > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn resolve_config(config_override: Option<&str>) -> Result<AgentConfig, String> {
    if let Some(path) = config_override {
        return AgentConfig::load(Path::new(path)).map_err(|e| e.to_string());
    }
    let default = Path::new(DEFAULT_CONFIG_PATH);
    if default.exists() {
        return AgentConfig::load(default).map_err(|e| e.to_string());
    }
    Ok(AgentConfig::default())
}

fn cmd_verify(args: &[String]) -> ExitCode {
    let path = match args.first() {
        Some(path) if !path.starts_with('-') => Path::new(path),
        _ => {
            eprintln!("usage: leakguard-agent verify-audit <file>");
            return ExitCode::from(2);
        }
    };
    match verify_chain(path) {
        Ok(report) => {
            println!(
                "AUDIT_OK records={} head_hash={}",
                report.records, report.head_hash
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("AUDIT_INVALID {}", error);
            ExitCode::from(1)
        }
    }
}

fn local_hostname() -> String {
    if let Ok(content) = std::fs::read_to_string("/etc/hostname") {
        let name = content.trim();
        if !name.is_empty() {
            return name.to_string();
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "local".to_string())
}

#[allow(dead_code)]
fn _run_mode_is_used(_: RunMode) {}
