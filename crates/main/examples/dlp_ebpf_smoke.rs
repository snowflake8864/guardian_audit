//! Manual smoke test for the real eBPF -> path -> user-space read -> detect -> audit flow.
//!
//! Run with root (needs BPF LSM and bpffs):
//!   sudo ./target/debug/examples/dlp_ebpf_smoke
//!
//! It temporarily:
//!   1. loads bpf_arch/<arch>/file_agent.bpf.o (only the file agent),
//!   2. attaches the file LSM hooks (monitor mode for one temp dir),
//!   3. writes one dir_policy for the temp dir,
//!   4. triggers a child 'cat' on a test file,
//!   5. consumes the ringbuf FileEvent through LegacyEbpfAdapter::bridge,
//!   6. reads the path, detects BANK_CARD, writes a hash-chained audit record,
//!   7. verifies the audit chain and exits (BPF links are released on process exit).
//!
//! Do not run on a production host with an active agent; prefer a test VM.

use common::backend::SecurityBackend;
use ebpf_backend::{capability::EbpfCapability, EbpfBackend};
use lg_audit::{verify_chain, AuditChain};
use lg_backend::legacy::LegacyEbpfAdapter;
use lg_core::{BackendKind, Extractor};
use lg_detect::DetectionEngine;
use lg_policy::DefaultPolicyEngine;
use leakguard_agent::config::RunMode;
use leakguard_agent::extract::TextFileExtractor;
use leakguard_agent::pipeline::Pipeline;
use leakguard_agent::responder::LocalResponder;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn default_bpf_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("LEAKGUARD_BPF_DIR") {
        return PathBuf::from(dir);
    }
    let arch = std::env::consts::ARCH;
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../bpf_arch")
        .join(arch)
}

fn run() -> Result<(), String> {
    let cap = EbpfCapability::check();
    if !cap.all_ok() {
        return Err(format!(
            "eBPF prerequisites not met: kernel_version={} btf={} bpffs={} fail_reasons={:?}",
            cap.kernel_version,
            cap.btf_ok,
            cap.bpf_fs_ok,
            cap.fail_reasons()
        ));
    }
    if !cap.bpf_lsm_ok {
        return Err(format!(
            "BPF LSM is not enabled (lsm= must include bpf): warnings={:?}",
            cap.warnings()
        ));
    }

    let bpf_dir = default_bpf_dir();
    let file_agent = bpf_dir.join("file_agent.bpf.o");
    if !file_agent.exists() {
        return Err(format!(
            "file_agent.bpf.o not found at {} (set LEAKGUARD_BPF_DIR)",
            file_agent.display()
        ));
    }
    println!("[smoke] loading eBPF from {}", bpf_dir.display());

    let ebpf = Arc::new(
        EbpfBackend::new(
            bpf_dir.to_str().ok_or("non-utf8 bpf dir")?,
            true,  // file_enabled
            true,  // file_switch
            false, // file_protect (monitor mode)
            false, // tamper_dir_guard
            false, // proc_enabled
            false, // proc_switch
            false, // syslog_process_switch
            false, // proc_protect
            false, // extortion_switch
            false, // extortion_protect
            false, // net_enabled
            false, // dns_switch
            false, // dns_audit_switch
            "lo", "xdp", 0u32,
        )
        .map_err(|e| format!("EbpfBackend::new failed: {e}"))?,
    );

    let adapter = Arc::new(LegacyEbpfAdapter::new());
    adapter.install_on_ebpf_backend(&ebpf);
    ebpf.init()
        .map_err(|e| format!("EbpfBackend::init failed: {e}"))?;

    let base = std::env::temp_dir().join(format!("leakguard-dlp-smoke-{}", std::process::id()));
    let watch_dir = base.join("watch");
    fs::create_dir_all(&watch_dir).map_err(|e| format!("create watch dir: {e}"))?;
    let target_file = watch_dir.join("customer_list.txt");
    fs::write(
        &target_file,
        "银行卡: 4111 1111 1111 1111\n身份证: 11010519491231002X\n",
    )
    .map_err(|e| format!("write test file: {e}"))?;
    let audit_path = base.join("audit.jsonl");

    // Publish a tamper/monitor DirPolicy for the watch directory (rule type=2,
    // protect_rw=31 = read/write/delete/rename/create). Global file mode is
    // monitor (file_protect=false), so access is observed but not blocked.
    let watch_str = watch_dir.to_str().ok_or("non-utf8 watch path")?;
    let pattern = format!(
        "name=DlpSmoke,type=2,key={},depth={},isnot_extend=1\n",
        watch_str,
        watch_str.len()
    );
    let rule = "target=DlpSmoke,pattern=DlpSmoke,action=3,type=2,protect_rw=31,level=1\n";
    ebpf.write_dpi_file_patterns(&pattern, false, false)
        .map_err(|e| format!("write_dpi_file_patterns failed: {e}"))?;
    ebpf.write_dpi_rules(rule, false)
        .map_err(|e| format!("write_dpi_rules failed: {e}"))?;
    ebpf.write_dpi_file_patterns("", false, true)
        .map_err(|e| format!("commit DPI policy failed: {e}"))?;
    println!("[smoke] dir policy written for {}", watch_dir.display());

    ebpf.start_file_event_reader();
    let bridge = adapter.bridge();

    let extractor = TextFileExtractor::new(1_048_576);
    let analyzer = DetectionEngine::new();
    let policy = DefaultPolicyEngine::with_defaults();
    let responder = LocalResponder::new(RunMode::Observe);
    let mut audit = AuditChain::open(&audit_path).map_err(|e| format!("open audit: {e}"))?;
    let mut pipeline = Pipeline::new(
        &extractor,
        &analyzer,
        &policy,
        &responder,
        &mut audit,
        Some("ebpf-smoke".to_string()),
    );

    // Trigger a non-agent child process to open the watched file.
    let status = std::process::Command::new("cat")
        .arg(&target_file)
        .output()
        .map_err(|e| format!("spawn cat failed: {e}"))?;
    println!(
        "[smoke] triggered child process open: cat exit={}",
        status.status.success()
    );

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut detected = false;
    let mut events_seen = 0usize;
    while Instant::now() < deadline && !detected {
        let events = bridge.poll_events(16);
        if events.is_empty() {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        for event in events {
            events_seen += 1;
            println!(
                "[smoke] DLP event id={} channel={:?} op={:?} path={:?} source={:?}",
                event.id,
                event.channel,
                event.operation,
                event.object.path,
                event.context.extra.get("source")
            );
            if !extractor.supports(&event.content) {
                println!("[smoke] skipped unsupported content");
                continue;
            }
            match pipeline.process(&event) {
                Ok(outcome) => {
                    if !outcome.detections.is_empty() {
                        detected = true;
                        let classes: Vec<&str> = outcome
                            .detections
                            .iter()
                            .flat_map(|d| d.data_types.iter().map(|c| c.as_str()))
                            .collect();
                        println!(
                            "[smoke] DETECT classes={:?} risk={} action={:?} blocked={}",
                            classes,
                            outcome.risk.score,
                            outcome.decision.action,
                            outcome.outcome.blocked
                        );
                        break;
                    }
                }
                Err(e) => println!("[smoke] pipeline error: {e}"),
            }
        }
    }

    ebpf.clear_dlp_event_tap();
    drop(pipeline);

    if !detected {
        return Err(format!(
            "no DLP detection within 8s (events_seen={}). Check BPF LSM/file_agent load logs above.",
            events_seen
        ));
    }

    let report = verify_chain(&audit_path).map_err(|e| format!("audit verify failed: {e}"))?;
    println!(
        "[smoke] AUDIT_OK records={} head_hash={} path={}",
        report.records,
        report.head_hash,
        audit_path.display()
    );
    let audit_text = fs::read_to_string(&audit_path).map_err(|e| format!("read audit: {e}"))?;
    if audit_text.contains("4111111111111111") || audit_text.contains("11010519491231002X") {
        return Err("audit contains raw sensitive value (masking failed)".to_string());
    }
    println!("[smoke] raw sensitive values not present in audit (masked only)");

    let _ = fs::remove_dir_all(&base);
    let _ = ebpf;
    println!("[smoke] PASS");
    Ok(())
}

fn main() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("this smoke test loads eBPF programs and must run as root (use sudo)".to_string());
    }
    let _ = BackendKind::Bpf;
    match run() {
        Ok(()) => Ok(()),
        Err(error) => {
            eprintln!("[smoke] FAIL: {error}");
            Err(error)
        }
    }
}
