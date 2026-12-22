//! Smoke test for the independent DLP BPF collector (dlp_agent.bpf.o).
//!
//! Run as root:
//!   sudo ./target/debug/examples/dlp_bpf_smoke
//!
//! Requires /opt/osec/bpf/dlp_agent.bpf.o (or LEAKGUARD_BPF_DIR).
//! It loads ONLY the DLP agent (file/proc/net agents are all disabled), adds a
//! temporary watch directory, and triggers a child read of a file in it.

use ebpf_backend::types::DlpBpfConfig;
use ebpf_backend::EbpfBackend;
use lg_core::Event;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn main() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("must run as root (use sudo)".to_string());
    }
    let bpf_dir = std::env::var("LEAKGUARD_BPF_DIR").unwrap_or_else(|_| "/opt/osec/bpf".to_string());
    let base = std::env::temp_dir().join(format!("leakguard-dlp-bpf-smoke-{}", std::process::id()));
    let watch = base.join("watch");
    fs::create_dir_all(&watch).map_err(|e| format!("create watch dir: {e}"))?;
    let file = watch.join("aa.out");
    fs::write(&file, "银行卡: 4111 1111 1111 1111\n").map_err(|e| format!("write file: {e}"))?;

    let ebpf = Arc::new(
        EbpfBackend::new(
            &bpf_dir,
            false, false, false, false,
            false, false, false, false,
            false, false,
            false, false, false,
            "lo", "xdp", 0u32,
        )
        .map_err(|e| format!("EbpfBackend::new: {e}"))?,
    );
    let seen = Arc::new(Mutex::new(Vec::<Event>::new()));
    let seen_clone = seen.clone();
    ebpf.set_dlp_event_tap(Arc::new(move |ev| {
        seen_clone.lock().unwrap().push(ev);
    }));

    let cfg = DlpBpfConfig {
        enabled: 1,
        watch_all: 0,
        ops_mask: 0x1f,
        pad: 0,
        agent_tgid: std::process::id(),
        dedup_ttl_ms: 0,
    };
    ebpf.setup_dlp_collector(&bpf_dir, &cfg, std::slice::from_ref(&watch), &[])
        .map_err(|e| format!("setup_dlp_collector: {e}"))?;
    ebpf.start_dlp_event_reader();

    let _ = std::process::Command::new("cat")
        .arg(&file)
        .output()
        .map_err(|e| format!("spawn cat: {e}"))?;

    let target = file.to_string_lossy().to_string();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut matched = false;
    while Instant::now() < deadline {
        let events = seen.lock().unwrap().clone();
        for ev in &events {
            if ev.object.path.as_deref() == Some(target.as_str()) {
                println!(
                    "[dlp-bpf-smoke] event id={} path={:?} op={:?} source={:?}",
                    ev.id,
                    ev.object.path,
                    ev.operation,
                    ev.context.extra.get("source")
                );
                matched = true;
            }
        }
        if matched {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = fs::remove_dir_all(&base);
    if matched {
        println!("[dlp-bpf-smoke] PASS");
        Ok(())
    } else {
        Err(format!("no DLP BPF event observed for {}", target))
    }
}
