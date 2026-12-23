//! LeakGuard runtime wiring inside the legacy agent main process.
//!
//! Builds a BackendManager around the adapter matching the active legacy
//! backend, installs the eBPF/driver event taps, and runs a single background
//! consumer thread that feeds LeakGuard events through the DLP pipeline.

use lg_audit::AuditChain;
use lg_backend::legacy::LegacyDriverAdapter;
use lg_backend::manager::BackendManager;
use lg_backend::legacy::LegacyEbpfAdapter;
use config::net_info::{DlpClassifierTrigger, DlpConfig, DlpMode};
use lg_core::{
    BackendKind, CaptureBackend, Channel, ClassifierGate, ClassifierTrigger, ContentClassifier,
    Detection, Event, Extractor, Hook, Operation,
};
use lg_detect::DetectionEngine;
use lg_policy::{load_policy_dir, DefaultPolicyEngine};
use leakguard_agent::config::{
    AgentConfig, AgentSection, AuditSection, ClassifierSection, DetectSection, PolicySection,
    RunMode,
};
use leakguard_agent::extract::TextFileExtractor;
use leakguard_agent::pipeline::Pipeline;
use leakguard_agent::responder::LocalResponder;
use logging::{log_error, log_info, log_warn};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const DEFAULT_AUDIT_PATH: &str = "/var/lib/leakguard/audit.jsonl";

pub struct DlpRuntime {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl DlpRuntime {
    /// Start the DLP consumer loop using [DLP] from /opt/osec/net_info.ini.
    ///
    /// Returns Ok(None) when [DLP] ENABLED=0 so MagicArmor_0 keeps running
    /// without a DLP thread.
    pub fn start(
        backend_kind: BackendKind,
        ebpf_adapter: Arc<LegacyEbpfAdapter>,
        driver_adapter: Arc<LegacyDriverAdapter>,
    ) -> Result<Option<Self>, String> {
        let dlp_config = config::net_info::NETINFO_CONFIG
            .lock()
            .map_err(|_| "net_info.ini config lock poisoned".to_string())?
            .dlp
            .clone();
        if !dlp_config.enabled {
            log_info!("[LeakGuard] DLP disabled by [DLP] ENABLED=0 in net_info.ini");
            return Ok(None);
        }
        log_info!(
            "[LeakGuard] DLP config from net_info.ini [DLP]: mode={} classifier_enabled={} trigger={}",
            dlp_config.mode.as_str(),
            dlp_config.classifier_enabled,
            dlp_config.classifier_trigger.as_str()
        );
        let config = agent_config_from_dlp(&dlp_config)?;

        let backends: Vec<Arc<dyn CaptureBackend>> = match backend_kind {
            BackendKind::Bpf => vec![ebpf_adapter as Arc<dyn CaptureBackend>],
            BackendKind::Driver => vec![driver_adapter as Arc<dyn CaptureBackend>],
            BackendKind::UserSpace => Vec::new(),
        };
        let manager = BackendManager::new(None, false, backends);
        let hooks = [
            Hook::FileOpen,
            Hook::FilePermission,
            Hook::BprmCheckSecurity,
            Hook::SocketConnect,
            Hook::SocketSendmsg,
            Hook::TaskKill,
        ];
        Self::start_with_manager(manager, config, &hooks).map(Some)
    }

    fn start_with_manager(
        manager: BackendManager,
        config: AgentConfig,
        hooks: &[Hook],
    ) -> Result<Self, String> {
        let classifier = build_classifier(&config)?;
        Self::start_with_manager_and_classifier(manager, config, hooks, classifier)
    }

    fn start_with_manager_and_classifier(
        mut manager: BackendManager,
        config: AgentConfig,
        hooks: &[Hook],
        classifier: Option<Box<dyn ContentClassifier>>,
    ) -> Result<Self, String> {
        let selection = manager.activate(hooks).map_err(|e| e.to_string())?;
        log_info!(
            "[LeakGuard] backend effective={:?} audit_only={} fallback={:?} channels={:?}",
            selection.effective,
            selection.audit_only,
            selection.fallback_reason,
            selection.channel_backends
        );

        let policy_engine = build_policy_engine(&config)?;
        let audit_path = resolve_audit_path(&config);
        let audit = AuditChain::open(&audit_path).map_err(|e| e.to_string())?;
        let extractor = TextFileExtractor::new(config.detect.max_file_bytes);
        let analyzer = DetectionEngine::new();
        let responder = LocalResponder::new(config.agent.mode);

        let classifier = match classifier {
            Some(classifier) if config.classifier.enabled => Some(classifier),
            Some(_) => {
                log_warn!(
                    "[LeakGuard] classifier injected but [classifier].enabled=false; ignoring classifier"
                );
                None
            }
            None => None,
        };
        let classifier_gate: ClassifierGate = config.classifier.gate();

        log_info!(
            "[LeakGuard] runtime mode={:?} max_file_bytes={} audit={} classifier_available={} classifier_trigger={} min_rule_confidence={}",
            config.agent.mode,
            config.detect.max_file_bytes,
            audit_path.display(),
            classifier.is_some(),
            config.classifier.trigger.as_str(),
            config.classifier.min_rule_confidence
        );

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("leakguard-dlp".to_string())
            .spawn(move || {
                let mut audit = audit;
                let mut pipeline = Pipeline::new(
                    &extractor,
                    &analyzer,
                    &policy_engine,
                    &responder,
                    &mut audit,
                    None,
                )
                .with_classifier(classifier.as_deref())
                .with_classifier_gate(classifier_gate);
                let mut lifecycle = LifecycleTracker::new();
                while !stop_thread.load(Ordering::SeqCst) {
                    match manager.poll_events(64) {
                        Ok(events) if events.is_empty() => {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Ok(events) => {
                            for event in events {
                                if !extractor.supports(&event.content) {
                                    continue;
                                }
                                let known_sensitive = lifecycle.is_known(&event);
                                let (stage, egress) = lifecycle_stage(&event);
                                match pipeline.process(&event) {
                                    Ok(outcome) => {
                                        if !outcome.detections.is_empty() {
                                            let classes: Vec<&str> = outcome
                                                .detections
                                                .iter()
                                                .flat_map(|detection| {
                                                    detection
                                                        .data_types
                                                        .iter()
                                                        .map(|class| class.as_str())
                                                })
                                                .collect();
                                            let path = event.object.path.as_deref().unwrap_or("-");
                                            let policy = outcome
                                                .decision
                                                .policy_id
                                                .as_ref()
                                                .map(|id| id.as_str())
                                                .unwrap_or("-");
                                            for detection in &outcome.detections {
                                                let class = detection
                                                    .data_types
                                                    .first()
                                                    .map(|class| class.as_str())
                                                    .unwrap_or("UNKNOWN");
                                                let (source, rule, model) = detection_source(detection);
                                                println!(
                                                    "[DLP] DETECT event={} path={} stage={} egress={} class={} confidence={:.2} masked={} risk={} action={:?} blocked={} policy={} source={} rule={} model={}",
                                                    outcome.event_id,
                                                    path,
                                                    stage,
                                                    egress,
                                                    class,
                                                    detection.confidence,
                                                    detection.masked_value,
                                                    outcome.risk.score,
                                                    outcome.decision.action,
                                                    outcome.outcome.blocked,
                                                    policy,
                                                    source,
                                                    rule,
                                                    model
                                                );
                                            }
                                            let lifecycle_line = lifecycle.record(&event);
                                            println!("{}", lifecycle_line);
                                            let mut stdout = std::io::stdout();
                                            let _ = stdout.flush();
                                            log_info!(
                                                "[LeakGuard] event={} path={:?} stage={} egress={} classes={:?} risk={} action={:?} blocked={} policy={:?}",
                                                outcome.event_id,
                                                event.object.path,
                                                stage,
                                                egress,
                                                classes,
                                                outcome.risk.score,
                                                outcome.decision.action,
                                                outcome.outcome.blocked,
                                                outcome.decision.policy_id
                                            );
                                        } else if known_sensitive
                                            && (egress
                                                || lifecycle.last_stage(&event).as_deref()
                                                    != Some(stage.as_str()))
                                        {
                                            let lifecycle_line = lifecycle.record(&event);
                                            println!("{}", lifecycle_line);
                                            let mut stdout = std::io::stdout();
                                            let _ = stdout.flush();
                                        }
                                    }
                                    Err(error) => {
                                        if known_sensitive
                                            && (egress
                                                || lifecycle.last_stage(&event).as_deref()
                                                    != Some(stage.as_str()))
                                        {
                                            let lifecycle_line = lifecycle.record(&event);
                                            println!("{}", lifecycle_line);
                                            let mut stdout = std::io::stdout();
                                            let _ = stdout.flush();
                                        }
                                        log_error!(
                                            "[LeakGuard] process event={} failed: {}",
                                            event.id,
                                            error
                                        );
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            log_warn!("[LeakGuard] poll_events failed: {}", error);
                            std::thread::sleep(Duration::from_millis(200));
                        }
                    }
                }
                let _ = manager.detach_all();
                log_info!("[LeakGuard] event consumer stopped");
            })
            .map_err(|e| e.to_string())?;

        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Extract the source kind (rule/model), rule id and model version from a
/// Detection's evidence for console output.
fn detection_source(detection: &Detection) -> (&'static str, String, String) {
    let (rule, model) = match detection.evidence.first() {
        Some(evidence) => (
            evidence.rule_id.clone(),
            evidence.model_version.clone(),
        ),
        None => ("unknown".to_string(), None),
    };
    let source = if model.is_some() || rule.starts_with("onnx") {
        "model"
    } else {
        "rule"
    };
    let model = model.unwrap_or_else(|| "-".to_string());
    (source, rule, model)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct AssetKey {
    dev: Option<String>,
    inode: Option<u64>,
    path: Option<String>,
}

impl AssetKey {
    fn label(&self) -> String {
        if let Some(inode) = self.inode {
            format!("{}:{}", self.dev.as_deref().unwrap_or("?"), inode)
        } else {
            format!("path:{}", self.path.as_deref().unwrap_or("-"))
        }
    }
}

fn asset_key(event: &Event) -> AssetKey {
    if let Some(inode) = event.object.inode {
        AssetKey {
            dev: event.object.device.clone(),
            inode: Some(inode),
            path: None,
        }
    } else {
        AssetKey {
            dev: None,
            inode: None,
            path: event
                .object
                .path
                .clone()
                .or_else(|| event.content.path.clone()),
        }
    }
}

fn op_label(operation: Operation) -> &'static str {
    match operation {
        Operation::Open => "open",
        Operation::Read => "read",
        Operation::Write => "write",
        Operation::Copy => "copy",
        Operation::Delete => "delete",
        Operation::Rename => "rename",
        Operation::Download => "download",
        Operation::Upload => "upload",
        Operation::Print => "print",
        Operation::Paste => "paste",
        Operation::Connect => "connect",
        Operation::Exec => "exec",
        Operation::Other => "other",
    }
}

/// Map an event to a lifecycle stage label and whether it is egress/external.
fn lifecycle_stage(event: &Event) -> (String, bool) {
    match event.channel {
        Channel::Fs => {
            let created = event.context.tags.iter().any(|tag| tag == "created");
            let stage = match event.operation {
                Operation::Write if created => "create",
                Operation::Open | Operation::Read => "read",
                other => op_label(other),
            };
            let egress = matches!(event.operation, Operation::Upload | Operation::Copy);
            (stage.to_string(), egress)
        }
        Channel::Network => {
            let inbound = event.context.tags.iter().any(|tag| tag == "network_inbound");
            let stage = match event.operation {
                Operation::Connect => "network_connect",
                Operation::Upload => "network_upload",
                _ => "network",
            };
            (stage.to_string(), !inbound)
        }
        Channel::Usb => (format!("usb_{}", op_label(event.operation)), true),
        Channel::Clipboard => (format!("clipboard_{}", op_label(event.operation)), true),
        Channel::Print => ("print".to_string(), true),
        Channel::Ui => (format!("ui_{}", op_label(event.operation)), true),
    }
}

#[derive(Debug, Clone)]
struct LifecycleEntry {
    path: Option<String>,
    first_seen_ms: u64,
    last_seen_ms: u64,
    stages: Vec<String>,
    egress: bool,
    events: u32,
}

pub(crate) struct LifecycleTracker {
    entries: std::collections::BTreeMap<AssetKey, LifecycleEntry>,
}

impl LifecycleTracker {
    pub(crate) fn new() -> Self {
        Self {
            entries: std::collections::BTreeMap::new(),
        }
    }

    pub(crate) fn is_known(&self, event: &Event) -> bool {
        self.entries.contains_key(&asset_key(event))
    }

    pub(crate) fn last_stage(&self, event: &Event) -> Option<String> {
        self.entries
            .get(&asset_key(event))
            .and_then(|entry| entry.stages.last().cloned())
    }

    pub(crate) fn record(&mut self, event: &Event) -> String {
        let key = asset_key(event);
        let (stage, egress) = lifecycle_stage(event);
        let path = event
            .object
            .path
            .clone()
            .or_else(|| event.content.path.clone());
        let entry = self.entries.entry(key.clone()).or_insert_with(|| LifecycleEntry {
            path: path.clone(),
            first_seen_ms: event.ts_millis,
            last_seen_ms: event.ts_millis,
            stages: Vec::new(),
            egress: false,
            events: 0,
        });
        if path.is_some() {
            entry.path = path;
        }
        entry.last_seen_ms = event.ts_millis;
        entry.events = entry.events.saturating_add(1);
        if entry.stages.len() >= 64 {
            entry.stages.remove(0);
        }
        entry.stages.push(stage.clone());
        if egress {
            entry.egress = true;
        }
        format!(
            "[DLP] LIFECYCLE asset={} path={} stage={} egress={} stages={} events={} first_seen_ms={} last_seen_ms={}",
            key.label(),
            entry.path.as_deref().unwrap_or("-"),
            stage,
            egress,
            entry.stages.join(">"),
            entry.events,
            entry.first_seen_ms,
            entry.last_seen_ms
        )
    }
}

/// Map the flat [DLP] section in net_info.ini into the agent pipeline config.
fn agent_config_from_dlp(dlp: &DlpConfig) -> Result<AgentConfig, String> {
    let mode = match dlp.mode {
        DlpMode::Observe => RunMode::Observe,
        DlpMode::Protect => RunMode::Protect,
        DlpMode::Learn => RunMode::Learn,
    };
    let trigger = match dlp.classifier_trigger {
        DlpClassifierTrigger::Always => ClassifierTrigger::Always,
        DlpClassifierTrigger::Egress => ClassifierTrigger::Egress,
        DlpClassifierTrigger::SuspiciousEgress => ClassifierTrigger::SuspiciousEgress,
    };
    Ok(AgentConfig {
        agent: AgentSection {
            mode,
            host: None,
        },
        detect: DetectSection {
            max_file_bytes: dlp.max_file_bytes,
        },
        policy: PolicySection {
            dir: dlp.policy_dir.clone(),
        },
        audit: AuditSection {
            path: dlp.audit_path.clone(),
        },
        classifier: ClassifierSection {
            enabled: dlp.classifier_enabled,
            trigger,
            min_rule_confidence: dlp.min_rule_confidence,
            model_path: dlp.model_path.clone(),
            vocab_path: dlp.vocab_path.clone(),
            model_id: dlp.model_id.clone(),
            model_version: dlp.model_version.clone(),
            labels: dlp.labels.clone(),
            labels_file: dlp.labels_file.clone(),
            ignore_labels: dlp.ignore_labels.clone(),
            max_seq_len: dlp.max_seq_len,
            confidence_threshold: dlp.confidence_threshold,
            lowercase: dlp.lowercase,
        },
    })
}

fn build_policy_engine(config: &AgentConfig) -> Result<DefaultPolicyEngine, String> {
    let policies = match config.policy.dir.as_deref() {
        Some(dir) => load_policy_dir(Path::new(dir)).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    if policies.is_empty() {
        Ok(DefaultPolicyEngine::with_defaults())
    } else {
        DefaultPolicyEngine::new(policies).map_err(|e| e.to_string())
    }
}

/// Build the optional local ONNX content classifier from config.
///
/// Model/vocab loading failures are fail-safe: record the error and return
/// None so the deterministic rules pipeline keeps running.
fn build_classifier(config: &AgentConfig) -> Result<Option<Box<dyn ContentClassifier>>, String> {
    let section = &config.classifier;
    if !section.enabled {
        return Ok(None);
    }
    let model_path = match section
        .model_path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    {
        Some(path) => PathBuf::from(path),
        None => {
            log_error!(
                "[LeakGuard] classifier enabled but classifier.model_path is missing; running deterministic rules only"
            );
            return Ok(None);
        }
    };
    let vocab_path = match section
        .vocab_path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    {
        Some(path) => PathBuf::from(path),
        None => {
            log_error!(
                "[LeakGuard] classifier enabled but classifier.vocab_path is missing; running deterministic rules only"
            );
            return Ok(None);
        }
    };

    let labels = if !section.labels.is_empty() {
        section.labels.clone()
    } else {
        let Some(path) = section
            .labels_file
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty())
        else {
            log_error!(
                "[LeakGuard] classifier enabled but neither classifier.labels nor classifier.labels_file is configured"
            );
            return Ok(None);
        };
        match std::fs::read_to_string(path) {
            Ok(raw) => raw
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_string)
                .collect::<Vec<_>>(),
            Err(error) => {
                log_error!(
                    "[LeakGuard] failed to read classifier labels file {}: {}",
                    path,
                    error
                );
                return Ok(None);
            }
        }
    };
    if labels.is_empty() {
        log_error!("[LeakGuard] classifier labels are empty; running deterministic rules only");
        return Ok(None);
    }

    let onnx_config = lg_ai::OnnxClassifierConfig {
        model_id: section.model_id.clone(),
        version: section.model_version.clone(),
        model_path,
        vocab_path,
        labels,
        ignore_labels: section.ignore_labels.clone(),
        max_seq_len: section.max_seq_len,
        confidence_threshold: section.confidence_threshold,
        lowercase: section.lowercase,
    };

    match lg_ai::OnnxClassifier::load(onnx_config) {
        Ok(classifier) => {
            let info = classifier.model_info();
            log_info!(
                "[LeakGuard] ONNX classifier loaded model={} version={} checksum={:?}",
                info.model_id,
                info.version,
                info.checksum
            );
            Ok(Some(Box::new(classifier)))
        }
        Err(error) => {
            log_error!(
                "[LeakGuard] failed to load ONNX classifier: {}; running deterministic rules only",
                error
            );
            Ok(None)
        }
    }
}

fn resolve_audit_path(config: &AgentConfig) -> PathBuf {
    std::env::var("LEAKGUARD_AUDIT")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| config.audit.path.as_ref().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_AUDIT_PATH))
}

pub fn local_hostname() -> String {
    if let Ok(content) = std::fs::read_to_string("/etc/hostname") {
        let name = content.trim();
        if !name.is_empty() {
            return name.to_string();
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "local".to_string())
}

/// Load and attach the independent DLP BPF collector (dlp_agent.bpf.o) and
/// start its ringbuf reader. Does not depend on file_agent / tamper / extort.
#[cfg(feature = "ebpf")]
pub fn setup_dlp_bpf_collector(
    ebpf: &Arc<ebpf_backend::EbpfBackend>,
    bpf_dir: &str,
    dlp: &DlpConfig,
) -> Result<(), String> {
    if !dlp.enabled {
        return Ok(());
    }
    let cfg = ebpf_backend::types::DlpBpfConfig {
        enabled: 1,
        watch_all: dlp.watch_all as u8,
        ops_mask: 0x1f, // read | write | create | delete | rename
        pad: 0,
        agent_tgid: std::process::id(),
        dedup_ttl_ms: dlp.dedup_ttl_ms,
    };
    let watch_dirs: Vec<PathBuf> = dlp
        .watch_dirs
        .iter()
        .map(|path| path.trim())
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .collect();
    let exclude_dirs: Vec<PathBuf> = dlp
        .exclude_dirs
        .iter()
        .map(|path| path.trim())
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .collect();
    if !dlp.watch_all && watch_dirs.is_empty() {
        log_warn!(
            "[LeakGuard] DLP BPF collector: WATCH_ALL=0 且 WATCH_DIRS 为空，不会采集任何文件事件"
        );
    }
    ebpf.setup_dlp_collector(bpf_dir, &cfg, &watch_dirs, &exclude_dirs)
        .map_err(|e| e.to_string())?;
    log_info!(
        "[LeakGuard] 独立 DLP BPF 采集器已启用 (watch_all={} watch_dirs={} exclude_dirs={} dedup_ttl_ms={})",
        dlp.watch_all,
        watch_dirs.len(),
        exclude_dirs.len(),
        dlp.dedup_ttl_ms
    );
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;
    use lg_ai::FakeClassifier;
    use lg_core::{
        Capability, Channel, ClassificationId, ContentRef, CoreResult, Detection, Event, EventId,
        Evidence, Hash, HostId, Object, Operation, SensitivityLabel, Verdict,
    };
    use std::sync::Mutex;

    struct OneShotBackend {
        event: Mutex<Option<Event>>,
    }

    impl CaptureBackend for OneShotBackend {
        fn kind(&self) -> BackendKind {
            BackendKind::Bpf
        }

        fn probe(&self) -> Capability {
            Capability {
                backend: BackendKind::Bpf,
                available: true,
                channels: vec![Channel::Fs],
                lsm_hooks: true,
                sync_verdict: false,
                audit_only: false,
                reasons: Vec::new(),
                warnings: Vec::new(),
            }
        }

        fn poll_events(&self, max: usize) -> CoreResult<Vec<Event>> {
            if max == 0 {
                return Ok(Vec::new());
            }
            Ok(self.event.lock().unwrap().take().into_iter().collect())
        }

        fn submit_verdict(&self, _verdict: &Verdict) -> CoreResult<()> {
            Ok(())
        }
    }

    #[test]
    fn worker_consumes_events_and_writes_audit() {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit.jsonl");
        let config = AgentConfig::from_toml_str(
            &format!(
                "[agent]\nmode = \"observe\"\n[audit]\npath = \"{}\"\n",
                audit.display()
            ),
            "test",
        )
        .unwrap();

        let mut event = Event::new(
            EventId::from("e1"),
            HostId::from("host-test"),
            Channel::Fs,
            Operation::Read,
            Object {
                path: Some("/virtual/customer.txt".to_string()),
                ..Default::default()
            },
        );
        event.content = ContentRef {
            inline_text: Some("card=4111 1111 1111 1111".to_string()),
            ..Default::default()
        };

        let backend = Arc::new(OneShotBackend {
            event: Mutex::new(Some(event)),
        });
        let manager = BackendManager::new(None, false, vec![backend as Arc<dyn CaptureBackend>]);
        let runtime = DlpRuntime::start_with_manager(manager, config, &[]).unwrap();

        let mut written = false;
        for _ in 0..100 {
            if std::fs::metadata(&audit)
                .map(|meta| meta.len() > 0)
                .unwrap_or(false)
            {
                written = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        runtime.stop();
        assert!(written, "audit file should receive a record");
        let report = lg_audit::verify_chain(&audit).unwrap();
        assert_eq!(report.records, 1);
        let text = std::fs::read_to_string(&audit).unwrap();
        assert!(!text.contains("4111111111111111"));
        assert!(text.contains("****1111"));
    }

    #[test]
    fn injected_classifier_runs_through_main_runtime_when_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit.jsonl");
        let config = AgentConfig::from_toml_str(
            &format!(
                "[agent]\nmode = \"observe\"\n[audit]\npath = \"{}\"\n[classifier]\nenabled = true\ntrigger = \"suspicious_egress\"\nmin_rule_confidence = 0.85\nmodel_path = \"/tmp/unused.onnx\"\nvocab_path = \"/tmp/unused_vocab.txt\"\nlabels = [\"BENIGN\", \"HEALTH_DATA\"]\nignore_labels = [\"BENIGN\"]\n",
                audit.display()
            ),
            "test",
        )
        .unwrap();

        let mut event = Event::new(
            EventId::from("e-classifier"),
            HostId::from("host-test"),
            Channel::Network,
            Operation::Upload,
            Object::default(),
        );
        event.content = ContentRef {
            inline_text: Some("ordinary outbound content".to_string()),
            ..Default::default()
        };

        let backend = Arc::new(OneShotBackend {
            event: Mutex::new(Some(event)),
        });
        let manager = BackendManager::new(None, false, vec![backend as Arc<dyn CaptureBackend>]);
        let classifier = FakeClassifier::new().with_hit(Detection {
            data_types: vec![ClassificationId::from("HEALTH_DATA")],
            label: SensitivityLabel::Confidential,
            confidence: 0.92,
            masked_value: "****".to_string(),
            fingerprint: Hash::from("model-fp"),
            evidence: vec![Evidence {
                rule_id: "fake:model".to_string(),
                detail: "test hit".to_string(),
                span: None,
                model_version: Some("fake-classifier:v0.1.0".to_string()),
            }],
        });

        let runtime = DlpRuntime::start_with_manager_and_classifier(
            manager,
            config,
            &[],
            Some(Box::new(classifier)),
        )
        .unwrap();

        let mut audit_text = String::new();
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&audit) {
                if !text.trim().is_empty() {
                    audit_text = text;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        runtime.stop();

        assert!(!audit_text.is_empty(), "audit file should receive a record");
        assert!(audit_text.contains("HEALTH_DATA"), "audit: {audit_text}");
        assert!(
            audit_text.contains("fake-classifier:v0.1.0"),
            "audit: {audit_text}"
        );
        assert_eq!(lg_audit::verify_chain(&audit).unwrap().records, 1);
    }

    #[test]
    fn invalid_onnx_model_falls_back_to_deterministic() {
        let config = AgentConfig::from_toml_str(
            r#"
[classifier]
enabled = true
model_path = "/nonexistent/model.onnx"
vocab_path = "/nonexistent/vocab.txt"
labels = ["BENIGN", "SECRET_DATA"]
ignore_labels = ["BENIGN"]
"#,
            "test",
        )
        .unwrap();
        assert!(build_classifier(&config).unwrap().is_none());
    }

    #[test]
    fn real_onnx_model_runs_through_main_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit.jsonl");
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../lg-ai/tests/fixtures");
        let config = AgentConfig::from_toml_str(
            &format!(
                "[agent]\nmode = \"observe\"\n[audit]\npath = \"{}\"\n[classifier]\nenabled = true\ntrigger = \"suspicious_egress\"\nmodel_path = \"{}\"\nvocab_path = \"{}\"\nmodel_id = \"tiny-onnx\"\nmodel_version = \"1\"\nlabels = [\"BENIGN\", \"SECRET_DATA\"]\nignore_labels = [\"BENIGN\"]\nmax_seq_len = 8\nconfidence_threshold = 0.6\nlowercase = true\n",
                audit.display(),
                fixtures.join("tiny_classifier.onnx").display(),
                fixtures.join("vocab.txt").display()
            ),
            "test",
        )
        .unwrap();

        let mut event = Event::new(
            EventId::from("e-onnx"),
            HostId::from("host-test"),
            Channel::Network,
            Operation::Upload,
            Object::default(),
        );
        event.content = ContentRef {
            inline_text: Some("hello secret world".to_string()),
            ..Default::default()
        };

        let backend = Arc::new(OneShotBackend {
            event: Mutex::new(Some(event)),
        });
        let manager = BackendManager::new(None, false, vec![backend as Arc<dyn CaptureBackend>]);
        let runtime = DlpRuntime::start_with_manager(manager, config, &[]).unwrap();

        let mut audit_text = String::new();
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&audit) {
                if !text.trim().is_empty() {
                    audit_text = text;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        runtime.stop();

        assert!(!audit_text.is_empty(), "audit file should receive a record");
        assert!(audit_text.contains("SECRET_DATA"), "audit: {audit_text}");
        assert!(audit_text.contains("tiny-onnx:v1"), "audit: {audit_text}");
        assert_eq!(lg_audit::verify_chain(&audit).unwrap().records, 1);
    }

    #[test]
    fn maps_net_info_dlp_config_into_agent_config() {
        let dlp = DlpConfig {
            enabled: true,
            mode: DlpMode::Protect,
            max_file_bytes: 4096,
            policy_dir: Some("/tmp/policies".to_string()),
            audit_path: Some("/tmp/audit.jsonl".to_string()),
            watch_all: true,
            watch_dirs: vec!["/home".to_string()],
            exclude_dirs: vec!["/proc".to_string()],
            dedup_ttl_ms: 1000,
            classifier_enabled: true,
            classifier_trigger: DlpClassifierTrigger::Egress,
            min_rule_confidence: 0.9,
            model_path: Some("/tmp/model.onnx".to_string()),
            vocab_path: Some("/tmp/vocab.txt".to_string()),
            model_id: "tiny-onnx".to_string(),
            model_version: "2".to_string(),
            labels: vec!["BENIGN".to_string(), "BANK_CARD".to_string()],
            labels_file: None,
            ignore_labels: vec!["BENIGN".to_string()],
            max_seq_len: 64,
            confidence_threshold: 0.7,
            lowercase: false,
        };
        let agent = agent_config_from_dlp(&dlp).unwrap();
        assert_eq!(agent.agent.mode, RunMode::Protect);
        assert_eq!(agent.detect.max_file_bytes, 4096);
        assert_eq!(agent.policy.dir.as_deref(), Some("/tmp/policies"));
        assert_eq!(agent.audit.path.as_deref(), Some("/tmp/audit.jsonl"));
        assert!(agent.classifier.enabled);
        assert_eq!(agent.classifier.trigger, ClassifierTrigger::Egress);
        assert_eq!(agent.classifier.min_rule_confidence, 0.9);
        assert_eq!(agent.classifier.model_path.as_deref(), Some("/tmp/model.onnx"));
        assert_eq!(agent.classifier.vocab_path.as_deref(), Some("/tmp/vocab.txt"));
        assert_eq!(agent.classifier.model_id, "tiny-onnx");
        assert_eq!(agent.classifier.model_version, "2");
        assert_eq!(agent.classifier.labels, vec!["BENIGN", "BANK_CARD"]);
        assert_eq!(agent.classifier.labels_file, None);
        assert_eq!(agent.classifier.ignore_labels, vec!["BENIGN"]);
        assert_eq!(agent.classifier.max_seq_len, 64);
        assert_eq!(agent.classifier.confidence_threshold, 0.7);
        assert!(!agent.classifier.lowercase);
    }
}
