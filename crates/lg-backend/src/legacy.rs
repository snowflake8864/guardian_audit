//! Feature-gated adapters bridging the legacy OSEC backends into LeakGuard.
//!
//! The legacy crates still own kernel interaction. These adapters own the
//! LeakGuard seam: capability probe translation plus an event/verdict bridge
//! that future BPF ringbuf / kernel driver readers can push into.

use lg_core::{
    BackendKind, Capability, CaptureBackend, Channel, ContentRef, Context, CoreResult, Event,
    EventId, Hook, HostId, Object, Operation, Subject, Verdict,
};
use reporter::{DnsLog, DriverEventTap, OpenPortLog, SysNetLog};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use zcopy_mgr::{AvFileInfo, AvProcessInfo};

type ProbeFn = Box<dyn Fn() -> Capability + Send + Sync>;

/// Thread-safe queue bridge used until the real ringbuf/ABI readers are wired.
pub struct LegacyBridge {
    events: Mutex<VecDeque<Event>>,
    verdicts: Mutex<Vec<Verdict>>,
    hooks: Mutex<Vec<Hook>>,
}

impl LegacyBridge {
    pub fn new() -> Self {
        Self {
            events: Mutex::new(VecDeque::new()),
            verdicts: Mutex::new(Vec::new()),
            hooks: Mutex::new(Vec::new()),
        }
    }

    pub fn push_event(&self, event: Event) {
        self.events.lock().expect("bridge events lock").push_back(event);
    }

    pub fn poll_events(&self, max: usize) -> Vec<Event> {
        let mut queue = self.events.lock().expect("bridge events lock");
        let mut out = Vec::new();
        while out.len() < max {
            match queue.pop_front() {
                Some(event) => out.push(event),
                None => break,
            }
        }
        out
    }

    pub fn submit_verdict(&self, verdict: &Verdict) {
        self.verdicts
            .lock()
            .expect("bridge verdicts lock")
            .push(verdict.clone());
    }

    pub fn verdicts(&self) -> Vec<Verdict> {
        self.verdicts.lock().expect("bridge verdicts lock").clone()
    }

    pub fn set_hooks(&self, hooks: &[Hook]) {
        *self.hooks.lock().expect("bridge hooks lock") = hooks.to_vec();
    }

    pub fn attached_hooks(&self) -> Vec<Hook> {
        self.hooks.lock().expect("bridge hooks lock").clone()
    }
}

impl Default for LegacyBridge {
    fn default() -> Self {
        Self::new()
    }
}

pub struct LegacyEbpfAdapter {
    probe: ProbeFn,
    bridge: Arc<LegacyBridge>,
}

impl LegacyEbpfAdapter {
    pub fn new() -> Self {
        Self::with_probe(real_ebpf_probe)
    }

    pub fn with_probe<F>(probe: F) -> Self
    where
        F: Fn() -> Capability + Send + Sync + 'static,
    {
        Self {
            probe: Box::new(probe),
            bridge: Arc::new(LegacyBridge::new()),
        }
    }

    pub fn bridge(&self) -> Arc<LegacyBridge> {
        Arc::clone(&self.bridge)
    }

    pub fn push_event(&self, event: Event) {
        self.bridge.push_event(event);
    }

    pub fn recorded_verdicts(&self) -> Vec<Verdict> {
        self.bridge.verdicts()
    }

    pub fn attached_hooks(&self) -> Vec<Hook> {
        self.bridge.attached_hooks()
    }

    /// Install this adapter as the DLP event tap on a legacy EbpfBackend.
    pub fn install_on_ebpf_backend(&self, backend: &ebpf_backend::EbpfBackend) {
        let bridge = Arc::clone(&self.bridge);
        backend.set_dlp_event_tap(Arc::new(move |event: Event| bridge.push_event(event)));
    }
}

impl Default for LegacyEbpfAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureBackend for LegacyEbpfAdapter {
    fn kind(&self) -> BackendKind {
        BackendKind::Bpf
    }

    fn probe(&self) -> Capability {
        let mut capability = (self.probe)();
        capability.backend = BackendKind::Bpf;
        capability
    }

    fn attach(&self, hooks: &[Hook]) -> CoreResult<()> {
        self.bridge.set_hooks(hooks);
        Ok(())
    }

    fn poll_events(&self, max: usize) -> CoreResult<Vec<Event>> {
        Ok(self.bridge.poll_events(max))
    }

    fn submit_verdict(&self, verdict: &Verdict) -> CoreResult<()> {
        self.bridge.submit_verdict(verdict);
        Ok(())
    }

    fn detach(&self) -> CoreResult<()> {
        Ok(())
    }
}

pub struct LegacyDriverAdapter {
    probe: ProbeFn,
    bridge: Arc<LegacyBridge>,
    host: HostId,
}

impl LegacyDriverAdapter {
    pub fn new() -> Self {
        Self::with_probe(real_driver_probe)
    }

    pub fn with_probe<F>(probe: F) -> Self
    where
        F: Fn() -> Capability + Send + Sync + 'static,
    {
        Self {
            probe: Box::new(probe),
            bridge: Arc::new(LegacyBridge::new()),
            host: HostId::from("local"),
        }
    }

    pub fn with_host(mut self, host: HostId) -> Self {
        self.host = host;
        self
    }

    pub fn bridge(&self) -> Arc<LegacyBridge> {
        Arc::clone(&self.bridge)
    }

    pub fn push_event(&self, event: Event) {
        self.bridge.push_event(event);
    }

    pub fn recorded_verdicts(&self) -> Vec<Verdict> {
        self.bridge.verdicts()
    }

    pub fn attached_hooks(&self) -> Vec<Hook> {
        self.bridge.attached_hooks()
    }

    /// Returns the tap that bridges parsed driver records into this adapter.
    pub fn driver_event_tap(&self) -> Arc<dyn DriverEventTap> {
        Arc::new(LegacyDriverTap {
            bridge: Arc::clone(&self.bridge),
            host: self.host.clone(),
        })
    }
}

impl Default for LegacyDriverAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureBackend for LegacyDriverAdapter {
    fn kind(&self) -> BackendKind {
        BackendKind::Driver
    }

    fn probe(&self) -> Capability {
        let mut capability = (self.probe)();
        capability.backend = BackendKind::Driver;
        capability
    }

    fn attach(&self, hooks: &[Hook]) -> CoreResult<()> {
        self.bridge.set_hooks(hooks);
        Ok(())
    }

    fn poll_events(&self, max: usize) -> CoreResult<Vec<Event>> {
        Ok(self.bridge.poll_events(max))
    }

    fn submit_verdict(&self, verdict: &Verdict) -> CoreResult<()> {
        self.bridge.submit_verdict(verdict);
        Ok(())
    }

    fn detach(&self) -> CoreResult<()> {
        Ok(())
    }
}

fn real_ebpf_probe() -> Capability {
    let capability = ebpf_backend::capability::EbpfCapability::check();
    let available = capability.all_ok();
    let mut channels = Vec::new();
    if available {
        if capability.bpf_lsm_ok {
            channels.push(Channel::Fs);
        }
        channels.push(Channel::Network);
    }
    let mut warnings = capability.warnings();
    if available {
        warnings.push(
            "legacy eBPF event bridge is not wired yet; push events into LegacyBridge".to_string(),
        );
    }
    Capability {
        backend: BackendKind::Bpf,
        available,
        channels,
        lsm_hooks: capability.bpf_lsm_ok,
        sync_verdict: false,
        audit_only: false,
        reasons: capability.fail_reasons(),
        warnings,
    }
}

fn real_driver_probe() -> Capability {
    use common::backend::SecurityBackend;
    use kernel_module::DriverBackend;

    let active = DriverBackend::new().is_active();
    let circuit_open = kernel_module::should_skip_driver();
    let available = active && !circuit_open;
    let channels = if available {
        vec![Channel::Fs, Channel::Network]
    } else {
        Vec::new()
    };
    let mut reasons = Vec::new();
    if !active {
        reasons.push("osec_base driver is not loaded".to_string());
    }
    if circuit_open {
        reasons.push("driver failure circuit breaker is open".to_string());
    }
    let mut warnings = Vec::new();
    if available {
        warnings.push(
            "legacy driver event bridge is not wired yet; push events into LegacyBridge".to_string(),
        );
    }
    Capability {
        backend: BackendKind::Driver,
        available,
        channels,
        lsm_hooks: false,
        sync_verdict: false,
        audit_only: false,
        reasons,
        warnings,
    }
}

struct LegacyDriverTap {
    bridge: Arc<LegacyBridge>,
    host: HostId,
}

impl DriverEventTap for LegacyDriverTap {
    fn on_file_audit(&self, info: &AvFileInfo) {
        self.bridge.push_event(map_file_audit(info, &self.host));
    }

    fn on_process_audit(&self, info: &AvProcessInfo) {
        self.bridge.push_event(map_process_audit(info, &self.host));
    }

    fn on_net_log(&self, log: &SysNetLog) {
        self.bridge.push_event(map_net_log(log, &self.host));
    }

    fn on_openport(&self, log: &OpenPortLog) {
        self.bridge.push_event(map_openport(log, &self.host));
    }

    fn on_dns(&self, log: &DnsLog) {
        self.bridge.push_event(map_dns_log(log, &self.host));
    }
}

fn next_event_id(prefix: &str) -> EventId {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    EventId::from(format!(
        "{}-{}-{}",
        prefix,
        lg_core::event::now_millis(),
        seq
    ))
}

fn base_event(prefix: &str, host: &HostId, channel: Channel, operation: Operation) -> Event {
    Event::new(
        next_event_id(prefix),
        host.clone(),
        channel,
        operation,
        Object::default(),
    )
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{:02x}", byte);
    }
    out
}

fn map_file_audit(info: &AvFileInfo, host: &HostId) -> Event {
    let flags = info.flags;
    let file_type = ((flags >> 3) & 0x7) as u8;
    let operation = match file_type {
        0 => Operation::Write,
        1 => Operation::Delete,
        2 => Operation::Write,
        3 => Operation::Open,
        4 => Operation::Rename,
        _ => Operation::Other,
    };
    let path = info.path_lossy();
    let dst_path = info.dst_path_lossy();

    let mut ev = base_event("drv-file", host, Channel::Fs, operation);
    if !path.is_empty() {
        ev.object.path = Some(path.clone());
        ev.content = ContentRef {
            path: Some(path),
            ..Default::default()
        };
    }
    let pid = info.pid.max(0) as u32;
    ev.subject = Subject {
        uid: info.uid.max(0) as u32,
        pid,
        tgid: pid,
        ..Default::default()
    };

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "driver".to_string());
    extra.insert("event".to_string(), "file_audit".to_string());
    extra.insert("log_type".to_string(), info.log_type.to_string());
    extra.insert("flags".to_string(), info.flags.to_string());
    extra.insert("file_op_type".to_string(), file_type.to_string());
    extra.insert("comm".to_string(), info.comm_lossy());
    let comm_p = info.comm_p_lossy();
    if !comm_p.is_empty() {
        extra.insert("comm_p".to_string(), comm_p);
    }
    let mut tags = Vec::new();
    let mut destination = None;
    if !dst_path.is_empty() {
        destination = Some(dst_path.clone());
        extra.insert("dst_path".to_string(), dst_path);
        tags.push("file_rename".to_string());
    }

    ev.context = Context {
        destination,
        tags,
        extra,
        ..Default::default()
    };
    ev
}

fn map_process_audit(info: &AvProcessInfo, host: &HostId) -> Event {
    let path = info.get_path_str().unwrap_or_default();
    let mut ev = base_event("drv-proc", host, Channel::Fs, Operation::Exec);
    if !path.is_empty() {
        ev.object.path = Some(path.clone());
        ev.content = ContentRef {
            path: Some(path.clone()),
            ..Default::default()
        };
        ev.subject.exe = Some(path);
    }
    let pid = info.pid().max(0) as u32;
    ev.subject.uid = info.uid().max(0) as u32;
    ev.subject.pid = pid;
    ev.subject.tgid = pid;

    let md5 = info.md5();
    if md5.iter().any(|byte| *byte != 0) {
        ev.subject.exe_hash = Some(hex_bytes(&md5));
    }

    let flags = info.flags_parsed();
    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "driver".to_string());
    extra.insert("event".to_string(), "process_exec".to_string());
    extra.insert("pid".to_string(), info.pid().to_string());
    extra.insert("ppid".to_string(), info.ppid().to_string());
    extra.insert("uid".to_string(), info.uid().to_string());
    extra.insert("type".to_string(), info.type_.to_string());
    extra.insert("is_dir".to_string(), flags.is_dir.to_string());
    extra.insert("deny".to_string(), flags.deny.to_string());
    extra.insert("param_pos".to_string(), flags.param_pos.to_string());
    extra.insert("level".to_string(), flags.level.to_string());
    extra.insert("is_monitor_mode".to_string(), flags.is_monitor_mode.to_string());
    extra.insert(
        "is_docker_process".to_string(),
        flags.is_docker_process.to_string(),
    );

    let mut tags = Vec::new();
    if flags.is_docker_process {
        tags.push("docker_process".to_string());
    }
    ev.context = Context {
        tags,
        extra,
        ..Default::default()
    };
    ev
}

fn map_net_log(log: &SysNetLog, host: &HostId) -> Event {
    let outbound = log.log_type == 2;
    let mut ev = base_event("drv-net", host, Channel::Network, Operation::Connect);
    let pid = log.p_id.max(0) as u32;
    ev.subject.pid = pid;
    ev.subject.tgid = pid;
    ev.subject.exe = log.p_dir.clone();
    if let Some(uid) = log.uid.as_deref().and_then(|value| value.parse::<u32>().ok()) {
        ev.subject.uid = uid;
    }
    ev.context.source = Some(format!(
        "{}:{}",
        log.source_ip.clone().unwrap_or_default(),
        log.source_port
    ));
    ev.context.destination = Some(format!(
        "{}:{}",
        log.res_ip.clone().unwrap_or_default(),
        log.rs_port
    ));
    ev.context.tags.push(
        if outbound {
            "network_outbound"
        } else {
            "network_inbound"
        }
        .to_string(),
    );

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "driver".to_string());
    extra.insert("event".to_string(), "net_log".to_string());
    extra.insert("log_type".to_string(), log.log_type.to_string());
    extra.insert("proto".to_string(), log.proto.to_string());
    extra.insert("pid".to_string(), log.p_id.to_string());
    if let Some(hash) = &log.hash {
        extra.insert("process_hash".to_string(), hash.clone());
    }
    ev.context.extra = extra;
    ev
}

fn map_openport(log: &OpenPortLog, host: &HostId) -> Event {
    let mut ev = base_event("drv-openport", host, Channel::Network, Operation::Other);
    ev.object.mime = Some("openport".to_string());
    ev.context.source = Some(log.attack_ip.clone());
    ev.context.destination = Some(format!("{}:{}", log.destination_ip, log.open_port));
    ev.context.tags.push("openport_event".to_string());

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "driver".to_string());
    extra.insert("event".to_string(), "openport".to_string());
    extra.insert("weight".to_string(), log.weight.to_string());
    extra.insert("redirect_ip".to_string(), log.redirect_ip.clone());
    extra.insert("redirect_port".to_string(), log.redirect_port.to_string());
    extra.insert("destination_ip".to_string(), log.destination_ip.clone());
    extra.insert("open_port".to_string(), log.open_port.to_string());
    ev.context.extra = extra;
    ev
}

fn map_dns_log(log: &DnsLog, host: &HostId) -> Event {
    let mut ev = base_event("drv-dns", host, Channel::Network, Operation::Other);
    ev.object.mime = Some("dns".to_string());
    let pid = log.p_id.max(0) as u32;
    ev.subject.pid = pid;
    ev.subject.tgid = pid;
    ev.subject.exe = log.p_dir.clone();
    if let Some(uid) = log.uid.as_deref().and_then(|value| value.parse::<u32>().ok()) {
        ev.subject.uid = uid;
    }
    if let Some(domain) = &log.domain_name {
        ev.context.destination = Some(format!("{}:53", domain));
    }
    ev.context.tags.push("dns_event".to_string());

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "driver".to_string());
    extra.insert("event".to_string(), "dns".to_string());
    extra.insert("log_type".to_string(), log.log_type.to_string());
    extra.insert("pid".to_string(), log.p_id.to_string());
    if let Some(domain) = &log.domain_name {
        extra.insert("domain".to_string(), domain.clone());
    }
    if let Some(res_ip) = &log.res_ip {
        extra.insert("res_ip".to_string(), res_ip.clone());
    }
    if let Some(hash) = &log.hash {
        extra.insert("process_hash".to_string(), hash.clone());
    }
    ev.context.extra = extra;
    ev
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::BackendManager;
    use lg_core::{
        BackendKind, Channel, Event, EventId, Hook, HostId, Object, Operation, Verdict,
        VerdictDecision,
    };
    use std::sync::Arc;

    fn event(id: &str) -> Event {
        Event::new(
            EventId::from(id),
            HostId::from("host-a"),
            Channel::Fs,
            Operation::Read,
            Object::default(),
        )
    }

    fn available(kind: BackendKind, channels: Vec<Channel>) -> Capability {
        Capability {
            backend: kind,
            available: true,
            channels,
            lsm_hooks: kind == BackendKind::Bpf,
            sync_verdict: false,
            audit_only: false,
            reasons: vec![],
            warnings: vec![],
        }
    }

    #[test]
    fn ebpf_adapter_bridges_events_and_verdicts() {
        let adapter = Arc::new(LegacyEbpfAdapter::with_probe(|| {
            available(BackendKind::Bpf, vec![Channel::Fs])
        }));
        let mut manager = BackendManager::new(
            None,
            false,
            vec![Arc::clone(&adapter) as Arc<dyn CaptureBackend>],
        );
        let selection = manager.activate(&[Hook::FileOpen]).unwrap();
        assert_eq!(selection.effective, BackendKind::Bpf);
        assert_eq!(adapter.attached_hooks(), vec![Hook::FileOpen]);

        adapter.push_event(event("e-bpf"));
        let events = manager.poll_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id.as_str(), "e-bpf");

        let verdict = Verdict {
            request_id: 1,
            decision: VerdictDecision::Allow,
            reason: 0,
            deadline_ns: 1_000,
        };
        manager
            .submit_verdict(BackendKind::Bpf, &verdict)
            .unwrap();
        assert_eq!(adapter.recorded_verdicts(), vec![verdict]);
    }

    #[test]
    fn driver_adapter_selected_when_bpf_unavailable() {
        let bpf = Arc::new(LegacyEbpfAdapter::with_probe(|| {
            Capability::unavailable(BackendKind::Bpf, "no bpf support")
        }));
        let driver = Arc::new(LegacyDriverAdapter::with_probe(|| {
            available(BackendKind::Driver, vec![Channel::Fs])
        }));
        let mut manager = BackendManager::new(
            None,
            false,
            vec![
                Arc::clone(&bpf) as Arc<dyn CaptureBackend>,
                Arc::clone(&driver) as Arc<dyn CaptureBackend>,
            ],
        );
        let selection = manager.activate(&[Hook::FileOpen]).unwrap();
        assert_eq!(selection.effective, BackendKind::Driver);
        assert!(!selection.audit_only);

        driver.push_event(event("e-driver"));
        let events = manager.poll_events(10).unwrap();
        assert_eq!(events.len(), 1);

        let verdict = Verdict {
            request_id: 2,
            decision: VerdictDecision::Deny,
            reason: 7,
            deadline_ns: 2_000,
        };
        manager
            .submit_verdict(BackendKind::Driver, &verdict)
            .unwrap();
        assert_eq!(driver.recorded_verdicts(), vec![verdict]);
        assert!(bpf.recorded_verdicts().is_empty());
    }

    fn fixed_str<const N: usize>(value: &str) -> [u8; N] {
        let mut buf = [0u8; N];
        let bytes = value.as_bytes();
        let len = bytes.len().min(N - 1);
        buf[..len].copy_from_slice(&bytes[..len]);
        buf
    }

    #[test]
    fn maps_driver_file_and_process_audit() {
        let host = HostId::from("host-d");
        let file = AvFileInfo {
            pid: 42,
            ppid: 1,
            uid: 1000,
            comm: fixed_str("mv"),
            comm_p: fixed_str("mv-p"),
            path: fixed_str("/tmp/source.txt"),
            dst_path: fixed_str("/tmp/target.txt"),
            log_type: 3201,
            flags: 4 << 3,
        };
        let file_event = map_file_audit(&file, &host);
        assert_eq!(file_event.channel, Channel::Fs);
        assert_eq!(file_event.operation, Operation::Rename);
        assert_eq!(file_event.object.path.as_deref(), Some("/tmp/source.txt"));
        assert_eq!(file_event.context.destination.as_deref(), Some("/tmp/target.txt"));
        assert_eq!(
            file_event.context.extra.get("source").map(String::as_str),
            Some("driver")
        );
        assert!(file_event.context.tags.contains(&"file_rename".to_string()));

        let proc_info = AvProcessInfo::from_parts(
            77,
            1,
            1000,
            2,
            (1 << 16) | (1 << 21),
            "/usr/bin/secret-tool",
        );
        let proc_event = map_process_audit(&proc_info, &host);
        assert_eq!(proc_event.operation, Operation::Exec);
        assert_eq!(proc_event.subject.pid, 77);
        assert_eq!(proc_event.subject.uid, 1000);
        assert_eq!(proc_event.subject.exe.as_deref(), Some("/usr/bin/secret-tool"));
        assert!(proc_event.context.tags.contains(&"docker_process".to_string()));
    }

    #[test]
    fn driver_tap_bridges_all_record_types() {
        let driver = Arc::new(
            LegacyDriverAdapter::with_probe(|| {
                available(BackendKind::Driver, vec![Channel::Network])
            })
            .with_host(HostId::from("host-d")),
        );
        let tap = driver.driver_event_tap();

        tap.on_net_log(&SysNetLog {
            uid: Some("1000".to_string()),
            p_id: 88,
            p_dir: Some("/usr/bin/curl".to_string()),
            res_ip: Some("203.0.113.5".to_string()),
            rs_port: 443,
            proto: 6,
            time: 1_700_000_000,
            log_type: 2,
            hash: Some("abc".to_string()),
            source_ip: Some("10.0.0.2".to_string()),
            source_port: 55555,
        });
        tap.on_openport(&OpenPortLog {
            weight: 2,
            time: 1_700_000_000,
            attack_ip: "198.51.100.9".to_string(),
            destination_ip: "10.0.0.1".to_string(),
            open_port: 8080,
            redirect_ip: "10.0.0.1".to_string(),
            redirect_port: 9000,
        });
        tap.on_dns(&DnsLog {
            uid: Some("1000".to_string()),
            p_id: 99,
            p_dir: Some("/usr/bin/dig".to_string()),
            domain_name: Some("example.com".to_string()),
            res_ip: Some("93.184.216.34;".to_string()),
            time: 1_700_000_000,
            log_type: 1,
            hash: None,
        });

        let mut manager = BackendManager::new(
            None,
            false,
            vec![Arc::clone(&driver) as Arc<dyn CaptureBackend>],
        );
        manager.activate(&[]).unwrap();
        let events = manager.poll_events(10).unwrap();
        assert_eq!(events.len(), 3);

        let net = events
            .iter()
            .find(|ev| ev.context.extra.get("event").map(String::as_str) == Some("net_log"))
            .expect("net log event");
        assert_eq!(net.channel, Channel::Network);
        assert_eq!(net.operation, Operation::Connect);
        assert_eq!(net.subject.pid, 88);
        assert_eq!(net.context.source.as_deref(), Some("10.0.0.2:55555"));
        assert_eq!(net.context.destination.as_deref(), Some("203.0.113.5:443"));
        assert!(net.context.tags.contains(&"network_outbound".to_string()));

        let dns = events
            .iter()
            .find(|ev| ev.context.extra.get("event").map(String::as_str) == Some("dns"))
            .expect("dns event");
        assert_eq!(dns.context.destination.as_deref(), Some("example.com:53"));

        let openport = events
            .iter()
            .find(|ev| ev.context.extra.get("event").map(String::as_str) == Some("openport"))
            .expect("openport event");
        assert_eq!(openport.context.destination.as_deref(), Some("10.0.0.1:8080"));
        assert_eq!(
            openport.context.extra.get("redirect_port").map(String::as_str),
            Some("9000")
        );
    }

    #[test]
    fn driver_tap_bridges_file_and_process_records() {
        let driver = Arc::new(
            LegacyDriverAdapter::with_probe(|| {
                available(BackendKind::Driver, vec![Channel::Fs])
            })
            .with_host(HostId::from("host-d")),
        );
        let tap = driver.driver_event_tap();
        tap.on_file_audit(&AvFileInfo {
            pid: 10,
            ppid: 1,
            uid: 1000,
            comm: fixed_str("cat"),
            comm_p: fixed_str("cat-p"),
            path: fixed_str("/home/alice/.env"),
            dst_path: fixed_str(""),
            log_type: 3004,
            flags: 3 << 3,
        });
        tap.on_process_audit(&AvProcessInfo::from_parts(
            11,
            1,
            1000,
            0,
            0,
            "/usr/bin/cat",
        ));

        let mut manager = BackendManager::new(
            None,
            false,
            vec![Arc::clone(&driver) as Arc<dyn CaptureBackend>],
        );
        manager.activate(&[]).unwrap();
        let events = manager.poll_events(10).unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|ev| ev.operation == Operation::Open
            && ev.object.path.as_deref() == Some("/home/alice/.env")));
        assert!(events.iter().any(|ev| ev.operation == Operation::Exec
            && ev.subject.exe.as_deref() == Some("/usr/bin/cat")));
    }
}
