//! DLP event tap: converts eBPF ring buffer records into LeakGuard events.

use crate::types::{
    DnsEvent, FileEvent, NetLogEvent, PktEvent, UnifiedEvent, OP_CREATE, OP_DELETE, OP_MODIFY,
    OP_READ, OP_RENAME, OP_WRITE,
};
use lg_core::{
    Channel, ContentRef, Context, Event, EventId, HostId, Object, Operation, Subject,
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

pub type DlpEventTap = Arc<dyn Fn(Event) + Send + Sync>;

/// Thread-safe tap slot owned by EbpfBackend. Readers call emit; adapters set.
pub struct EventTapSlot {
    tap: RwLock<Option<DlpEventTap>>,
}

impl EventTapSlot {
    pub fn new() -> Self {
        Self {
            tap: RwLock::new(None),
        }
    }

    pub fn set(&self, tap: DlpEventTap) {
        *self.tap.write().expect("dlp tap lock") = Some(tap);
    }

    pub fn clear(&self) {
        *self.tap.write().expect("dlp tap lock") = None;
    }

    pub fn emit(&self, event: Event) {
        let guard = self.tap.read().expect("dlp tap lock");
        if let Some(tap) = guard.as_ref() {
            tap(event);
        }
    }
}

impl Default for EventTapSlot {
    fn default() -> Self {
        Self::new()
    }
}

fn default_host() -> HostId {
    static HOST: OnceLock<HostId> = OnceLock::new();
    HOST.get_or_init(|| {
        let name = std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var("HOSTNAME").ok())
            .unwrap_or_else(|| "local".to_string());
        HostId::from(name)
    })
    .clone()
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

fn c_bytes_to_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

fn format_ip(family: u8, bytes: &[u8; 16]) -> String {
    if family == 2 {
        Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
    } else {
        Ipv6Addr::from(*bytes).to_string()
    }
}

fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        6 => "tcp",
        17 => "udp",
        _ => "ip",
    }
}

fn file_operation(op_type: u8) -> Operation {
    if op_type & OP_CREATE != 0 {
        Operation::Write
    } else if op_type & OP_DELETE != 0 {
        Operation::Delete
    } else if op_type & OP_RENAME != 0 {
        Operation::Rename
    } else if op_type & (OP_MODIFY | OP_WRITE) != 0 {
        Operation::Write
    } else if op_type & OP_READ != 0 {
        Operation::Read
    } else {
        Operation::Other
    }
}

pub fn file_event_to_event(event: &FileEvent, path: &str, comm: &str) -> Event {
    let mut object = Object {
        path: Some(path.to_string()),
        ..Default::default()
    };
    object.inode = Some(event.parent_ino);
    object.device = Some(event.parent_dev.to_string());

    let mut ev = Event::new(
        next_event_id("bpf-file"),
        default_host(),
        Channel::Fs,
        file_operation(event.op_type),
        object,
    );
    ev.subject = Subject {
        uid: event.uid,
        pid: event.pid,
        tgid: event.pid,
        ..Default::default()
    };
    ev.content = ContentRef {
        path: Some(path.to_string()),
        ..Default::default()
    };

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "bpf".to_string());
    extra.insert("raw_event_type".to_string(), event.event_type.to_string());
    extra.insert("op_type".to_string(), event.op_type.to_string());
    extra.insert(
        "blocked".to_string(),
        if event.blocked == 1 { "1" } else { "0" }.to_string(),
    );
    extra.insert("comm".to_string(), comm.to_string());
    extra.insert("exe_dev".to_string(), event.exe_dev.to_string());
    extra.insert("exe_ino".to_string(), event.exe_ino.to_string());
    let cwd = c_bytes_to_string(&event.cwd);
    if !cwd.is_empty() {
        extra.insert("cwd".to_string(), cwd);
    }
    let cmdline = c_bytes_to_string(&event.cmdline);
    if !cmdline.is_empty() {
        extra.insert("cmdline".to_string(), cmdline);
    }

    let mut tags = Vec::new();
    if event.blocked == 1 {
        tags.push("kernel_blocked".to_string());
    }
    ev.context = Context {
        tags,
        extra,
        ..Default::default()
    };
    ev
}

pub fn proc_event_to_event(event: &UnifiedEvent, path: &str, comm: &str) -> Event {
    let mut object = Object {
        path: Some(path.to_string()),
        ..Default::default()
    };
    object.inode = Some(event.inode);
    object.device = Some(event.dev.to_string());

    let mut ev = Event::new(
        next_event_id("bpf-proc"),
        default_host(),
        Channel::Fs,
        Operation::Exec,
        object,
    );
    ev.subject = Subject {
        uid: event.uid,
        pid: event.pid,
        tgid: event.pid,
        exe: Some(path.to_string()),
        ..Default::default()
    };
    ev.content = ContentRef {
        path: Some(path.to_string()),
        ..Default::default()
    };

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "bpf".to_string());
    extra.insert("raw_event_type".to_string(), event.event_type.to_string());
    extra.insert(
        "blocked".to_string(),
        if event.blocked == 1 { "1" } else { "0" }.to_string(),
    );
    extra.insert("comm".to_string(), comm.to_string());
    extra.insert("cgid".to_string(), event.cgid.to_string());
    extra.insert("exe_dev".to_string(), event.exe_dev.to_string());
    extra.insert("exe_ino".to_string(), event.exe_ino.to_string());
    extra.insert("ppid".to_string(), event.ppid.to_string());
    extra.insert("pp_dev".to_string(), event.pp_dev.to_string());
    extra.insert("pp_inode".to_string(), event.pp_inode.to_string());
    extra.insert("is_overlay".to_string(), event.is_overlay.to_string());

    let mut tags = Vec::new();
    if event.blocked == 1 {
        tags.push("kernel_blocked".to_string());
    }
    ev.context = Context {
        tags,
        extra,
        ..Default::default()
    };
    ev
}

pub fn netlog_event_to_event(event: &NetLogEvent) -> Event {
    let src_ip = format_ip(event.family, &event.saddr);
    let dst_ip = format_ip(event.family, &event.daddr);
    let src_port = u16::from_be(event.sport);
    let dst_port = u16::from_be(event.dport);
    let outbound = event.log_type == 2;

    let mut ev = Event::new(
        next_event_id("bpf-netlog"),
        default_host(),
        Channel::Network,
        Operation::Connect,
        Object {
            mime: Some(protocol_name(event.protocol).to_string()),
            ..Default::default()
        },
    );
    ev.subject = Subject {
        pid: event.pid,
        tgid: event.pid,
        ..Default::default()
    };

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "bpf".to_string());
    extra.insert("raw_event_type".to_string(), event.event_type.to_string());
    extra.insert("log_type".to_string(), event.log_type.to_string());
    extra.insert("protocol".to_string(), protocol_name(event.protocol).to_string());
    extra.insert("src_ip".to_string(), src_ip.clone());
    extra.insert("src_port".to_string(), src_port.to_string());
    extra.insert("dst_ip".to_string(), dst_ip.clone());
    extra.insert("dst_port".to_string(), dst_port.to_string());
    extra.insert("comm".to_string(), c_bytes_to_string(&event.comm));

    let mut tags = Vec::new();
    tags.push(
        if outbound {
            "network_outbound"
        } else {
            "network_inbound"
        }
        .to_string(),
    );

    ev.context = Context {
        source: Some(format!("{}:{}", src_ip, src_port)),
        destination: Some(format!("{}:{}", dst_ip, dst_port)),
        tags,
        extra,
        ..Default::default()
    };
    ev
}

pub fn pkt_event_to_event(event: &PktEvent) -> Event {
    let src_ip = Ipv4Addr::from(u32::from_be(event.src_ip)).to_string();
    let dst_ip = Ipv4Addr::from(u32::from_be(event.dst_ip)).to_string();
    let src_port = u16::from_be(event.src_port);
    let dst_port = u16::from_be(event.dst_port);

    let mut ev = Event::new(
        next_event_id("bpf-pkt"),
        default_host(),
        Channel::Network,
        Operation::Other,
        Object {
            mime: Some(protocol_name(event.protocol).to_string()),
            ..Default::default()
        },
    );

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "bpf".to_string());
    extra.insert("raw_event_type".to_string(), event.event_type.to_string());
    extra.insert("protocol".to_string(), protocol_name(event.protocol).to_string());
    extra.insert("tcp_flags_set".to_string(), event.tcp_flags_set.to_string());
    extra.insert("src_ip".to_string(), src_ip.clone());
    extra.insert("src_port".to_string(), src_port.to_string());
    extra.insert("dst_ip".to_string(), dst_ip.clone());
    extra.insert("dst_port".to_string(), dst_port.to_string());

    ev.context = Context {
        source: Some(format!("{}:{}", src_ip, src_port)),
        destination: Some(format!("{}:{}", dst_ip, dst_port)),
        tags: vec!["pkt_mod_hit".to_string()],
        extra,
        ..Default::default()
    };
    ev
}

pub fn dns_event_to_event(event: &DnsEvent, domain: &str, resolved_ip: &str) -> Event {
    let mut ev = Event::new(
        next_event_id("bpf-dns"),
        default_host(),
        Channel::Network,
        Operation::Other,
        Object {
            mime: Some("dns".to_string()),
            ..Default::default()
        },
    );

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "bpf".to_string());
    extra.insert("raw_event_type".to_string(), event.event_type.to_string());
    extra.insert("domain".to_string(), domain.to_string());
    extra.insert("resolved_ip".to_string(), resolved_ip.to_string());
    extra.insert("family".to_string(), event.family.to_string());
    extra.insert("ip_cnt".to_string(), event.ip_cnt.to_string());

    ev.context = Context {
        destination: Some(format!("{}:53", domain)),
        tags: vec!["dns_event".to_string()],
        extra,
        ..Default::default()
    };
    ev
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_file_event() -> FileEvent {
        let mut path = [0u8; 256];
        path[..10].copy_from_slice(b"/tmp/a.txt");
        let mut comm = [0u8; 16];
        comm[..3].copy_from_slice(b"cat");
        FileEvent {
            event_type: 1,
            op_type: OP_WRITE,
            blocked: 1,
            _pad: 0,
            pid: 42,
            uid: 1000,
            parent_dev: 7,
            _pad2: 0,
            parent_ino: 99,
            exe_dev: 7,
            _pad3: 0,
            exe_ino: 123,
            comm,
            path,
            cmdline: [0u8; 256],
            cwd: [0u8; 256],
        }
    }

    #[test]
    fn tap_slot_forwards_and_clears() {
        let slot = EventTapSlot::new();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        slot.set(Arc::new(move |event: Event| {
            seen_clone.lock().unwrap().push(event.id.as_str().to_string());
        }));
        let ev = Event::new(
            EventId::from("probe-1"),
            HostId::from("host-a"),
            Channel::Fs,
            Operation::Read,
            Object::default(),
        );
        slot.emit(ev);
        assert_eq!(seen.lock().unwrap().len(), 1);
        slot.clear();
        slot.emit(Event::new(
            EventId::from("probe-2"),
            HostId::from("host-a"),
            Channel::Fs,
            Operation::Read,
            Object::default(),
        ));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn maps_file_event() {
        let ev = file_event_to_event(&sample_file_event(), "/tmp/a.txt", "cat");
        assert_eq!(ev.channel, Channel::Fs);
        assert_eq!(ev.operation, Operation::Write);
        assert_eq!(ev.subject.pid, 42);
        assert_eq!(ev.subject.uid, 1000);
        assert_eq!(ev.object.path.as_deref(), Some("/tmp/a.txt"));
        assert_eq!(ev.content.path.as_deref(), Some("/tmp/a.txt"));
        assert_eq!(ev.context.extra.get("source").map(String::as_str), Some("bpf"));
        assert_eq!(ev.context.extra.get("comm").map(String::as_str), Some("cat"));
        assert!(ev.context.tags.contains(&"kernel_blocked".to_string()));
    }

    #[test]
    fn file_operation_handles_delete_and_rename() {
        assert_eq!(file_operation(OP_DELETE), Operation::Delete);
        assert_eq!(file_operation(OP_RENAME), Operation::Rename);
        assert_eq!(file_operation(OP_CREATE), Operation::Write);
        assert_eq!(file_operation(OP_READ), Operation::Read);
    }

    #[test]
    fn maps_netlog_event() {
        let mut saddr = [0u8; 16];
        saddr[..4].copy_from_slice(&[10, 0, 0, 5]);
        let mut daddr = [0u8; 16];
        daddr[..4].copy_from_slice(&[8, 8, 8, 8]);
        let event = NetLogEvent {
            event_type: 5,
            log_type: 2,
            protocol: 6,
            family: 2,
            pid: 77,
            saddr,
            daddr,
            sport: 12345u16.to_be(),
            dport: 443u16.to_be(),
            comm: [0u8; 16],
        };
        let ev = netlog_event_to_event(&event);
        assert_eq!(ev.channel, Channel::Network);
        assert_eq!(ev.operation, Operation::Connect);
        assert_eq!(ev.subject.pid, 77);
        assert_eq!(
            ev.context.destination.as_deref(),
            Some("8.8.8.8:443")
        );
        assert_eq!(ev.context.extra.get("dst_port").map(String::as_str), Some("443"));
        assert!(ev.context.tags.contains(&"network_outbound".to_string()));
    }

    #[test]
    fn maps_dns_event() {
        let event = DnsEvent {
            event_type: 6,
            family: 2,
            ip_cnt: 1,
            _pad: 0,
            domain: [0u8; 64],
            ips: [8, 8, 8, 8],
        };
        let ev = dns_event_to_event(&event, "example.com", "8.8.8.8");
        assert_eq!(ev.context.destination.as_deref(), Some("example.com:53"));
        assert_eq!(ev.context.extra.get("resolved_ip").map(String::as_str), Some("8.8.8.8"));
        assert!(ev.context.tags.contains(&"dns_event".to_string()));
    }
}

// --- 独立 DLP BPF 采集器事件 (dlp_agent.bpf.c) ---
pub const DLP_OP_READ: u8 = 1;
pub const DLP_OP_WRITE: u8 = 2;
pub const DLP_OP_CREATE: u8 = 4;
pub const DLP_OP_DELETE: u8 = 8;
pub const DLP_OP_RENAME: u8 = 16;

pub const DLP_PATH_MAX: usize = 256;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DlpFileEvent {
    pub ts_ns: u64,
    pub dev: u64,
    pub inode: u64,
    pub parent_dev: u64,
    pub parent_inode: u64,
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub _pad: u32,
    pub op: u8,
    pub flags: u8,
    pub path_len: u16,
    pub comm: [u8; 16],
    pub path: [u8; DLP_PATH_MAX],
    pub old_path: [u8; DLP_PATH_MAX],
}

const _: () = assert!(std::mem::size_of::<DlpFileEvent>() == 592);

fn fixed_c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

pub fn dlp_bpf_event_to_event(ev: &DlpFileEvent) -> Event {
    let path = fixed_c_string(&ev.path);
    let old_path = fixed_c_string(&ev.old_path);
    let comm = fixed_c_string(&ev.comm);

    let operation = if ev.op & DLP_OP_RENAME != 0 {
        Operation::Rename
    } else if ev.op & DLP_OP_DELETE != 0 {
        Operation::Delete
    } else if ev.flags & 1 != 0 || ev.op & DLP_OP_WRITE != 0 {
        Operation::Write
    } else if ev.op & DLP_OP_READ != 0 {
        Operation::Read
    } else {
        Operation::Other
    };

    let mut event = Event::new(
        next_event_id("dlp-bpf"),
        default_host(),
        Channel::Fs,
        operation,
        Object {
            path: Some(path.clone()),
            inode: Some(ev.inode),
            device: Some(ev.dev.to_string()),
            ..Default::default()
        },
    );
    event.subject = Subject {
        uid: ev.uid,
        pid: ev.pid,
        tgid: ev.tgid,
        ..Default::default()
    };
    event.content = ContentRef {
        path: Some(path),
        ..Default::default()
    };

    let mut extra = BTreeMap::new();
    extra.insert("source".to_string(), "dlp-bpf".to_string());
    extra.insert("comm".to_string(), comm);
    extra.insert("op_bits".to_string(), ev.op.to_string());
    extra.insert("flags".to_string(), ev.flags.to_string());
    extra.insert("dev".to_string(), ev.dev.to_string());
    extra.insert("inode".to_string(), ev.inode.to_string());
    if !old_path.is_empty() {
        extra.insert("old_path".to_string(), old_path);
    }
    let mut tags = vec!["dlp_bpf".to_string()];
    if ev.flags & 1 != 0 {
        tags.push("created".to_string());
    }
    event.context = Context {
        tags,
        extra,
        ..Default::default()
    };
    event
}

#[cfg(test)]
mod dlp_bpf_tests {
    use super::*;

    fn sample_event() -> DlpFileEvent {
        let mut ev: DlpFileEvent = unsafe { std::mem::zeroed() };
        ev.dev = 2050;
        ev.inode = 42;
        ev.parent_dev = 2050;
        ev.parent_inode = 41;
        ev.pid = 100;
        ev.tgid = 100;
        ev.uid = 1000;
        ev.op = DLP_OP_WRITE | DLP_OP_CREATE;
        ev.flags = 1;
        let path = b"/home/zebra/aa.out";
        ev.path[..path.len()].copy_from_slice(path);
        let old = b"/home/zebra/old.out";
        ev.old_path[..old.len()].copy_from_slice(old);
        ev.comm[..4].copy_from_slice(b"bash");
        ev
    }

    #[test]
    fn maps_dlp_bpf_event_to_core_event() {
        let ev = sample_event();
        let out = dlp_bpf_event_to_event(&ev);
        assert_eq!(out.channel, Channel::Fs);
        assert_eq!(out.operation, Operation::Write);
        assert_eq!(out.object.path.as_deref(), Some("/home/zebra/aa.out"));
        assert_eq!(out.subject.pid, 100);
        assert_eq!(out.subject.uid, 1000);
        assert_eq!(
            out.context.extra.get("source").map(String::as_str),
            Some("dlp-bpf")
        );
        assert_eq!(
            out.context.extra.get("old_path").map(String::as_str),
            Some("/home/zebra/old.out")
        );
        assert!(out.context.tags.contains(&"created".to_string()));
    }

    #[test]
    fn maps_rename_delete_read_ops() {
        let mut ev = sample_event();
        ev.op = DLP_OP_RENAME;
        ev.flags = 0;
        assert_eq!(dlp_bpf_event_to_event(&ev).operation, Operation::Rename);
        ev.op = DLP_OP_DELETE;
        assert_eq!(dlp_bpf_event_to_event(&ev).operation, Operation::Delete);
        ev.op = DLP_OP_READ;
        assert_eq!(dlp_bpf_event_to_event(&ev).operation, Operation::Read);
    }
}
