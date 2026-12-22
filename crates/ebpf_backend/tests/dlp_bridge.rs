use ebpf_backend::dlp::{
    dns_event_to_event, file_event_to_event, netlog_event_to_event, pkt_event_to_event,
    proc_event_to_event, EventTapSlot,
};
use ebpf_backend::types::{
    DnsEvent, FileEvent, NetLogEvent, PktEvent, UnifiedEvent, OP_CREATE, OP_DELETE, OP_READ,
    OP_RENAME, OP_WRITE,
};
use lg_core::{Channel, Event, EventId, HostId, Object, Operation};
use std::sync::{Arc, Mutex};

fn zeroed<T>() -> T {
    unsafe { std::mem::zeroed() }
}

#[test]
fn tap_slot_forwards_and_clears() {
    let slot = EventTapSlot::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = seen.clone();
    slot.set(Arc::new(move |event: Event| {
        seen_clone.lock().unwrap().push(event.id.as_str().to_string());
    }));
    slot.emit(Event::new(
        EventId::from("probe-1"),
        HostId::from("host-a"),
        Channel::Fs,
        Operation::Read,
        Object::default(),
    ));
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
fn maps_ebpf_file_event() {
    let mut event: FileEvent = zeroed();
    event.event_type = 1;
    event.op_type = OP_WRITE;
    event.blocked = 1;
    event.pid = 42;
    event.uid = 1000;
    event.parent_dev = 7;
    event.parent_ino = 99;
    event.path[..10].copy_from_slice(b"/tmp/a.txt");
    event.comm[..3].copy_from_slice(b"cat");

    let ev = file_event_to_event(&event, "/tmp/a.txt", "cat");
    assert_eq!(ev.channel, Channel::Fs);
    assert_eq!(ev.operation, Operation::Write);
    assert_eq!(ev.subject.pid, 42);
    assert_eq!(ev.subject.uid, 1000);
    assert_eq!(ev.object.path.as_deref(), Some("/tmp/a.txt"));
    assert_eq!(ev.context.extra.get("source").map(String::as_str), Some("bpf"));
    assert!(ev.context.tags.contains(&"kernel_blocked".to_string()));
}

#[test]
fn file_operation_mapping_covers_delete_rename_create_read() {
    let mut event: FileEvent = zeroed();
    for (op, expected) in [
        (OP_CREATE, Operation::Write),
        (OP_DELETE, Operation::Delete),
        (OP_RENAME, Operation::Rename),
        (OP_READ, Operation::Read),
    ] {
        event.op_type = op;
        let ev = file_event_to_event(&event, "/tmp/a", "cat");
        assert_eq!(ev.operation, expected);
    }
}

#[test]
fn maps_ebpf_proc_event() {
    let mut event: UnifiedEvent = zeroed();
    event.event_type = 2;
    event.dev = 7;
    event.inode = 123;
    event.cgid = 55;
    event.pid = 42;
    event.uid = 1000;
    event.blocked = 1;
    event.path[..9].copy_from_slice(b"/bin/bash");
    event.comm[..4].copy_from_slice(b"bash");

    let ev = proc_event_to_event(&event, "/bin/bash", "bash");
    assert_eq!(ev.channel, Channel::Fs);
    assert_eq!(ev.operation, Operation::Exec);
    assert_eq!(ev.subject.pid, 42);
    assert_eq!(ev.subject.exe.as_deref(), Some("/bin/bash"));
    assert_eq!(ev.context.extra.get("comm").map(String::as_str), Some("bash"));
    assert!(ev.context.tags.contains(&"kernel_blocked".to_string()));
}

#[test]
fn maps_ebpf_network_events() {
    let mut netlog: NetLogEvent = zeroed();
    netlog.event_type = 5;
    netlog.log_type = 2;
    netlog.protocol = 6;
    netlog.family = 2;
    netlog.pid = 77;
    netlog.saddr[..4].copy_from_slice(&[10, 0, 0, 5]);
    netlog.daddr[..4].copy_from_slice(&[8, 8, 8, 8]);
    netlog.sport = 12345u16.to_be();
    netlog.dport = 443u16.to_be();
    let ev = netlog_event_to_event(&netlog);
    assert_eq!(ev.channel, Channel::Network);
    assert_eq!(ev.operation, Operation::Connect);
    assert_eq!(ev.context.destination.as_deref(), Some("8.8.8.8:443"));
    assert!(ev.context.tags.contains(&"network_outbound".to_string()));

    let mut pkt: PktEvent = zeroed();
    pkt.event_type = 3;
    pkt.protocol = 6;
    pkt.src_ip = u32::from_be_bytes([198, 51, 100, 9]).to_be();
    pkt.dst_ip = u32::from_be_bytes([10, 0, 0, 1]).to_be();
    pkt.src_port = 55555u16.to_be();
    pkt.dst_port = 8080u16.to_be();
    let ev = pkt_event_to_event(&pkt);
    assert_eq!(ev.channel, Channel::Network);
    assert_eq!(ev.context.destination.as_deref(), Some("10.0.0.1:8080"));
    assert!(ev.context.tags.contains(&"pkt_mod_hit".to_string()));

    let mut dns: DnsEvent = zeroed();
    dns.event_type = 6;
    dns.family = 2;
    dns.ip_cnt = 1;
    dns.ips = [8, 8, 8, 8];
    let ev = dns_event_to_event(&dns, "example.com", "8.8.8.8");
    assert_eq!(ev.context.destination.as_deref(), Some("example.com:53"));
    assert_eq!(ev.context.extra.get("resolved_ip").map(String::as_str), Some("8.8.8.8"));
}
