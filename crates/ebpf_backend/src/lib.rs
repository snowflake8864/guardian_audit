use aya::maps::Array as AyaArray;
use aya::maps::HashMap as AyaHashMap;
use aya::maps::RingBuf;
use futures_util::TryStreamExt;
use log::{info, warn};
use logging::log_info;
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute};
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::RouteMessageBuilder;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub mod backdoor;
pub mod capability;
pub mod container_watch;
pub mod dpi_parser;
pub mod dlp;
pub mod loader;
pub mod types;
use common::backend::SecurityBackend;
use loader::ModularLoader;
use types::*;

/// Maps (file_mode, run_mode, type_idx) → n_type for alert reporting.
/// file_mode: 0=file, 1=directory
/// run_mode:  0=monitor, 1=protect
/// type_idx:  0=CREATE, 1=DELETE, 2=MODIFY, 3=OPEN, 4=RENAME
static WARN_LOG_TYPE: [[[u16; 5]; 2]; 2] = [
    [
        // file_mode=0 (regular file)
        [3001, 3002, 3003, 3004, 3005], // monitor
        [3101, 3102, 3103, 3104, 3105], // protect
    ],
    [
        // file_mode=1 (directory)
        [2001, 2002, 2003, 2004, 2005], // monitor
        [2101, 2102, 2103, 2104, 2105], // protect
    ],
];

/// 自保专用目录保护列表（与 DPI dir_policies 独立）。
/// (路径, 是否保护整个目录子树, 文件名前缀列表)
const SELF_PROTECT_DIRS: &[(&str, bool, &[&str])] = &[
    ("/opt/osec", true, &[]),
    ("/var/lib/dpkg/info", false, &["osec."]),
    (
        "/etc/systemd/system/multi-user.target.wants",
        false,
        &["osec.", "agent_manager."],
    ),
];

/// eBPF 后端 — 按需加载 proc/file/net 模块，通过 BPF maps 下发规则
pub struct EbpfBackend {
    dlp_event_tap: dlp::EventTapSlot,
    loader: Arc<Mutex<ModularLoader>>,
    file_loaded: bool,
    proc_loaded: bool,
    net_loaded: bool,
    dns_loaded: bool,
    /// 功能开关 (对应 *_SWITCH 配置)
    file_switch: bool,
    proc_switch: AtomicBool,
    /// syslog_process_switch：控制进程启动系统日志（EdrProcessLog → /v1/putsyslog）
    syslog_process_switch: AtomicBool,
    /// 进程黑白名单策略是否已加载（决定何时允许开启进程检测）
    proc_detection_enabled: AtomicBool,
    /// 当前已纳入自保的 MagicArmorAgent PID（0=无），用于 manager 重启时清理旧 PID
    agent_manager_pid: AtomicU32,
    /// 防护模式 (对应 *_PROTECT 配置): false=监控, true=保护
    file_protect: bool,
    /// 防篡改目录操作开关（feature_switches[2]）：false=目录创建/删除不受防篡改约束
    tamper_dir_guard: bool,
    proc_protect: bool,
    pub interface: String,
    pub engine: String,
    /// MD5 → [(dev, inode, path)] 映射（后台扫描填充）
    pub md5_map: Arc<RwLock<std::collections::HashMap<String, Vec<Md5Entry>>>>,
    /// (dev, inode) → {md5, mtime, path}：以文件身份为主键的 MD5 表。
    /// BPF 进程事件与后台扫描共用；inode 全局唯一，宿主机/容器(其它 mount ns)进程
    /// 统一按此查表，不依赖路径字符串。与 md5_map 互为正反查询。
    pub inode_md5_map: Arc<RwLock<std::collections::HashMap<(u64, u64), InodeMd5Rec>>>,
    /// 容器 overlay 底层 inode → 文件记录（跨挂载稳定，供首启/磁盘扫描兜底）。
    /// 同一 inode 可能对应多条记录：冲突（不同 md5）时拒绝写 ino allow。
    overlay_inode_index: Arc<RwLock<std::collections::HashMap<u64, Vec<OverlayInodeRec>>>>,
    /// 已下发的 proc_rules_ino keys（用于清除/刷新）
    active_ino_rules: Arc<Mutex<Vec<u64>>>,
    /// 已扫描的容器层目录 → 目录 mtime（秒），用于增量扫描跳过未变化层
    layer_scan_cache: Arc<Mutex<std::collections::HashMap<String, i64>>>,
    /// 进程规则缓存 (whitelist, blacklist)
    process_cache: Arc<Mutex<(Vec<String>, Vec<String>)>>,
    /// 待下发规则缓存: hash → action (0=white, 1=black), 用于 md5_map 尚未包含该 hash 时暂存
    pending_rules: Arc<Mutex<std::collections::HashMap<String, u8>>>,
    /// 已下发规则缓存: hash → action (0=white, 1=black), 用于模式切换时刷新 BPF proc_rules
    applied_rules: Arc<Mutex<std::collections::HashMap<String, u8>>>,
    /// eBPF ring buffer 读取器（从 proc_agent 的 event_ringbuf 读取进程拦截/监控事件）
    proc_ringbuf: Arc<Mutex<Option<RingBuf<aya::maps::MapData>>>>,
    /// eBPF ring buffer 读取器（从 file_agent 的 event_ringbuf 读取文件拦截/监控事件）
    file_ringbuf: Arc<Mutex<Option<RingBuf<aya::maps::MapData>>>>,
    /// eBPF ring buffer 读取器（从 net_agent 的 pkt_events 读取虚开端口命中事件）
    net_ringbuf: Arc<Mutex<Option<RingBuf<aya::maps::MapData>>>>,
    /// eBPF ring buffer 读取器（从 net_agent 的 netlog_events 读取对内/对外通信事件）
    netlog_ringbuf: Arc<Mutex<Option<RingBuf<aya::maps::MapData>>>>,
    /// DNS 审计 ringbuf（dns_agent.bpf.o 的 dns_events）
    dns_ringbuf: Arc<Mutex<Option<RingBuf<aya::maps::MapData>>>>,
    /// 独立 DLP 采集器 ringbuf（dlp_agent.bpf.o 的 dlp_events）
    dlp_ringbuf: Arc<Mutex<Option<RingBuf<aya::maps::MapData>>>>,
    /// DNS 审计是否生效（对应 syslog_dns_switch / defense_switch bit12）。
    /// dns_agent 是否加载由 DNS_AGENT 决定，只有该开关为 true 时才采集上报。
    dns_audit_switch: AtomicBool,
    /// 对内/对外通信开关位：bit0=对内(syslog_inner), bit1=对外(syslog_outer)
    netlog_switch: AtomicU32,
    /// 最近一次下发的业务端口表（避免重复刷新 BPF map）
    last_business_ports: Mutex<Vec<u16>>,
    /// 最近一次下发的管理服务器 IP（host 字节序），用于对外通信日志过滤
    server_ips: Mutex<Vec<std::net::IpAddr>>,
    /// path → (md5, mtime) 缓存（后台扫描填充 + 首次命中时补充）
    pub path_hash_cache: Arc<RwLock<std::collections::HashMap<String, (String, u64)>>>,
    /// DPI patterns buffer — accumulated until `build` triggers matching
    dpi_pat_buffer: Arc<Mutex<String>>,
    /// DPI rules buffer — accumulated until `build` triggers matching
    dpi_rule_buffer: Arc<Mutex<String>>,
    /// DPI true process buffer
    dpi_tp_buffer: Arc<Mutex<String>>,
    /// Active dir_policies keys for clear operations
    active_dir_keys: Arc<Mutex<Vec<DirKey>>>,
    /// 祖先策略 dir_policy_ancestors map 已写入 keys（clear 用）
    active_dir_ancestor_keys: Arc<Mutex<Vec<DirKey>>>,
    /// Active file_policies keys (具体文件) for clear operations
    active_file_keys: Arc<Mutex<Vec<DirKey>>>,
    /// Active file_name_policies keys (父目录+文件名兜底) for clear operations
    active_file_name_keys: Arc<Mutex<Vec<FileNameKey>>>,
    /// 全局信任目录 trusted_dirs 已写入 keys（file/proc 两个 BPF 对象各一份，clear 用）
    active_trusted_dir_keys: Arc<Mutex<Vec<DirKey>>>,
    /// 勒索后缀 extort_suffixes map 中已写入的 keys（clear 用）
    active_extort_suffix_keys: Arc<Mutex<Vec<ExtortSuffixKey>>>,
    /// 目录型勒索 extort_dirs map 中已写入的 keys（clear 用）
    active_extort_dir_keys: Arc<Mutex<Vec<DirKey>>>,
    /// 目录型勒索 extort_dir_ancestors map 中已写入的 keys（clear 用）
    active_extort_ancestor_keys: Arc<Mutex<Vec<DirKey>>>,
    /// 勒索信任进程 extort_trusted map 中已写入的 keys（clear 用）
    active_extort_trust: Arc<Mutex<Vec<ExtortProcKey>>>,
    /// 勒索策略中 hash → 允许的规则索引位图（后续发现该可执行文件时补写 extort_trusted）
    extort_trust_hashes: Arc<Mutex<std::collections::HashMap<String, u32>>>,
    /// 防篡改信任进程 tamper_trusted map 已写入 keys（clear 用）
    active_tamper_trust: Arc<Mutex<Vec<ExtortProcKey>>>,
    /// 防篡改 TPNC hash -> 位图（未解析时后续补写）
    tamper_trust_hashes: Arc<Mutex<std::collections::HashMap<String, u64>>>,
    /// 目录 (dev,inode) → 全路径缓存：用于 delete/rename 事件在用户态补全全路径，
    /// 由策略目录预展开、file_open 全路径事件、/proc/<pid>/cwd 逐步填充。
    dir_path_cache: Arc<RwLock<std::collections::HashMap<(u64, u64), String>>>,
    /// 进程信任白名单 patterns buffer — 累积到 build 时解析为 (dev,inode)
    proc_pat_buffer: Arc<Mutex<String>>,
    /// 已下发的进程信任白名单 proc_rules keys（用于 clear 时按 (dev,inode) 移除）
    active_proc_whitelist: Arc<Mutex<Vec<ProcKey>>>,
    /// 虚拟开端口（VIR_OPEN_PORT）策略状态：镜像驱动的"攒齐一批→整体生效"语义
    vir_port_state: Arc<Mutex<VirPortState>>,
    /// NET_AGENT 挂载时修改的 sysctl 原始值（退出时还原）
    net_sysctl_state: Mutex<Option<NetSysctlState>>,
    /// 源地址阻断（对齐驱动 block_saddr）：已写入 saddr_block_rules 的 key
    saddr_block_keys: Mutex<Vec<u32>>,
    /// 最近一次下发的阻断 IP 全量列表（开关重开时据此恢复）
    saddr_latest: Mutex<Vec<String>>,
    /// 动态阻断总开关（对应驱动 net_block_enable / write_netblock_switch）
    netblock_enabled: AtomicBool,
    /// 虚开端口邻居维护线程是否已启动（防止重复启动）
    neigh_resolver_started: AtomicBool,
    /// 规则下发触发邻居巡检的通道（bool = 是否强制刷新）
    neigh_trigger_tx: Mutex<Option<mpsc::Sender<bool>>>,
    /// 上次容器 overlay 补扫时间戳（秒），节流用：300 秒内不重复扫描
    last_overlay_rescan: std::sync::atomic::AtomicU64,
    /// 动态容器 cgroup 收集器：cgid -> 容器（仅 eBPF 模式存在）
    container_watcher: Arc<container_watch::ContainerWatcher>,
}

#[derive(Debug, Clone)]
pub struct Md5Entry {
    pub inode: u64,
    pub dev: u64,
    pub path: String,
    /// 文件 mtime（秒）；容器条目为 0（宿主机不可 stat），用于规避 inode 复用误映射。
    pub mtime: u64,
}

/// overlay 文件身份的底层记录。inode 为底层 fs inode（与 overlay i_ino 一致），
/// underlying_dev 为底层 fs 设备号，用于跨 data-root/文件系统冲突检测。
/// 既包含容器层文件，也包含宿主机可执行文件：runc-dmz 等运行时会把宿主机
/// 二进制通过 overlayfs 重新 exec，此时 dev 变成 overlay 匿名设备号，但 inode
/// 仍保留底层 inode，必须靠该索引才能跨挂载命中。
#[derive(Debug, Clone)]
pub struct OverlayInodeRec {
    pub md5: String,
    pub path: String,
    pub underlying_dev: u64,
    pub size: u64,
    pub prefix_hash: u64,
    /// 该路径是否属于容器 rootfs；仅影响告警展示，不影响规则匹配。
    pub is_container: bool,
}

// ── 虚拟开端口（端口虚开/重定向）──
/// 单条 VIR_OPEN_PORT 规则（对应驱动 network_dos.c 的 NetworkKernelRulesInfo）
#[derive(Debug, Clone, Default)]
struct VirPortRule {
    /// IPPROTO 编号：6=TCP, 17=UDP（VIR_OPEN_PORT 文本 1=tcp 2=udp，解析时换算）
    protocol: u8,
    /// 虚开的本机 IP（规则的 source_ip 字段，网络字节序；0=任意，走 find_net_rule wildcard 命中）
    dst_ip: u32,
    start_port: u16,
    end_port: u16,
    /// 重定向目标 IP（规则的 dest_ip 字段，网络字节序，非 0）
    dest_ip: u32,
    /// true=dest_port_type==1，保持原端口转发；false=用 redirect_port
    keep_port: bool,
    /// 重定向端口（主机字节序）
    redirect_port: u16,
    /// 告警等级（策略 addr_type & 0x1f，对应驱动 osec_report->type / 上报 weight）
    addr_type: u8,
}

/// VIR_OPEN_PORT 攒批状态。
/// 镜像驱动语义：index==0 重置缓冲；index+1==total 时整批生效；
/// vir_open_port_switch 为总闸（对应驱动 NET_DOS_ENABLE），关闭时规则表清空。
#[derive(Debug, Default)]
struct VirPortState {
    /// 对应 vir_open_port_switch 总闸（驱动 NET_DOS_ENABLE）。
    /// None=未收到过开关行，视为开启 —— eBPF 模式下若总闸行从未到达，
    /// 默认关闭会导致规则永远不生效。
    enabled: Option<bool>,
    expect_total: usize,
    pending: Vec<VirPortRule>,
    /// 最近一次完整下发且已生效的规则集（总闸重开时据此恢复写入）
    latest: Vec<VirPortRule>,
}

/// 网络转发 sysctl 原始值（退出时还原，对齐老框架 setup_sysctl/restore_sysctl）
#[derive(Debug)]
struct NetSysctlState {
    accept_local_all: Option<String>,
    accept_local_iface: Option<String>,
    ip_forward: Option<String>,
    interface: String,
}

/// XDP 端口重定向依赖的内核转发设置：
/// - SNAT 后转发包的源 IP 是本机地址，内核默认按 martian 丢弃，需 accept_local=1
/// - 重定向转发本身需要 ip_forward=1
/// 仅在 NET_AGENT 启用挂载时设置；进程退出时由 shutdown() 还原原值。
fn apply_net_sysctls(interface: &str) -> NetSysctlState {
    let iface_path = format!("/proc/sys/net/ipv4/conf/{}/accept_local", interface);
    let items: [(&str, &str); 3] = [
        ("/proc/sys/net/ipv4/conf/all/accept_local", "1"),
        (&iface_path, "1"),
        ("/proc/sys/net/ipv4/ip_forward", "1"),
    ];
    let state = NetSysctlState {
        accept_local_all: std::fs::read_to_string(items[0].0)
            .ok()
            .map(|s| s.trim().to_string()),
        accept_local_iface: std::fs::read_to_string(items[1].0)
            .ok()
            .map(|s| s.trim().to_string()),
        ip_forward: std::fs::read_to_string(items[2].0)
            .ok()
            .map(|s| s.trim().to_string()),
        interface: interface.to_string(),
    };

    info!("[EbpfBackend] 应用网络转发 sysctl (iface={})...", interface);
    for (path, val) in items {
        match std::fs::write(path, val) {
            Ok(()) => info!("[EbpfBackend] ✅ sysctl {} = {}", path, val),
            Err(e) => warn!("[EbpfBackend] ⚠ 写 {}={} 失败: {}", path, val, e),
        }
    }
    state
}

fn restore_net_sysctls(state: &NetSysctlState) {
    let pairs = [
        (
            format!("/proc/sys/net/ipv4/conf/{}/accept_local", state.interface),
            &state.accept_local_iface,
        ),
        (
            "/proc/sys/net/ipv4/conf/all/accept_local".to_string(),
            &state.accept_local_all,
        ),
        (
            "/proc/sys/net/ipv4/ip_forward".to_string(),
            &state.ip_forward,
        ),
    ];
    info!("[EbpfBackend] 还原网络转发 sysctl...");
    for (path, orig) in pairs {
        if let Some(v) = orig {
            match std::fs::write(&path, v) {
                Ok(()) => info!("[EbpfBackend] ✅ 还原 {} = {}", path, v),
                Err(e) => warn!("[EbpfBackend] ⚠ 还原 {}={} 失败: {}", path, v, e),
            }
        } else {
            info!("[EbpfBackend] {} 无原始值（原本不可读），跳过还原", path);
        }
    }
}

/// 解析 VIR_OPEN_PORT 行里的 IP 字段为网络字节序 u32。
/// 空串 / `""` 占位 / 0.0.0.0 / 255.255.255.255 → 0
/// （对齐驱动 `eip != 4294967295 && eip != 0 才转发` 的判断，避免全网重定向）。
fn parse_vir_ip(s: &str) -> u32 {
    let s = s.trim().trim_matches('"');
    match s.parse::<Ipv4Addr>() {
        Ok(a) if !a.is_unspecified() && !a.is_broadcast() => u32::from(a).to_be(),
        _ => 0,
    }
}

/// 解析一行 VIR_OPEN_PORT 规则，返回 (index, total, Option<rule>)。
/// 协议非 tcp/udp、IPv6、无有效 dest_ip 或既不保端口也无 redirectPort 的规则
/// （纯告警模式，eBPF 无对应语义）返回 None，但仍推进 index/total 计数。
fn parse_vir_open_port_line(line: &str) -> Option<(usize, usize, Option<VirPortRule>)> {
    let rest = line.trim().strip_prefix("VIR_OPEN_PORT ")?;
    let mut index: Option<usize> = None;
    let mut total: Option<usize> = None;
    let mut id = 0u32;
    let mut rule = VirPortRule::default();
    let mut proto_num = 0u8;
    let mut is_ipv4 = true;

    // 按 key=value 词法解析，兼容字段间的多余空格（下发端格式串里有双空格）
    for tok in rest.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k {
            "index" => index = v.parse::<usize>().ok(),
            "total" => total = v.parse::<usize>().ok(),
            "id" => id = v.parse::<u32>().unwrap_or(0),
            "protocol" => proto_num = v.parse::<u8>().unwrap_or(0),
            "is_ipv4" => is_ipv4 = v.parse::<u8>().unwrap_or(1) == 1,
            "source_ip" => rule.dst_ip = parse_vir_ip(v),
            "start_port" => rule.start_port = v.parse::<u16>().unwrap_or(0),
            "end_port" => rule.end_port = v.parse::<u16>().unwrap_or(0),
            "dest_ip" => rule.dest_ip = parse_vir_ip(v),
            // dest_port_type==1 → 保持原端口转发（与驱动 forward_dport 逻辑一致）
            "dest_port_type" => rule.keep_port = (v.parse::<u32>().unwrap_or(0) & 1) == 1,
            "redirectPort" => rule.redirect_port = v.parse::<u16>().unwrap_or(0),
            // 告警等级，上报 weight 用（对齐驱动 osec_report->type）
            "addr_type" => rule.addr_type = (v.parse::<u32>().unwrap_or(0) & 0x1f) as u8,
            _ => {} // type 字符串在 eBPF 侧无对应语义，忽略
        }
    }

    let (i, t) = (index?, total?);

    let mut r = Some(rule);
    if !is_ipv4 || proto_num == 0 {
        warn!(
            "[EbpfBackend] VIR_OPEN_PORT id={} {} 规则，XDP 仅支持 IPv4 tcp/udp，跳过",
            id,
            if is_ipv4 { "协议未知" } else { "为 IPv6" }
        );
        r = None;
    } else {
        let mut rule = r.take().unwrap();
        if rule.keep_port {
            // 保持原端口转发：不修改目的端口
            rule.redirect_port = 0;
        }
        // 纯告警规则（无有效 dest_ip 或无重定向端口）不再丢弃：
        // 以"零改写"条目写入 pkt_mod_rules，命中后仍产生事件用于上报告警，
        // 对齐驱动行为（端口区间命中即上报 openport 审计，无论是否转发）。
        // 协议换算：文本 1=tcp 2=udp → IPPROTO 6/17
        rule.protocol = match proto_num {
            1 => 6,
            _ => 17,
        };
        r = Some(rule);
    }
    Some((i, t, r))
}

/// 解析进程模式行 `name=...,key=...,match_full_path=1`，返回 (name, key, match_full_path)。
fn parse_process_pattern_line(line: &str) -> Option<(&str, &str, bool)> {
    let mut name = None;
    let mut key = None;
    let mut full = false;
    for kv in line.trim().split(',') {
        let kv = kv.trim();
        if let Some(v) = kv.strip_prefix("name=") {
            name = Some(v);
        } else if let Some(v) = kv.strip_prefix("key=") {
            key = Some(v);
        } else if kv == "match_full_path=1" {
            full = true;
        }
    }
    Some((name?, key?, full))
}

/// 把路径 stat 成 (dev, inode)，只接受普通文件（跟随符号链接）。
fn stat_path_to_proc_key(path: &str) -> Option<ProcKey> {
    use std::os::linux::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(ProcKey {
        dev: meta.st_dev() as u32,
        inode: meta.st_ino(),
    })
}

/// 纯 Rust 邻居维护器：标准 NETLINK_ROUTE 查询路由/邻居，并固化永久邻居项。
/// 不依赖外部 `ip` / `ping` 命令；仅在 eBPF 模式的专用线程内创建和使用。
struct NeighManager {
    rt: tokio::runtime::Runtime,
    handle: rtnetlink::Handle,
    fallback_ifindex: u32,
}

impl NeighManager {
    fn new(interface: &str) -> anyhow::Result<Self> {
        let cname = std::ffi::CString::new(interface)?;
        let fallback_ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let handle = rt.block_on(async {
            let (conn, handle, _events) = rtnetlink::new_connection()?;
            tokio::spawn(conn);
            Ok::<_, std::io::Error>(handle)
        })?;
        Ok(Self {
            rt,
            handle,
            fallback_ifindex,
        })
    }

    /// 等价于 `ip route get <dst>`：返回 (网关, 出接口 ifindex)。
    /// 直连目标没有网关，网关位置返回 None，用目标 IP 本身作为邻居对象。
    fn resolve_next_hop(&self, dst: Ipv4Addr) -> Result<(Option<Ipv4Addr>, u32), String> {
        self.rt.block_on(async {
            let msg = RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(dst, 32)
                .build();
            let mut routes = self
                .handle
                .route()
                .get(msg)
                .execute();
            while let Some(route) = routes
                .try_next()
                .await
                .map_err(|e| format!("路由查询失败: {}", e))?
            {
                let mut gw = None;
                let mut oif = None;
                for attr in &route.attributes {
                    match attr {
                        RouteAttribute::Gateway(RouteAddress::Inet(ip)) => gw = Some(*ip),
                        RouteAttribute::Oif(i) => oif = Some(*i),
                        _ => {}
                    }
                }
                if let Some(i) = oif {
                    return Ok((gw, i));
                }
            }
            Ok((None, self.fallback_ifindex))
        })
    }

    /// 等价于 `ip neigh show <ip>`，返回 (MAC, 状态)。
    fn get_neighbor(
        &self,
        ip: Ipv4Addr,
        ifindex: u32,
    ) -> Result<Option<(Vec<u8>, NeighbourState)>, String> {
        self.rt.block_on(async {
            let mut stream = self
                .handle
                .neighbours()
                .get()
                .set_address_family(AddressFamily::Inet)
                .execute();
            while let Some(n) = stream
                .try_next()
                .await
                .map_err(|e| format!("邻居查询失败: {}", e))?
            {
                if n.header.ifindex != ifindex {
                    continue;
                }
                let mut matched = false;
                let mut mac = Vec::new();
                for attr in &n.attributes {
                    match attr {
                        NeighbourAttribute::Destination(NeighbourAddress::Inet(a)) if *a == ip => {
                            matched = true
                        }
                        NeighbourAttribute::LinkLayerAddress(v) => mac = v.clone(),
                        _ => {}
                    }
                }
                if matched {
                    return Ok(Some((mac, n.header.state)));
                }
            }
            Ok(None)
        })
    }

    /// 用一次 UDP 发送触发内核 ARP（无需 CAP_NET_RAW，等价于 ping 触发解析的效果）。
    fn probe(&self, ip: Ipv4Addr) -> Result<(), String> {
        let sock = UdpSocket::bind("0.0.0.0:0")
            .map_err(|e| format!("UDP 探测 socket 失败: {}", e))?;
        sock.send_to(&[0u8; 1], (ip, 9))
            .map_err(|e| format!("UDP 探测发送失败: {}", e))?;
        Ok(())
    }

    fn wait_for_mac(
        &self,
        ip: Ipv4Addr,
        ifindex: u32,
        tries: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        self.probe(ip)?;
        for _ in 0..tries {
            std::thread::sleep(Duration::from_millis(100));
            if let Some((mac, state)) = self.get_neighbor(ip, ifindex)? {
                if !mac.is_empty()
                    && !matches!(state, NeighbourState::Incomplete | NeighbourState::Failed)
                {
                    return Ok(Some(mac));
                }
            }
        }
        Ok(None)
    }

    /// 强制刷新时先删除 PERMANENT 项，否则旧 MAC 会抑制 ARP，检测不到 MAC 变化。
    fn delete(&self, ip: Ipv4Addr, ifindex: u32) -> Result<(), String> {
        self.rt.block_on(async {
            let mut msg = NeighbourMessage::default();
            msg.header.family = AddressFamily::Inet;
            msg.header.ifindex = ifindex;
            msg.attributes.push(NeighbourAttribute::Destination(
                NeighbourAddress::Inet(ip),
            ));
            self.handle
                .neighbours()
                .del(msg)
                .execute()
                .await
                .map_err(|e| format!("删除邻居失败: {}", e))
        })
    }

    /// `ip neigh replace ... nud permanent` 的纯 Rust 等价实现。
    fn replace_permanent(&self, ip: Ipv4Addr, ifindex: u32, mac: &[u8]) -> Result<(), String> {
        self.rt.block_on(async {
            self.handle
                .neighbours()
                .add(ifindex, IpAddr::V4(ip))
                .link_layer_address(mac)
                .state(NeighbourState::Permanent)
                .replace()
                .execute()
                .await
                .map_err(|e| format!("固化邻居失败: {}", e))
        })
    }
}

impl EbpfBackend {
    pub fn new(
        bpf_dir: &str,
        file_enabled: bool,
        file_switch: bool,
        file_protect: bool,
        tamper_dir_guard: bool,
        proc_enabled: bool,
        proc_switch: bool,
        syslog_process_switch: bool,
        proc_protect: bool,
        extortion_switch: bool,
        extortion_protect: bool,
        net_enabled: bool,
        dns_switch: bool,
        dns_audit_switch: bool,
        interface: &str,
        engine: &str,
        proc_rules_max_entries: u32,
    ) -> anyhow::Result<Self> {
        let mut loader = ModularLoader::new();
        let mut file_loaded = false;
        let mut proc_loaded = false;
        let mut net_loaded = false;

        info!("[EbpfBackend] ===== 开始加载 eBPF 模块 =====");
        info!("[EbpfBackend] .o加载: file={}, proc={}, net={} | switch: file={}, proc={}, extort={} | protect: file={}, proc={}, extort={}",
            file_enabled, proc_enabled, net_enabled, file_switch, proc_switch, extortion_switch, file_protect, proc_protect, extortion_protect);

        if file_enabled {
            let path = format!("{}/file_agent.bpf.o", bpf_dir);
            info!("[EbpfBackend] 检查文件: {}", path);
            if Path::new(&path).exists() {
                info!("[EbpfBackend] 找到 file_agent.bpf.o，开始加载...");
                loader.load_file_agent(&path)?;
                file_loaded = true;
                info!("[EbpfBackend] ✅ file_agent.bpf.o 加载成功");
            } else {
                warn!("[EbpfBackend] ❌ {} 不存在，跳过 file agent", path);
            }
        } else {
            info!("[EbpfBackend] FILE_AGENT=0，跳过 file agent");
        }

        if proc_enabled {
            let path = format!("{}/proc_agent.bpf.o", bpf_dir);
            info!("[EbpfBackend] 检查文件: {}", path);
            if Path::new(&path).exists() {
                info!("[EbpfBackend] 找到 proc_agent.bpf.o，开始加载...");
                loader.load_proc_agent(&path, proc_rules_max_entries)?;
                proc_loaded = true;
                info!("[EbpfBackend] ✅ proc_agent.bpf.o 加载成功");
            } else {
                warn!("[EbpfBackend] ❌ {} 不存在，跳过 proc agent", path);
            }
        } else {
            info!("[EbpfBackend] PROC_AGENT=0，跳过 proc agent");
        }

        if net_enabled {
            let path = format!("{}/net_agent.bpf.o", bpf_dir);
            info!("[EbpfBackend] 检查文件: {}", path);
            if Path::new(&path).exists() {
                info!("[EbpfBackend] 找到 net_agent.bpf.o，开始加载...");
                loader.load_net_agent(&path)?;
                net_loaded = true;
                info!("[EbpfBackend] ✅ net_agent.bpf.o 加载成功");
            } else {
                warn!("[EbpfBackend] ❌ {} 不存在，跳过 net agent", path);
            }
        } else {
            info!("[EbpfBackend] NET_AGENT=0，跳过 net agent");
        }

        // DNS 审计独立模块：DNS_AGENT=1 且 NET_AGENT=1 时加载 dns_agent.bpf.o。
        // 加载失败不致命（降级为无 DNS 日志），不影响主网络功能。
        let mut dns_loaded = false;
        if net_enabled && dns_switch {
            let path = format!("{}/dns_agent.bpf.o", bpf_dir);
            if Path::new(&path).exists() {
                info!("[EbpfBackend] 找到 dns_agent.bpf.o，开始加载...");
                loader.load_dns_agent(&path)?;
                dns_loaded = true;
                info!("[EbpfBackend] ✅ dns_agent.bpf.o 加载成功");
            } else {
                warn!("[EbpfBackend] ❌ {} 不存在，跳过 DNS agent", path);
            }
        } else {
            info!("[EbpfBackend] DNS_AGENT=0 或 NET_AGENT=0，跳过 DNS agent");
        }

        info!(
            "[EbpfBackend] ===== ELF 解析完成: file={}, proc={}, net={}, dns={} =====",
            file_loaded, proc_loaded, net_loaded, dns_loaded
        );

        // 容器收集仅在 eBPF 模式、且启用进程模块时启动；驱动模式不会走到这里。
        let container_watcher = if proc_enabled {
            info!("[EbpfBackend] 启动动态容器 cgroup 收集器");
            container_watch::ContainerWatcher::start()
        } else {
            container_watch::ContainerWatcher::disabled()
        };

        let backend = Self {
            dlp_event_tap: dlp::EventTapSlot::new(),
            loader: Arc::new(Mutex::new(loader)),
            file_loaded,
            proc_loaded,
            net_loaded,
            dns_loaded,
            file_switch,
            proc_switch: AtomicBool::new(proc_switch),
            syslog_process_switch: AtomicBool::new(syslog_process_switch),
            proc_detection_enabled: AtomicBool::new(false),
            agent_manager_pid: AtomicU32::new(0),
            file_protect,
            tamper_dir_guard,
            proc_protect,
            interface: interface.to_string(),
            engine: engine.to_string(),
            md5_map: Arc::new(RwLock::new(std::collections::HashMap::new())),
            inode_md5_map: Arc::new(RwLock::new(std::collections::HashMap::new())),
            overlay_inode_index: Arc::new(RwLock::new(std::collections::HashMap::new())),
            active_ino_rules: Arc::new(Mutex::new(Vec::new())),
            layer_scan_cache: Arc::new(Mutex::new(std::collections::HashMap::new())),
            process_cache: Arc::new(Mutex::new((Vec::new(), Vec::new()))),
            pending_rules: Arc::new(Mutex::new(std::collections::HashMap::new())),
            applied_rules: Arc::new(Mutex::new(std::collections::HashMap::new())),
            proc_ringbuf: Arc::new(Mutex::new(None)),
            file_ringbuf: Arc::new(Mutex::new(None)),
            net_ringbuf: Arc::new(Mutex::new(None)),
            netlog_ringbuf: Arc::new(Mutex::new(None)),
            dns_ringbuf: Arc::new(Mutex::new(None)),
            dlp_ringbuf: Arc::new(Mutex::new(None)),
            dns_audit_switch: AtomicBool::new(dns_audit_switch),
            netlog_switch: AtomicU32::new(0),
            last_business_ports: Mutex::new(Vec::new()),
            server_ips: Mutex::new(Vec::new()),
            path_hash_cache: Arc::new(RwLock::new(std::collections::HashMap::new())),
            dpi_pat_buffer: Arc::new(Mutex::new(String::new())),
            dpi_rule_buffer: Arc::new(Mutex::new(String::new())),
            dpi_tp_buffer: Arc::new(Mutex::new(String::new())),
            active_dir_keys: Arc::new(Mutex::new(Vec::new())),
            active_dir_ancestor_keys: Arc::new(Mutex::new(Vec::new())),
            active_file_keys: Arc::new(Mutex::new(Vec::new())),
            active_file_name_keys: Arc::new(Mutex::new(Vec::new())),
            active_trusted_dir_keys: Arc::new(Mutex::new(Vec::new())),
            active_extort_suffix_keys: Arc::new(Mutex::new(Vec::new())),
            active_extort_dir_keys: Arc::new(Mutex::new(Vec::new())),
            active_extort_ancestor_keys: Arc::new(Mutex::new(Vec::new())),
            active_extort_trust: Arc::new(Mutex::new(Vec::new())),
            extort_trust_hashes: Arc::new(Mutex::new(std::collections::HashMap::new())),
            active_tamper_trust: Arc::new(Mutex::new(Vec::new())),
            tamper_trust_hashes: Arc::new(Mutex::new(std::collections::HashMap::new())),
            dir_path_cache: Arc::new(RwLock::new(std::collections::HashMap::new())),
            proc_pat_buffer: Arc::new(Mutex::new(String::new())),
            active_proc_whitelist: Arc::new(Mutex::new(Vec::new())),
            vir_port_state: Arc::new(Mutex::new(VirPortState::default())),
            net_sysctl_state: Mutex::new(None),
            saddr_block_keys: Mutex::new(Vec::new()),
            saddr_latest: Mutex::new(Vec::new()),
            netblock_enabled: AtomicBool::new(false),
            neigh_resolver_started: AtomicBool::new(false),
            neigh_trigger_tx: Mutex::new(None),
            last_overlay_rescan: std::sync::atomic::AtomicU64::new(0),
            container_watcher,
        };
        // 勒索防护开关/模式独立于 file_switch/file_protect。
        backend.set_extort_switches(extortion_switch, extortion_protect);
        backend.set_proc_start_log_switch(proc_switch, syslog_process_switch);
        Ok(backend)
    }

    /// 将缓存的 VIR_OPEN_PORT 规则集刷入 net_agent 的 vir_port_rules 区间表。
    /// 一条规则占一个槽位（区间不展开），总开关关闭时清空全表。
    /// 镜像驱动语义：每次刷新为全量替换。
    fn apply_vir_port_rules(&self) -> Result<(), String> {
        const VIR_PORT_MAX: u32 = 16;
        let st = self.vir_port_state.lock().unwrap();
        let mut loader = self.loader.lock().unwrap();
        let bpf = loader
            .net_bpf_mut()
            .ok_or_else(|| "net agent 未加载".to_string())?;
        let map_ref = bpf
            .map_mut("vir_port_rules")
            .ok_or_else(|| "vir_port_rules map 不存在".to_string())?;
        // ARRAY 类型 map，必须用 Array 接口（HashMap::try_from 会报 invalid map type 2）
        let mut tbl: AyaArray<_, VirPortBpfRule> =
            AyaArray::try_from(map_ref).map_err(|e| e.to_string())?;

        // 全量替换：先清空所有槽位（protocol=0 即空槽，XDP 侧跳过）
        let empty = VirPortBpfRule {
            protocol: 0,
            keep_port: 0,
            start_port: 0,
            end_port: 0,
            redirect_port: 0,
            dst_ip: 0,
            new_dst_ip: 0,
            addr_type: 0,
            pad: [0; 3],
        };
        for i in 0..VIR_PORT_MAX {
            let _ = tbl.set(i, &empty, 0);
        }

        if !st.enabled.unwrap_or(true) {
            info!("[EbpfBackend] vir_open_port_switch=0，虚拟端口规则保持清空");
            return Ok(());
        }

        let latest = &st.latest;
        if latest.len() > VIR_PORT_MAX as usize {
            warn!(
                "[EbpfBackend] 虚开端口规则 {} 条超过表容量 {}，截断",
                latest.len(),
                VIR_PORT_MAX
            );
        }
        for (i, r) in latest.iter().take(VIR_PORT_MAX as usize).enumerate() {
            // 纯告警规则（无 dest_ip 且不保端口无 redirect）：new_dst_ip=0/redirect=0
            // 即为零改写条目，命中仍发事件用于告警
            let v = VirPortBpfRule {
                protocol: r.protocol,
                keep_port: r.keep_port as u8,
                start_port: r.start_port,
                end_port: r.end_port,
                redirect_port: r.redirect_port,
                dst_ip: r.dst_ip,
                new_dst_ip: r.dest_ip,
                addr_type: r.addr_type,
                pad: [0; 3],
            };
            tbl.set(i as u32, &v, 0)
                .map_err(|e| format!("vir_port_rules insert[{}]: {}", i, e))?;
        }
        // 计数放最后写：XDP 侧以此做热路径短路，未配置时一次查找即返回
        let meta_ref = bpf
            .map_mut("vir_port_meta")
            .ok_or_else(|| "vir_port_meta map 不存在".to_string())?;
        let mut meta: AyaArray<_, u32> = AyaArray::try_from(meta_ref).map_err(|e| e.to_string())?;
        let count = if st.enabled.unwrap_or(true) {
            (latest.len() as u32).min(VIR_PORT_MAX)
        } else {
            0
        };
        meta.set(0u32, &count, 0)
            .map_err(|e| format!("vir_port_meta update: {}", e))?;
        info!("[EbpfBackend] ✅ 虚拟开端口下发完成: {} 条区间规则", count);
        drop(meta);
        drop(bpf);
        drop(loader);
        drop(st);
        // 规则刚变更，立即探测一次重定向目标的邻居，避免首包因邻居缺失被丢弃。
        self.ensure_vir_port_neighbors(false);
        Ok(())
    }

    /// 规则下发触发入口：只通知专用维护线程，不在 tokio async 上下文里 block_on。
    /// XDP 的 bpf_fib_lookup 不会触发 ARP；邻居缺失时 xdp_fib_tx 退回 XDP_PASS，
    /// 改写后源 IP 为本机的包会被 rp_filter 丢弃，表现为连接超时。
    fn ensure_vir_port_neighbors(&self, force_refresh: bool) {
        let tx = self.neigh_trigger_tx.lock().unwrap();
        if let Some(tx) = tx.as_ref() {
            if tx.send(force_refresh).is_err() {
                warn!("[EbpfBackend] 邻居维护通道已关闭");
            }
        }
    }

    /// 专用维护线程内的实际巡检入口。
    fn ensure_vir_port_neighbors_with(&self, mgr: &NeighManager, force_refresh: bool) {
        let ips: Vec<Ipv4Addr> = {
            let st = self.vir_port_state.lock().unwrap();
            st.latest
                .iter()
                .filter(|r| r.dest_ip != 0)
                .map(|r| Ipv4Addr::from(u32::from_be(r.dest_ip)))
                .collect()
        };
        for ip in ips {
            self.ensure_one_neighbor(mgr, ip, force_refresh);
        }
    }

    /// 优先走纯 Rust netlink；任一步失败则回退到 ip/ping 外壳命令。
    fn ensure_one_neighbor(&self, mgr: &NeighManager, ip: Ipv4Addr, force_refresh: bool) {
        match self.ensure_one_neighbor_netlink(mgr, ip, force_refresh) {
            Ok(()) => {}
            Err(e) => {
                warn!(
                    "[EbpfBackend] netlink 邻居维护失败，回退 ip/ping: {}",
                    e
                );
                self.ensure_one_neighbor_legacy(ip, force_refresh);
            }
        }
    }

    /// 纯 Rust 实现：NETLINK_ROUTE 查路由/邻居，UDP 探测触发 ARP，固化永久邻居。
    fn ensure_one_neighbor_netlink(
        &self,
        mgr: &NeighManager,
        ip: Ipv4Addr,
        force_refresh: bool,
    ) -> Result<(), String> {
        let ip_s = ip.to_string();
        let (gw, oif) = mgr.resolve_next_hop(ip)?;
        let neigh_ip = gw.unwrap_or(ip);
        let mut cur = mgr.get_neighbor(neigh_ip, oif)?;

        // PERMANENT 条目不会老化且会抑制 ARP；强制刷新必须先删除再重新探测。
        if force_refresh && matches!(cur.as_ref().map(|x| x.1), Some(NeighbourState::Permanent)) {
            mgr.delete(neigh_ip, oif)?;
            cur = mgr.get_neighbor(neigh_ip, oif)?;
        }

        let mac = match cur {
            Some((mac, state))
                if !mac.is_empty()
                    && !matches!(state, NeighbourState::Incomplete | NeighbourState::Failed) =>
            {
                mac
            }
            _ => match mgr.wait_for_mac(neigh_ip, oif, 10)? {
                Some(mac) => mac,
                None => {
                    warn!(
                        "[EbpfBackend] 虚开端口重定向目标无法解析邻居: {} (下一跳 {})",
                        ip_s, neigh_ip
                    );
                    return Ok(());
                }
            },
        };

        let already_permanent = matches!(
            mgr.get_neighbor(neigh_ip, oif)?.map(|x| x.1),
            Some(NeighbourState::Permanent)
        );
        if !already_permanent {
            // 成功是常态（含 5 分钟强制刷新），不打印；失败由 Err 触发回退告警。
            mgr.replace_permanent(neigh_ip, oif, &mac)?;
        }
        Ok(())
    }

    /// netlink 不可用时的可选兜底：保留原有 ip/ping 外壳命令实现。
    fn ensure_one_neighbor_legacy(&self, ip: Ipv4Addr, force_refresh: bool) {
        let ip_s = ip.to_string();
        // 跨网段时 FIB 查的是网关 MAC，先解析下一跳
        let mut neigh_ip_s = ip_s.clone();
        if let Ok(out) = std::process::Command::new("ip")
            .args(["route", "get", &ip_s])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(via) = text
                .split_whitespace()
                .skip_while(|w| *w != "via")
                .nth(1)
            {
                neigh_ip_s = via.to_string();
            }
        }

        let show_neigh = || -> String {
            std::process::Command::new("ip")
                .args(["neigh", "show", &neigh_ip_s])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default()
        };

        let mut text = show_neigh();
        if force_refresh && text.contains("PERMANENT") {
            let _ = std::process::Command::new("ip")
                .args(["neigh", "delete", &neigh_ip_s, "dev", &self.interface])
                .status();
            text = show_neigh();
        }

        let has_mac = text.contains("lladdr")
            && !text.contains("INCOMPLETE")
            && !text.contains("FAILED");
        if !has_mac {
            // ping 会触发 ARP 请求；即使 ICMP 被禁，ARP 成功即可建立邻居项
            let _ = std::process::Command::new("ping")
                .args(["-c", "1", "-W", "1", &neigh_ip_s])
                .output();
            text = show_neigh();
        }

        let mac = text
            .split_whitespace()
            .skip_while(|w| *w != "lladdr")
            .nth(1)
            .map(|s| s.to_string());
        match mac {
            Some(mac) if !text.contains("PERMANENT") => {
                match std::process::Command::new("ip")
                    .args([
                        "neigh",
                        "replace",
                        &neigh_ip_s,
                        "lladdr",
                        &mac,
                        "dev",
                        &self.interface,
                        "nud",
                        "permanent",
                    ])
                    .status()
                {
                    Ok(s) if s.success() => {} // 成功是常态，不打印
                    other => warn!(
                        "[EbpfBackend] 固化虚开端口邻居失败 {} -> {}: {:?}",
                        neigh_ip_s, mac, other
                    ),
                }
            }
            Some(_) => {}
            None => warn!(
                "[EbpfBackend] 虚开端口重定向目标无法解析邻居: {} (下一跳 {})",
                ip_s, neigh_ip_s
            ),
        }
    }

    /// 启动虚开端口邻居维护线程：每 15s 巡检，每 5 分钟强制重解析（覆盖 MAC 变化）。
    pub fn start_vir_port_neigh_resolver(self: &Arc<Self>) {
        if !self.net_loaded
            || self
                .neigh_resolver_started
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return;
        }
        let (tx, rx) = mpsc::channel::<bool>();
        *self.neigh_trigger_tx.lock().unwrap() = Some(tx);
        let backend = self.clone();
        let interface = self.interface.clone();
        std::thread::spawn(move || {
            info!("[EbpfBackend] 虚开端口邻居维护线程已启动");
            let mut mgr: Option<NeighManager> = None;
            let mut last_force = Instant::now();
            loop {
                if mgr.is_none() {
                    match NeighManager::new(&interface) {
                        Ok(m) => {
                            info!("[EbpfBackend] 邻居维护 netlink 通道已建立 (NETLINK_ROUTE)");
                            mgr = Some(m);
                        }
                        Err(e) => warn!(
                            "[EbpfBackend] 邻居维护 netlink 通道初始化失败: {}，使用 ip/ping 兜底",
                            e
                        ),
                    }
                }

                let mut force = last_force.elapsed() >= Duration::from_secs(300);
                if force {
                    last_force = Instant::now();
                }
                match rx.recv_timeout(Duration::from_secs(15)) {
                    Ok(trigger) => {
                        force |= trigger;
                        while let Ok(more) = rx.try_recv() {
                            force |= more;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout)
                    | Err(mpsc::RecvTimeoutError::Disconnected) => {}
                }

                if let Some(m) = mgr.as_ref() {
                    backend.ensure_vir_port_neighbors_with(m, force);
                } else {
                    // netlink 完全不可用时，逐个走旧命令兜底
                    let ips: Vec<Ipv4Addr> = {
                        let st = backend.vir_port_state.lock().unwrap();
                        st.latest
                            .iter()
                            .filter(|r| r.dest_ip != 0)
                            .map(|r| Ipv4Addr::from(u32::from_be(r.dest_ip)))
                            .collect()
                    };
                    for ip in ips {
                        backend.ensure_one_neighbor_legacy(ip, force);
                    }
                }
            }
        });
    }

    /// 将 saddr_latest 刷入 net_agent 的 saddr_block_rules map。
    /// 先清上次写入的 key 再写本次全量；总开关关闭时只清不写（对齐驱动 net_block_enable）。
    fn apply_saddr_blocks(&self) -> Result<(), String> {
        let enabled = self.netblock_enabled.load(Ordering::SeqCst);
        let list = self.saddr_latest.lock().unwrap().clone();
        let mut tracked = self.saddr_block_keys.lock().unwrap();

        let mut loader = self.loader.lock().unwrap();
        let bpf = loader
            .net_bpf_mut()
            .ok_or_else(|| "net agent 未加载".to_string())?;
        let map_ref = bpf
            .map_mut("saddr_block_rules")
            .ok_or_else(|| "saddr_block_rules map 不存在".to_string())?;
        let mut m: AyaHashMap<_, u32, u8> =
            AyaHashMap::try_from(map_ref).map_err(|e| e.to_string())?;

        // 清上次写入的条目
        for k in tracked.drain(..) {
            let _ = m.remove(&k);
        }

        if !enabled {
            info!("[EbpfBackend] 动态阻断开关=0，源地址阻断表保持清空");
            return Ok(());
        }

        let mut n = 0usize;
        for ip in &list {
            match ip.parse::<Ipv4Addr>() {
                Ok(addr) => {
                    // 网络字节序，与 XDP 里 ip->saddr 原始字节一致
                    let key = u32::from(addr).to_be();
                    m.insert(&key, &1u8, 0)
                        .map_err(|e| format!("saddr_block_rules insert {}: {}", ip, e))?;
                    tracked.push(key);
                    n += 1;
                }
                Err(_) => warn!("[EbpfBackend] 阻断 IP 非法，跳过: {}", ip),
            }
        }
        // 计数放最后写：XDP 侧以此做热路径短路，未配置阻断时一次 ARRAY 读即返回
        let meta_ref = bpf
            .map_mut("saddr_block_meta")
            .ok_or_else(|| "saddr_block_meta map 不存在".to_string())?;
        let mut meta: AyaArray<_, u32> = AyaArray::try_from(meta_ref).map_err(|e| e.to_string())?;
        meta.set(0u32, &(n as u32), 0)
            .map_err(|e| format!("saddr_block_meta update: {}", e))?;
        info!(
            "[EbpfBackend] ✅ 源地址阻断下发完成: {} 条 (开关={})",
            n, enabled as u8
        );
        Ok(())
    }

    /// 写对内/对外通信开关位到 BPF（bit0=inner, bit1=outer）
    fn write_netlog_switch_map(bpf: &mut aya::Bpf, bits: u32) {
        if let Some(map) = bpf.map_mut("netlog_switch") {
            match AyaArray::<_, u32>::try_from(map) {
                Ok(mut arr) => {
                    if let Err(e) = arr.set(0u32, &bits, 0) {
                        warn!("[EbpfBackend] netlog_switch 写入失败: {}", e);
                    }
                }
                Err(e) => warn!("[EbpfBackend] netlog_switch 类型错误: {}", e),
            }
        } else {
            warn!("[EbpfBackend] ⚠ net_agent 无 netlog_switch map，对内/对外开关无法生效");
        }
    }

    /// 写 DNS 审计开关到 dns_agent（0=不采集，1=采集上报）
    fn write_dns_switch_map(bpf: &mut aya::Bpf, on: bool) {
        if let Some(map) = bpf.map_mut("dns_switch") {
            match AyaArray::<_, u32>::try_from(map) {
                Ok(mut arr) => {
                    if let Err(e) = arr.set(0u32, &(on as u32), 0) {
                        warn!("[EbpfBackend] dns_switch 写入失败: {}", e);
                    }
                }
                Err(e) => warn!("[EbpfBackend] dns_switch 类型错误: {}", e),
            }
        } else {
            warn!("[EbpfBackend] ⚠ dns_agent 无 dns_switch map，DNS 审计开关无法生效");
        }
    }

    /// 全量刷新业务端口表到 BPF（供 XDP 对内通信识别）
    fn write_business_ports_map(bpf: &mut aya::Bpf, ports: &[u16]) {
        if let Some(map) = bpf.map_mut("business_ports") {
            match AyaHashMap::<_, u16, u8>::try_from(map) {
                Ok(mut m) => {
                    let existing: Vec<u16> = m.keys().filter_map(|k| k.ok()).collect();
                    for k in existing {
                        if !ports.contains(&k) {
                            let _ = m.remove(&k);
                        }
                    }
                    for &p in ports {
                        if let Err(e) = m.insert(p, 1u8, 0) {
                            warn!("[EbpfBackend] business_ports 插入 {} 失败: {}", p, e);
                        }
                    }
                }
                Err(e) => warn!("[EbpfBackend] business_ports 类型错误: {}", e),
            }
        } else {
            warn!("[EbpfBackend] ⚠ net_agent 无 business_ports map，对内通信无法识别业务端口");
        }

        // 计数最后写：XDP 侧以此做热路径短路
        if let Some(map) = bpf.map_mut("business_ports_meta") {
            if let Ok(mut arr) = AyaArray::<_, u32>::try_from(map) {
                if let Err(e) = arr.set(0u32, &(ports.len() as u32), 0) {
                    warn!("[EbpfBackend] business_ports_meta 写入失败: {}", e);
                }
            }
        }
    }

    /// 全量刷新管理服务器 IP 到 BPF（对外通信日志中过滤，支持 IPv4/IPv6）
    fn write_server_ips_map(bpf: &mut aya::Bpf, ips: &[std::net::IpAddr]) {
        let mut v4: Vec<u32> = Vec::new();
        let mut v6: Vec<Ipv6Key> = Vec::new();
        for ip in ips {
            match ip {
                std::net::IpAddr::V4(a) => v4.push(u32::from_be_bytes(a.octets())),
                std::net::IpAddr::V6(a) => v6.push(Ipv6Key { addr: a.octets() }),
            }
        }

        if let Some(map) = bpf.map_mut("server_ips") {
            match AyaHashMap::<_, u32, u8>::try_from(map) {
                Ok(mut m) => {
                    let existing: Vec<u32> = m.keys().filter_map(|k| k.ok()).collect();
                    for k in existing {
                        if !v4.contains(&k) {
                            let _ = m.remove(&k);
                        }
                    }
                    for &ip in &v4 {
                        if let Err(e) = m.insert(ip, 1u8, 0) {
                            warn!("[EbpfBackend] server_ips 插入 {:?} 失败: {}", ip, e);
                        }
                    }
                }
                Err(e) => warn!("[EbpfBackend] server_ips 类型错误: {}", e),
            }
        } else {
            warn!("[EbpfBackend] ⚠ net_agent 无 server_ips map，IPv4 服务器 IP 无法过滤");
        }
        if let Some(map) = bpf.map_mut("server_ips_meta") {
            if let Ok(mut arr) = AyaArray::<_, u32>::try_from(map) {
                if let Err(e) = arr.set(0u32, &(v4.len() as u32), 0) {
                    warn!("[EbpfBackend] server_ips_meta 写入失败: {}", e);
                }
            }
        }

        if let Some(map) = bpf.map_mut("server_ips6") {
            match AyaHashMap::<_, Ipv6Key, u8>::try_from(map) {
                Ok(mut m) => {
                    let existing: Vec<Ipv6Key> = m.keys().filter_map(|k| k.ok()).collect();
                    for k in existing {
                        if !v6.contains(&k) {
                            let _ = m.remove(&k);
                        }
                    }
                    for k in &v6 {
                        if let Err(e) = m.insert(k, 1u8, 0) {
                            warn!("[EbpfBackend] server_ips6 插入 {:?} 失败: {}", k.addr, e);
                        }
                    }
                }
                Err(e) => warn!("[EbpfBackend] server_ips6 类型错误: {}", e),
            }
        } else {
            warn!("[EbpfBackend] ⚠ net_agent 无 server_ips6 map，IPv6 服务器 IP 无法过滤");
        }
        if let Some(map) = bpf.map_mut("server_ips6_meta") {
            if let Ok(mut arr) = AyaArray::<_, u32>::try_from(map) {
                if let Err(e) = arr.set(0u32, &(v6.len() as u32), 0) {
                    warn!("[EbpfBackend] server_ips6_meta 写入失败: {}", e);
                }
            }
        }

        info!(
            "[EbpfBackend] server_ips map 已刷新: IPv4={} IPv6={}",
            v4.len(),
            v6.len()
        );
    }

    /// 追加一个服务器 IP（用于兼容 server_ipv4/server_ipv6 规则，保留已有集合）
    fn add_server_ip(&self, ip: std::net::IpAddr) -> Result<(), String> {
        let ips = {
            let mut last = self.server_ips.lock().unwrap();
            if !last.contains(&ip) {
                last.push(ip);
            }
            last.clone()
        };
        let mut loader = self.loader.lock().unwrap();
        if let Some(bpf) = loader.net_bpf_mut() {
            Self::write_server_ips_map(bpf, &ips);
        }
        Ok(())
    }

    /// 从 /var/run/agent_manager.pid 读取 MagicArmorAgent 的 PID。
    /// 只接受仍存活且 comm 确为 MagicArmorAgent 的 PID，避免陈旧 pidfile 误伤无关进程。
    fn current_agent_manager_pid() -> Option<u32> {
        let raw = std::fs::read_to_string("/var/run/agent_manager.pid").ok()?;
        let pid: u32 = raw.trim().parse().ok()?;
        if pid == 0 || !Path::new(&format!("/proc/{}", pid)).exists() {
            return None;
        }
        let comm = std::fs::read_to_string(format!("/proc/{}/comm", pid)).ok()?;
        if comm.trim() != "MagicArmorAgent" {
            return None;
        }
        Some(pid)
    }

    /// 把 MagicArmorAgent 纳入/移出自保：同时写 agent_pids[1]（目录白名单）
    /// 与 protected_pids（防 kill）。PID 变化时先清理旧条目。
    fn sync_agent_manager_protection(&self, enabled: bool) -> Result<(), String> {
        let new_pid = if enabled {
            Self::current_agent_manager_pid().unwrap_or(0)
        } else {
            0
        };
        let old = self.agent_manager_pid.swap(new_pid, Ordering::SeqCst);

        let mut loader = self.loader.lock().unwrap();
        if old != 0 && old != new_pid {
            if let Some(bpf) = loader.proc_bpf_mut() {
                ModularLoader::remove_protected_pid(bpf, old)
                    .map_err(|e| format!("protected_pids remove old agent_manager failed: {}", e))?;
            }
            info!(
                "[EbpfBackend] 自保同步: MagicArmorAgent 旧 PID {} 已移出保护列表",
                old
            );
        }
        if new_pid != 0 {
            if let Some(bpf) = loader.file_bpf_mut() {
                ModularLoader::add_agent_manager_pid(bpf, new_pid)
                    .map_err(|e| format!("agent_pids[1] add agent_manager failed: {}", e))?;
            }
            if enabled {
                if let Some(bpf) = loader.proc_bpf_mut() {
                    ModularLoader::add_protected_pid(bpf, new_pid)
                        .map_err(|e| format!("protected_pids add agent_manager failed: {}", e))?;
                }
                info!(
                    "[EbpfBackend] 🛡️ 自保同步: MagicArmorAgent PID {} 已纳入自保（目录白名单+防 kill）",
                    new_pid
                );
            }
        }
        Ok(())
    }

    pub fn init(&self) -> anyhow::Result<()> {
        info!("[EbpfBackend] ===== 开始挂载 eBPF 程序到内核 =====");
        if !crate::capability::EbpfCapability::check().bpf_lsm_ok {
            warn!("[EbpfBackend] ⚠ 当前内核未启用 BPF LSM：文件/进程/防杀钩子不可用，网络 eBPF 功能仍可正常运行");
        }
        let mut loader = self.loader.lock().unwrap();

        if self.file_loaded {
            info!("[EbpfBackend] --- 挂载 file agent ---");
            loader.attach_file_programs()?;
            // 启用 file feature switch (index 0) + 创建 ringbuf reader
            if let Some(bpf) = loader.file_bpf_mut() {
                ModularLoader::enable_feature(bpf, 0, self.file_switch)?;
                ModularLoader::set_global_mode(bpf, 0, self.file_protect)?;
                // feature_switches[2]：防篡改是否管理目录创建/删除（默认关闭）
                ModularLoader::enable_feature(bpf, 2, self.tamper_dir_guard)?;
                // 写入 agent 自身 PID，防止自保规则阻断 agent 的文件操作（如写 net_info.ini）
                ModularLoader::set_agent_pid(bpf, std::process::id())?;
                if let Some(map) = bpf.take_map("event_ringbuf") {
                    match RingBuf::try_from(map) {
                        Ok(rb) => {
                            *self.file_ringbuf.lock().unwrap() = Some(rb);
                            info!("[EbpfBackend] ✅ File event ringbuf reader 创建成功");
                        }
                        Err(e) => warn!("[EbpfBackend] ❌ 创建 file ringbuf reader 失败: {}", e),
                    }
                } else {
                    warn!("[EbpfBackend] ⚠ file_agent 无 event_ringbuf map，文件事件不上报");
                }
            }
            info!("[EbpfBackend] ✅ File agent 挂载流程完成（LSM 钩子按内核能力挂载）");
        } else {
            info!("[EbpfBackend] file_loaded=false，跳过 file agent 挂载");
        }

        if self.proc_loaded {
            info!("[EbpfBackend] --- 挂载 proc agent ---");
            loader.attach_proc_programs()?;
            // 挂载后先关闭 proc feature switch (index 1)：此刻 proc_rules 表为空，
            // 若直接使能，任何未命中信任白名单的 exec 都会被误判为“不明进程”。
            // 等黑白名单策略真正写入 proc_rules 后再由 enable_proc_detection() 开启。
            if let Some(bpf) = loader.proc_bpf_mut() {
                ModularLoader::enable_feature(bpf, 1, false)?;
                ModularLoader::set_global_mode(bpf, 1, self.proc_protect)?;
                // 写入 agent 自身 PID，防止自保规则下 agent 被外部进程 kill
                ModularLoader::set_agent_pid(bpf, std::process::id())?;
                if let Some(map) = bpf.take_map("event_ringbuf") {
                    match RingBuf::try_from(map) {
                        Ok(rb) => {
                            *self.proc_ringbuf.lock().unwrap() = Some(rb);
                            info!("[EbpfBackend] ✅ Proc event ringbuf reader 创建成功");
                        }
                        Err(e) => warn!("[EbpfBackend] ❌ 创建 ringbuf reader 失败: {}", e),
                    }
                } else {
                    warn!("[EbpfBackend] ❌ 未找到 event_ringbuf map");
                }
            }
            info!("[EbpfBackend] ✅ Proc agent 挂载流程完成（LSM 钩子按内核能力挂载）");
        } else {
            info!("[EbpfBackend] proc_loaded=false，跳过 proc agent 挂载");
        }

        if self.net_loaded {
            info!("[EbpfBackend] --- 挂载 net agent ---");
            // 端口重定向依赖：accept_local（SNAT 后本机源地址不被判 martian）+ ip_forward
            *self.net_sysctl_state.lock().unwrap() = Some(apply_net_sysctls(&self.interface));
            loader.attach_net_programs(&self.interface, &self.engine)?;
            // DNS 审计 tc ingress（独立对象，挂载失败仅告警）
            if self.dns_loaded {
                loader.attach_dns_program(&self.interface);
            }
            // 启用 net feature switch (index 2) — net_agent 可能没有 feature_switches map，容错
            if let Some(bpf) = loader.net_bpf_mut() {
                ModularLoader::enable_feature(bpf, 2, true)?;
                // 创建 pkt_events ringbuf reader（虚开端口命中事件 → 告警上报）
                if let Some(map) = bpf.take_map("pkt_events") {
                    match RingBuf::try_from(map) {
                        Ok(rb) => {
                            *self.net_ringbuf.lock().unwrap() = Some(rb);
                            info!("[EbpfBackend] ✅ Net event ringbuf reader 创建成功");
                        }
                        Err(e) => warn!("[EbpfBackend] ❌ 创建 net ringbuf reader 失败: {}", e),
                    }
                } else {
                    warn!("[EbpfBackend] ⚠ net_agent 无 pkt_events map，虚开端口不上报告警");
                }

                // 创建 netlog_events ringbuf reader（对内/对外通信事件 → syslog 上报）
                if let Some(map) = bpf.take_map("netlog_events") {
                    match RingBuf::try_from(map) {
                        Ok(rb) => {
                            *self.netlog_ringbuf.lock().unwrap() = Some(rb);
                            info!("[EbpfBackend] ✅ Netlog event ringbuf reader 创建成功");
                        }
                        Err(e) => warn!("[EbpfBackend] ❌ 创建 netlog ringbuf reader 失败: {}", e),
                    }
                } else {
                    warn!("[EbpfBackend] ⚠ net_agent 无 netlog_events map，对内/对外通信不上报");
                }

                // apply 可能在 init 之前已下发的开关/业务端口（init 完成后再写一次 BPF map）
                let bits = self.netlog_switch.load(Ordering::SeqCst);
                Self::write_netlog_switch_map(bpf, bits);
                let ports = self.last_business_ports.lock().unwrap().clone();
                if !ports.is_empty() {
                    Self::write_business_ports_map(bpf, &ports);
                }
                let sips = self.server_ips.lock().unwrap().clone();
                if !sips.is_empty() {
                    Self::write_server_ips_map(bpf, &sips);
                }
            }

            // DNS 审计：从独立对象取 ringbuf 并写入开关（DNS_AGENT=1 时）
            if self.dns_loaded {
                if let Some(bpf) = loader.dns_bpf_mut() {
                    if let Some(map) = bpf.take_map("dns_events") {
                        match RingBuf::try_from(map) {
                            Ok(rb) => {
                                *self.dns_ringbuf.lock().unwrap() = Some(rb);
                                info!("[EbpfBackend] ✅ DNS event ringbuf reader 创建成功");
                            }
                            Err(e) => warn!("[EbpfBackend] ❌ 创建 DNS ringbuf reader 失败: {}", e),
                        }
                    } else {
                        warn!("[EbpfBackend] ⚠ dns_agent 无 dns_events map，DNS 审计不上报");
                    }
                    let on = self.dns_audit_switch.load(Ordering::SeqCst);
                    Self::write_dns_switch_map(bpf, on);
                }
            }
            info!(
                "[EbpfBackend] ✅ Net agent 挂载完成 ({}@{})",
                self.interface, self.engine
            );
        } else {
            info!("[EbpfBackend] net_loaded=false，跳过 net agent 挂载");
        }

        info!("[EbpfBackend] ===== 所有 eBPF 程序挂载完毕 =====");
        Ok(())
    }

    /// 黑白名单策略首次真正写入 proc_rules 后才启用进程检测（feature_switches[1]）。
    /// 幂等，只开启一次。init() 阶段检测被关闭，避免启动空表导致误报；
    /// 在线(服务器 push → add_md5_rules 直写)与离线(扫描后 replay_pending_rules 补写)两条路径
    /// 首次写规则时都会走到这里。
    pub fn enable_proc_detection(&self) {
        if self.proc_detection_enabled.swap(true, Ordering::SeqCst) {
            return; // 已开启
        }
        let mut loader = self.loader.lock().unwrap();
        if let Some(bpf) = loader.proc_bpf_mut() {
            let _ = ModularLoader::enable_feature(bpf, 1, self.proc_switch.load(Ordering::SeqCst));
            info!(
                "[EbpfBackend] ✅ 进程策略已加载，启用进程检测 (proc_switch={})",
                self.proc_switch.load(Ordering::SeqCst)
            );
        }
    }

    pub fn is_file_loaded(&self) -> bool {
        self.file_loaded
    }
    pub fn is_proc_loaded(&self) -> bool {
        self.proc_loaded
    }
    pub fn is_net_loaded(&self) -> bool {
        self.net_loaded
    }

    /// 启动自保后门 Unix socket（.self.sock），收到驱动模式同款口令即关/开自保。
    /// eBPF 模式下自保防 kill 依赖 protected_pids map，一旦开启 agent 自身无法被 kill，
    /// 该后门是运维唯一可不依赖 grpc 客户端、直接输口令解除自保的入口。
    pub fn start_self_backdoor(self: &Arc<Self>) {
        let backend: Arc<dyn SecurityBackend> = self.clone();
        backdoor::start_self_backdoor(backend);
    }

    /// 运行时更新 feature_switches + global_modes + 刷新已有 proc_rules
    /// 仅 syslog_process_switch 控制白名单/信任进程的启动事件：驱动模式下
    /// 白名单进程(type=0)不进 autouploadprocess，只可能在 syslog_process_switch
    /// 打开时走 putsyslog。proc_switch 只决定 1001/1101 事件是否上报启动列表。
    pub fn set_proc_start_log_switch(&self, proc_switch: bool, syslog_process_switch: bool) {
        self.proc_switch.store(proc_switch, Ordering::SeqCst);
        self.syslog_process_switch
            .store(syslog_process_switch, Ordering::SeqCst);
        if !self.proc_loaded {
            return;
        }
        let enabled = syslog_process_switch as u8;
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        if let Some(bpf) = loader.proc_bpf_mut() {
            let map = match bpf.map_mut("proc_start_log_switch") {
                Some(m) => m,
                None => {
                    warn!("[EbpfBackend] proc_start_log_switch map 不存在");
                    return;
                }
            };
            if let Ok(mut arr) = AyaArray::<_, u8>::try_from(map) {
                let _ = arr.set(0u32, &enabled, 0);
                info!(
                    "[EbpfBackend] ✅ proc_start_log_switch={} (syslog={})",
                    enabled, syslog_process_switch
                );
            }
        }
    }

    pub fn sync_runtime_switches(
        &self,
        file_switch: bool,
        proc_switch: bool,
        file_protect: bool,
        proc_protect: bool,
    ) {
        // 记录运行时进程开关，供 enable_proc_detection 按最新值开启检测
        self.proc_switch.store(proc_switch, Ordering::SeqCst);
        {
            let mut loader = self.loader.lock().unwrap();
            if self.file_loaded {
                if let Some(bpf) = loader.file_bpf_mut() {
                    let _ = ModularLoader::enable_feature(bpf, 0, file_switch);
                    let _ = ModularLoader::set_global_mode(bpf, 0, file_protect);
                }
            }
            if self.proc_loaded {
                if let Some(bpf) = loader.proc_bpf_mut() {
                    // 进程检测需在黑白名单策略加载后才允许开启，避免启动空表误报。
                    let effective =
                        proc_switch && self.proc_detection_enabled.load(Ordering::SeqCst);
                    let _ = ModularLoader::enable_feature(bpf, 1, effective);
                    let _ = ModularLoader::set_global_mode(bpf, 1, proc_protect);
                }
            }
        }
        // 无条件刷新所有 proc_rules，确保模式与 global_modes 一致
        self.refresh_all_proc_rules(proc_protect);
    }

    /// 写入勒索防护开关/模式：extort_switches[0]=enable, [1]=protect。
    /// 对应驱动 defense_switch 的 bit7(EXTORTION_SWITCH) / bit4(EXTORTION_PROTECT)。
    fn set_extort_switches(&self, enabled: bool, protect: bool) {
        if !self.file_loaded {
            return;
        }
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        let map = match bpf.map_mut("extort_switches") {
            Some(m) => m,
            None => return,
        };
        if let Ok(mut arr) = AyaArray::<_, u8>::try_from(map) {
            let _ = arr.set(0u32, &(enabled as u8), 0);
            let _ = arr.set(1u32, &(protect as u8), 0);
            info!(
                "[EbpfBackend] 勒索防护开关: enabled={} protect={}",
                enabled, protect
            );
        }
    }

    /// 用新 mode 重写所有已下发的 proc_rules BPF 条目
    fn refresh_all_proc_rules(&self, protect: bool) {
        let mode: u8 = if protect { 2 } else { 1 };
        let applied = match self.applied_rules.lock() {
            Ok(g) => g,
            Err(e) => {
                log::error!("[EbpfBackend] ❌ applied_rules mutex poisoned (refresh), recovering");
                e.into_inner()
            }
        };
        let md5_map = match self.md5_map.read() {
            Ok(g) => g,
            Err(e) => {
                log::error!("[EbpfBackend] ❌ md5_map mutex poisoned (refresh), recovering");
                e.into_inner()
            }
        };
        let mut refreshed = 0;
        let mut ino_refreshed = 0;

        for (hash, &action) in applied.iter() {
            if let Some(entries) = md5_map.get(hash) {
                for e in entries {
                    let _ = self.add_proc_rule_by_inode(e.dev as u32, e.inode, action, mode);
                    if action == 0 {
                        if let Some(rec) = self.overlay_index_lookup(e.inode) {
                            if rec.md5 == *hash
                                && self
                                    .add_proc_rule_ino_by_inode(
                                        e.inode,
                                        action,
                                        mode,
                                        rec.size,
                                        rec.prefix_hash,
                                    )
                                    .is_ok()
                            {
                                ino_refreshed += 1;
                            }
                        }
                    }
                }
                refreshed += 1;
            }
        }
        log::info!(
            "[EbpfBackend] 🔄 模式切换: 已刷新 {} 条 proc_rules + {} 条 overlay ino (mode={})",
            refreshed,
            ino_refreshed,
            if protect { "PROTECT" } else { "MONITOR" }
        );
    }

    /// Register a DLP event tap invoked by every ringbuf reader.
    pub fn set_dlp_event_tap(&self, tap: dlp::DlpEventTap) {
        self.dlp_event_tap.set(tap);
    }

    pub fn clear_dlp_event_tap(&self) {
        self.dlp_event_tap.clear();
    }

    fn emit_dlp_event(&self, event: lg_core::Event) {
        self.dlp_event_tap.emit(event);
    }

    /// 从 ringbuf 中读取所有待处理事件（epoll + 同步读取）
    fn drain_ringbuf(
        ringbuf_mutex: &Arc<Mutex<Option<RingBuf<aya::maps::MapData>>>>,
    ) -> Vec<Vec<u8>> {
        let mut guard = match ringbuf_mutex.lock() {
            Ok(g) => g,
            Err(e) => {
                log::error!(
                    "[EbpfBackend] ❌ drain_ringbuf mutex poisoned! recovering... err={}",
                    e
                );
                e.into_inner()
            }
        };
        if let Some(ref mut ringbuf) = *guard {
            let mut items: Vec<Vec<u8>> = Vec::new();
            while let Some(item) = ringbuf.next() {
                items.push(item.to_vec());
            }
            items
        } else {
            Vec::new()
        }
    }

    /// C 字符串字节数组转 String：按首个 NUL 截断，忽略 NUL 之后的残留字节。
    fn bytes_to_string(bytes: &[u8]) -> String {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).to_string()
    }

    /// DNS question name 的原始 label 字节（[len][label]...[0]）转点分域名。
    fn decode_dns_name(raw: &[u8; 64]) -> String {
        let mut out = String::new();
        let mut i = 0usize;
        while i < raw.len() {
            let len = raw[i] as usize;
            i += 1;
            if len == 0 {
                break;
            }
            if len > 63 || i + len > raw.len() {
                break;
            }
            if !out.is_empty() {
                out.push('.');
            }
            out.push_str(&String::from_utf8_lossy(&raw[i..i + len]));
            i += len;
        }
        out
    }

    /// 按 family 格式化 16 字节地址（IPv4 取前 4 字节）
    fn format_ip(family: u8, bytes: &[u8; 16]) -> String {
        if family == 2 {
            Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
        } else {
            std::net::Ipv6Addr::from(*bytes).to_string()
        }
    }

    /// 解析进程 ringbuf 事件
    fn parse_event(data: &[u8]) -> Option<(&UnifiedEvent, String, String)> {
        if data.len() < UNIFIED_EVENT_SIZE {
            return None;
        }
        let event: &UnifiedEvent = unsafe { &*(data.as_ptr() as *const UnifiedEvent) };
        let path = Self::bytes_to_string(&event.path);
        let comm = Self::bytes_to_string(&event.comm);
        Some((event, path, comm))
    }

    /// 解析文件 ringbuf 事件 (92 bytes, 含 op_type)
    fn parse_file_event(data: &[u8]) -> Option<(&FileEvent, String, String)> {
        if data.len() < FILE_EVENT_SIZE {
            return None;
        }
        let event: &FileEvent = unsafe { &*(data.as_ptr() as *const FileEvent) };
        let path = Self::bytes_to_string(&event.path);
        let comm = Self::bytes_to_string(&event.comm);
        Some((event, path, comm))
    }

    /// 按 op_type 位掩码推导 type_idx (匹配 G_WARN_LOG_TYPE 列)
    /// OP_CREATE=0, OP_DELETE=1, OP_MODIFY=2, OP_OPEN=3, OP_RENAME=4
    fn op_type_to_idx(op: u8) -> usize {
        if op & OP_CREATE != 0 {
            0
        } else if op & OP_DELETE != 0 {
            1
        } else if op & OP_MODIFY != 0 {
            2
        } else if op & OP_WRITE != 0 {
            2
        }
        // OP_WRITE → modify
        else if op & OP_RENAME != 0 {
            4
        } else {
            3
        } // OP_READ → open (idx=3), and fallback
    }

    /// 周期性扫描容器层目录：覆盖“agent 启动后新建但尚未 start”的容器。
    /// 层目录 mtime 未变时跳过，稳态下开销很小。
    pub fn start_container_scan_loop(self: &Arc<Self>) {
        if !self.proc_loaded {
            return;
        }
        let backend = self.clone();
        std::thread::spawn(move || {
            info!("[EbpfBackend] 容器层周期扫描线程已启动 (10s)");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(10));
                match backend.scan_container_overlays_layers_only() {
                    Ok(0) => {}
                    Ok(n) => info!("[EbpfBackend] 周期扫描容器层: {} 个文件", n),
                    Err(e) => warn!("[EbpfBackend] 周期扫描容器层失败: {}", e),
                }
            }
        });
    }

    /// 启动 eBPF 进程事件 ring buffer 读取器
    /// 当 eBPF proc_agent 拦截/监控进程时，通过 ringbuf 发送事件，这里读取并上报告警
    pub fn start_proc_event_reader(self: &Arc<Self>) {
        if !self.proc_loaded {
            return;
        }
        let rb = self.proc_ringbuf.clone();
        let backend = self.clone();
        std::thread::spawn(move || {
            info!("[EbpfBackend] 进程事件 ringbuf reader 已启动");
            let mut tick: u64 = 0;
            let mut total_events: u64 = 0;
            let mut total_errors: u64 = 0;
            loop {
                let items = Self::drain_ringbuf(&rb);
                total_events += items.len() as u64;
                for data in &items {
                    match Self::parse_event(data) {
                        Some((event, path, comm)) => {
                            backend.emit_dlp_event(dlp::proc_event_to_event(event, &path, &comm));
                            if event.event_type == EVENT_SELF_PROTECT_KILL {
                                let proc_md5 = backend.lookup_alert_proc_md5(
                                    event.exe_dev as u64, event.exe_ino, event.pid,
                                );
                                backend.report_self_protect_kill_event(
                                    &path, &comm, event.pid, event.uid, event.dev, event.inode,
                                    proc_md5.as_deref(),
                                );
                                continue;
                            }
                            // 放行类进程的启动日志：BPF 每次 exec 只发一条事件，
                            // 这里只扇出启动日志，不产生管控告警。
                            if event.event_type == EVENT_PROC_START {
                                backend.report_proc_start_event(event, &path);
                                continue;
                            }
                            let is_black = event.event_type == 2; // EVENT_PROC
                            let n_type = if event.blocked == 1 {
                                if is_black {
                                    1102
                                } else {
                                    1101
                                }
                            } else if is_black {
                                1002
                            } else {
                                1001
                            };
                            let action_str = if event.blocked == 1 {
                                "拦截"
                            } else {
                                "监控"
                            };
                            if let Err(e) =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    backend.report_process_event(
                                        event, &path, &comm, n_type, action_str,
                                    );
                                }))
                            {
                                total_errors += 1;
                                log::error!("[EbpfBackend] ❌ report_process_event panic! pid={} err={:?} (total_errors={})",
                                    event.pid, e, total_errors);
                            }
                        }
                        None => {
                            total_errors += 1;
                            log::warn!(
                                "[EbpfBackend] 📨 事件解析失败: len={} (total_errors={})",
                                data.len(),
                                total_errors
                            );
                        }
                    }
                }
                /*
                tick += 1;
                if tick % 600 == 0 {  // ~5分钟 (500ms * 600)
                    log::info!("[EbpfBackend] 💓 proc ringbuf reader alive: tick={} total_events={} total_errors={}",
                        tick, total_events, total_errors);
                }
                */
                if items.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            }
        });
    }

    /// 加载并挂载独立 DLP 文件采集器（dlp_agent.bpf.c）。
    ///
    /// 与 file_agent / 防篡改 / 防勒索完全独立：由 [DLP] 开关直接控制。
    pub fn setup_dlp_collector(
        &self,
        bpf_dir: &str,
        config: &types::DlpBpfConfig,
        watch_dirs: &[std::path::PathBuf],
        exclude_dirs: &[std::path::PathBuf],
    ) -> anyhow::Result<()> {
        if !crate::capability::EbpfCapability::check().bpf_lsm_ok {
            anyhow::bail!("BPF LSM 未启用，无法挂载 DLP 采集器");
        }
        let path = format!("{}/dlp_agent.bpf.o", bpf_dir);
        if !Path::new(&path).exists() {
            anyhow::bail!("{} 不存在", path);
        }
        let mut loader = self.loader.lock().unwrap();
        if loader.dlp_bpf.is_none() {
            loader.load_dlp_agent(&path)?;
        }
        loader.attach_dlp_programs()?;
        let bpf = loader
            .dlp_bpf_mut()
            .ok_or_else(|| anyhow::anyhow!("dlp_agent 未加载"))?;

        {
            let map = bpf
                .map_mut("dlp_config")
                .ok_or_else(|| anyhow::anyhow!("dlp_config map 不存在"))?;
            let mut arr: AyaArray<_, types::DlpBpfConfig> =
                AyaArray::try_from(map)?;
            arr.set(0u32, config, 0)?;
        }

        use std::os::linux::fs::MetadataExt;
        {
            let map = bpf
                .map_mut("dlp_watch_dirs")
                .ok_or_else(|| anyhow::anyhow!("dlp_watch_dirs map 不存在"))?;
            let mut dirs: AyaHashMap<_, DirKey, types::DlpWatchDirVal> =
                AyaHashMap::try_from(map)?;
            for path in watch_dirs {
                match std::fs::metadata(path) {
                    Ok(md) if md.is_dir() => {
                        let key = DirKey {
                            dev: md.st_dev(),
                            inode: md.st_ino(),
                        };
                        if let Err(e) = dirs.insert(
                            key,
                            types::DlpWatchDirVal {
                                recursive: 1,
                                reserved: [0; 3],
                            },
                            0,
                        ) {
                            warn!(
                                "[EbpfBackend] DLP watch dir insert {} failed: {}",
                                path.display(),
                                e
                            );
                        } else {
                            info!(
                                "[EbpfBackend] DLP watch dir: {} dev={} inode={}",
                                path.display(),
                                key.dev,
                                key.inode
                            );
                        }
                    }
                    Ok(_) => warn!(
                        "[EbpfBackend] DLP watch path 不是目录，跳过: {}",
                        path.display()
                    ),
                    Err(e) => warn!(
                        "[EbpfBackend] DLP watch dir stat 失败: {}: {}",
                        path.display(),
                        e
                    ),
                }
            }
        }
        {
            let map = bpf
                .map_mut("dlp_exclude_dirs")
                .ok_or_else(|| anyhow::anyhow!("dlp_exclude_dirs map 不存在"))?;
            let mut dirs: AyaHashMap<_, DirKey, u8> = AyaHashMap::try_from(map)?;
            for path in exclude_dirs {
                if let Ok(md) = std::fs::metadata(path) {
                    if md.is_dir() {
                        let key = DirKey {
                            dev: md.st_dev(),
                            inode: md.st_ino(),
                        };
                        let _ = dirs.insert(key, 1u8, 0);
                    }
                }
            }
        }
        if let Some(map) = bpf.take_map("dlp_events") {
            let rb = RingBuf::try_from(map)
                .map_err(|e| anyhow::anyhow!("创建 dlp_events ringbuf 失败: {}", e))?;
            *self.dlp_ringbuf.lock().unwrap() = Some(rb);
        } else {
            anyhow::bail!("dlp_events map 不存在");
        }
        info!(
            "[EbpfBackend] ✅ 独立 DLP BPF 采集器已挂载（watch_all={} watch_dirs={} exclude_dirs={}）",
            config.watch_all,
            watch_dirs.len(),
            exclude_dirs.len()
        );
        Ok(())
    }

    /// 启动独立 DLP 采集器 ringbuf 读取线程。
    pub fn start_dlp_event_reader(self: &Arc<Self>) {
        let rb = self.dlp_ringbuf.clone();
        if rb.lock().unwrap().is_none() {
            warn!("[EbpfBackend] DLP ringbuf 未就绪，跳过 DLP BPF reader");
            return;
        }
        let backend = self.clone();
        std::thread::spawn(move || {
            info!("[EbpfBackend] DLP BPF 事件 ringbuf reader 已启动");
            let event_size = std::mem::size_of::<dlp::DlpFileEvent>();
            loop {
                let items = Self::drain_ringbuf(&rb);
                for data in &items {
                    if data.len() < event_size {
                        continue;
                    }
                    let ev: dlp::DlpFileEvent = unsafe {
                        std::ptr::read_unaligned(data.as_ptr() as *const dlp::DlpFileEvent)
                    };
                    backend.emit_dlp_event(dlp::dlp_bpf_event_to_event(&ev));
                }
                if items.is_empty() {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
    }

    /// 启动 eBPF 文件事件 ring buffer 读取器
    /// 当 eBPF file_agent 拦截/监控文件操作时，通过 ringbuf 发送事件，这里读取并上报告警
    pub fn start_file_event_reader(self: &Arc<Self>) {
        if !self.file_loaded {
            return;
        }
        let rb = self.file_ringbuf.clone();
        let backend = self.clone();
        std::thread::spawn(move || {
            info!("[EbpfBackend] 文件事件 ringbuf reader 已启动");
            loop {
                let items = Self::drain_ringbuf(&rb);
                for data in &items {
                    if let Some((event, path, comm)) = Self::parse_file_event(data) {
                        let path = backend.resolve_event_full_path(event, &path);
                        let proc_md5 = backend.resolve_event_proc_md5(event);
                        backend.emit_dlp_event(dlp::file_event_to_event(event, &path, &comm));
                        if event.event_type == EVENT_SELF_PROTECT {
                            backend.report_self_protect_event(
                                &path,
                                &comm,
                                event.pid,
                                event.uid,
                                event.op_type,
                                proc_md5.as_deref(),
                            );
                            continue;
                        }
                        if event.event_type == EVENT_EXTORT {
                            // 对齐驱动 LESOU：protect→3201/n_level=3，monitor→3202/n_level=2
                            let blocked = event.blocked == 1;
                            let n_type = if blocked { 3201 } else { 3202 };
                            let action = if blocked { "拦截" } else { "监控" };
                            /*
                            log::info!(
                                "[EbpfBackend] 勒索防护命中: path={} comm={} pid={} blocked={}",
                                path, comm, event.pid, blocked
                            );
                            */
                            backend.report_file_event(
                                &path,
                                &comm,
                                n_type,
                                action,
                                event.pid,
                                event.op_type,
                                "EXTORT",
                                proc_md5.as_deref(),
                            );
                            continue;
                        }
                        let type_idx = Self::op_type_to_idx(event.op_type);
                        let run_mode: usize = if event.blocked == 1 { 1 } else { 0 };
                        let n_type = WARN_LOG_TYPE[0][run_mode][type_idx];
                        let op_name = match type_idx {
                            0 => "CREATE",
                            1 => "DELETE",
                            2 => "MODIFY",
                            3 => "OPEN",
                            4 => "RENAME",
                            _ => "?",
                        };
                        if event.blocked == 1 {
                            log::warn!("[EbpfBackend] 🚫 文件拦截: path={} comm={} pid={} op_type=0x{:02X}→{} n_type={}",
                                path, comm, event.pid, event.op_type, op_name, n_type);
                            backend.report_file_event(
                                &path,
                                &comm,
                                n_type,
                                "拦截",
                                event.pid,
                                event.op_type,
                                op_name,
                                proc_md5.as_deref(),
                            );
                        } else {
                            log::info!("[EbpfBackend] 👀 文件监控: path={} comm={} pid={} op_type=0x{:02X}→{} n_type={}",
                                path, comm, event.pid, event.op_type, op_name, n_type);
                            backend.report_file_event(
                                &path,
                                &comm,
                                n_type,
                                "监控",
                                event.pid,
                                event.op_type,
                                op_name,
                                proc_md5.as_deref(),
                            );
                        }
                    }
                }
                if items.is_empty() {
                    // rm/unlink 等进程生命周期很短，500ms 轮询会错过 /proc/<pid>。
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        });
    }

    /// 启动 eBPF 网络事件 ring buffer 读取器
    /// net_agent XDP 命中虚开端口/重定向规则时通过 pkt_events 发送事件，
    /// 这里转换为 OpenPortLog 上报（对齐驱动 openport 审计 → /v1/upOpenPort）。
    pub fn start_net_event_reader(self: &Arc<Self>) {
        if !self.net_loaded {
            return;
        }
        let rb = self.net_ringbuf.clone();
        let backend = self.clone();
        std::thread::spawn(move || {
            info!("[EbpfBackend] 网络事件 ringbuf reader 已启动");
            // 连接级去重兜底：BPF 层已按连接只上报首个包，这里再按完整四元组
            // 做短窗口去重，抑制 SYN 重传；不同连接（源端口不同）不会互相吞掉。
            let mut last_seen: std::collections::HashMap<(u32, u16, u32, u16), std::time::Instant> =
                std::collections::HashMap::new();
            loop {
                let items = Self::drain_ringbuf(&rb);
                for data in &items {
                    if data.len() < PKT_EVENT_SIZE {
                        continue;
                    }
                    let ev: PktEvent =
                        unsafe { std::ptr::read_unaligned(data.as_ptr() as *const PktEvent) };
                    // 只关心 XDP ingress 命中 pkt_mod 规则的事件（0x40），阻断(0x80)走别的告警
                    if ev.event_type != 3 || ev.tcp_flags_set != 0x40 {
                        continue;
                    }

                    let attack_ip = u32::from_be(ev.src_ip);
                    let attack_port = u16::from_be(ev.src_port);
                    let dest_ip = u32::from_be(ev.dst_ip);
                    let dport = u16::from_be(ev.dst_port);

                    // 去重窗口（完整连接四元组）
                    let key = (attack_ip, attack_port, dest_ip, dport);
                    let now = std::time::Instant::now();
                    if let Some(t) = last_seen.get(&key) {
                        if now.duration_since(*t) < std::time::Duration::from_secs(30) {
                            continue;
                        }
                    }
                    last_seen.insert(key, now);
                    backend.emit_dlp_event(dlp::pkt_event_to_event(&ev));
                    last_seen.retain(|_, t| {
                        now.duration_since(*t) < std::time::Duration::from_secs(120)
                    });

                    // 用本地规则缓存补全 redirect_ip / redirect_port / weight(addr_type)
                    let (weight, redirect_ip, redirect_port) = {
                        let st = backend.vir_port_state.lock().unwrap();
                        match st.latest.iter().find(|r| {
                            r.protocol == ev.protocol
                                && dport >= r.start_port
                                && dport <= r.end_port
                                && (r.dst_ip == 0 || r.dst_ip == ev.dst_ip)
                        }) {
                            Some(r) => (
                                r.addr_type as i32,
                                if r.dest_ip != 0 {
                                    Ipv4Addr::from(u32::from_be(r.dest_ip)).to_string()
                                } else {
                                    String::new()
                                },
                                if !r.keep_port && r.redirect_port != 0 {
                                    r.redirect_port as i32
                                } else {
                                    0
                                },
                            ),
                            None => (0, String::new(), 0),
                        }
                    };

                    let log = reporter::OpenPortLog {
                        weight,
                        time: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs() as i32,
                        attack_ip: Ipv4Addr::from(attack_ip).to_string(),
                        destination_ip: Ipv4Addr::from(dest_ip).to_string(),
                        open_port: dport as i32,
                        redirect_ip,
                        redirect_port,
                    };
                    info!(
                        "[EbpfBackend] 🚨 虚开端口命中: {}:{} -> {}:{} redirect={}:{} weight={}",
                        log.attack_ip,
                        u16::from_be(ev.src_port),
                        log.destination_ip,
                        log.open_port,
                        log.redirect_ip,
                        log.redirect_port,
                        log.weight
                    );
                    reporter::fake_port_audit::push_open_port_log(log);
                }
                if items.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            }
        });
    }

    /// 启动对内/对外通信 ring buffer 读取器
    /// net_agent 的 netlog_events → SysNetLog 队列 → reporter worker POST /v1/putsyslog
    pub fn start_netlog_event_reader(self: &Arc<Self>) {
        if !self.net_loaded {
            return;
        }
        let rb = self.netlog_ringbuf.clone();
        let backend = self.clone();
        std::thread::spawn(move || {
            info!("[EbpfBackend] 对内/对外通信 ringbuf reader 已启动");
            loop {
                let items = Self::drain_ringbuf(&rb);
                for data in &items {
                    if data.len() < NETLOG_EVENT_SIZE {
                        continue;
                    }
                    let ev: NetLogEvent =
                        unsafe { std::ptr::read_unaligned(data.as_ptr() as *const NetLogEvent) };
                    if ev.event_type != EVENT_NETLOG || (ev.log_type != 2 && ev.log_type != 3) {
                        continue;
                    }

                    backend.emit_dlp_event(dlp::netlog_event_to_event(&ev));
                    let src_ip = Self::format_ip(ev.family, &ev.saddr);
                    let dst_ip = Self::format_ip(ev.family, &ev.daddr);
                    let sport = u16::from_be(ev.sport);
                    let dport = u16::from_be(ev.dport);
                    let comm = Self::bytes_to_string(&ev.comm);
                    // 对外：与驱动一致，p_dir 用可执行文件路径、hash 用文件 MD5（comm 仅 16 字节，不够）
                    let (p_dir, hash) = if ev.log_type == 2 && ev.pid > 0 {
                        match std::fs::read_link(format!("/proc/{}/exe", ev.pid)) {
                            Ok(path) => {
                                let path = path.to_string_lossy().to_string();
                                let md5 = backend.get_md5_cached(&path);
                                (path, md5)
                            }
                            Err(_) => (comm.clone(), None),
                        }
                    } else {
                        (comm.clone(), None)
                    };
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i32;

                    let log = reporter::SysNetLog {
                        uid: None,
                        p_id: ev.pid as i32,
                        p_dir: Some(p_dir.clone()),
                        res_ip: Some(dst_ip.clone()),
                        rs_port: dport,
                        proto: 6,
                        time: now,
                        log_type: ev.log_type as i32,
                        hash,
                        source_ip: Some(src_ip.clone()),
                        source_port: sport,
                    };
                    /*
                    info!(
                        "[EbpfBackend] 通信事件: log_type={} ({}) pid={} {}:{} -> {}:{} p_dir={} hash={}",
                        log.log_type,
                        if ev.log_type == 3 { "对内" } else { "对外" },
                        ev.pid,
                        log.source_ip.as_deref().unwrap_or(""),
                        sport,
                        log.res_ip.as_deref().unwrap_or(""),
                        dport,
                        p_dir,
                        log.hash.as_deref().unwrap_or("")
                    );
                    */
                    reporter::net_log_audit::push_net_log(log);
                }
                if items.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
        });
    }

    /// 启动 DNS 审计 ringbuf 读取器
    /// dns_agent 的 dns_events → DnsLog 队列 → reporter worker POST /v1/putsyslog
    pub fn start_dns_event_reader(self: &Arc<Self>) {
        if !self.dns_loaded {
            return;
        }
        let rb = self.dns_ringbuf.clone();
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            info!("[EbpfBackend] DNS 审计 ringbuf reader 已启动");
            loop {
                let items = Self::drain_ringbuf(&rb);
                // syslog_dns_switch=0 时丢弃已排队事件，保证关闭后不再上报
                if !me.dns_audit_switch.load(Ordering::SeqCst) {
                    if items.is_empty() {
                        std::thread::sleep(std::time::Duration::from_millis(200));
                    }
                    continue;
                }
                // 每个 A 记录一条事件；同批次同域名合并成一条日志。
                let mut aggregated: std::collections::HashMap<String, Vec<String>> =
                    std::collections::HashMap::new();
                for data in &items {
                    if data.len() < DNS_EVENT_SIZE || data[0] != EVENT_DNS {
                        continue;
                    }
                    let ev: DnsEvent =
                        unsafe { std::ptr::read_unaligned(data.as_ptr() as *const DnsEvent) };
                    let domain = Self::decode_dns_name(&ev.domain);
                    // 过滤反向 DNS 查询（与驱动 dnslog_audit.rs 一致）
                    if domain.is_empty()
                        || domain.contains(".in-addr.arpa")
                        || domain.contains(".ip6.arpa")
                    {
                        continue;
                    }
                    let cnt = (ev.ip_cnt as usize).min(12);
                    if cnt == 0 {
                        continue;
                    }
                    let b = &ev.ips[0..4];
                    let ip = format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
                    me.emit_dlp_event(dlp::dns_event_to_event(&ev, &domain, &ip));
                    aggregated.entry(domain).or_default().push(ip);
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i32;
                for (domain, ips) in aggregated {
                    let mut res_ip = String::new();
                    for ip in ips {
                        res_ip.push_str(&ip);
                        res_ip.push(';');
                    }
                    let log = reporter::DnsLog {
                        uid: None,
                        p_id: 0,
                        p_dir: None,
                        domain_name: Some(domain.clone()),
                        res_ip: Some(res_ip.clone()),
                        time: now,
                        log_type: 1,
                        hash: None,
                    };
                    info!(
                        "[EbpfBackend] DNS 审计: domain={} res_ip={}",
                        domain, res_ip
                    );
                    reporter::net_log_audit::push_dns_log(log);
                }
                if items.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
        });
    }

    /// 获取文件 MD5：从 path_hash_cache 查（mtime 校验），miss 时计算并回填
    fn get_md5_cached(&self, path: &str) -> Option<String> {
        // 1. 查缓存（带 mtime 校验，与 process_mgr::md5_cache 一致）
        {
            let cache = self.path_hash_cache.read().unwrap();
            if let Some((cached_md5, cached_mtime)) = cache.get(path) {
                if let Ok(meta) = std::fs::metadata(path) {
                    if let Some(cur_mtime) = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    {
                        if cur_mtime.as_secs() == *cached_mtime {
                            return Some(cached_md5.clone());
                        }
                    }
                }
            }
        }
        // 2. miss：读取文件计算 MD5
        let data = std::fs::read(path).ok()?;
        let hash = hex::encode(md5::compute(&data).0);
        if let Some(mtime_secs) = std::fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
        {
            self.path_hash_cache
                .write()
                .unwrap()
                .insert(path.to_string(), (hash.clone(), mtime_secs));
        }
        Some(hash)
    }

    /// /proc/<pid>/stat 第 4 个字段是 ppid（comm 可能含空格，用最后一个 ')' 定位）
    fn parent_pid(pid: u32) -> i32 {
        std::fs::read_to_string(format!("/proc/{}/stat", pid))
            .ok()
            .and_then(|s| {
                let rest = s.rfind(')').map(|i| &s[i + 1..]).unwrap_or("");
                rest.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<i32>().ok())
            })
            .unwrap_or(0)
    }

    /// 进程启动系统日志：驱动模式由 EdrProcessLog 走 /v1/putsyslog，
    /// eBPF 模式在这里从同一条事件扇出，要求父进程路径与 hash 都能解析。
    fn emit_edr_process_log(
        &self,
        event: &UnifiedEvent,
        path: &str,
        hash: Option<&str>,
        is_docker: bool,
    ) {
        if is_docker || !self.syslog_process_switch.load(Ordering::SeqCst) {
            return;
        }
        // 优先用 BPF 在 exec 钩子内抓取的父进程身份：父进程随后退出也不受影响。
        let mut ppid = event.ppid as i32;
        if ppid <= 0 {
            ppid = Self::parent_pid(event.pid);
        }
        let mut pp_dir = String::new();
        let mut pp_hash = String::new();
        if event.pp_inode != 0 {
            let (h, p) = self.resolve_proc_md5(
                ppid.max(0) as u32,
                (event.pp_dev as u64, event.pp_inode),
                "",
                None,
                false,
            );
            pp_hash = h.unwrap_or_default();
            pp_dir = p;
        }
        // BPF 没抓到或 inode 表未命中时，退回 /proc 按 ppid 反查。
        if (pp_hash.is_empty() || pp_dir.is_empty()) && ppid > 0 {
            if let Some(p) = reporter::get_process_path(ppid as u32) {
                if std::path::Path::new(&p).exists() {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(md) = std::fs::metadata(&p) {
                        let (h, _) = self.resolve_proc_md5(
                            ppid as u32, (md.dev(), md.ino()), &p, None, false,
                        );
                        if pp_dir.is_empty() {
                            pp_dir = p;
                        }
                        if pp_hash.is_empty() {
                            pp_hash = h.unwrap_or_default();
                        }
                    }
                }
            }
        }
        if pp_hash.is_empty() || pp_dir.is_empty() {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i32;
        reporter::send_to_edr_process(&reporter::EdrProcessLog {
            uid: event.uid.to_string(),
            hash: hash.unwrap_or("").to_string(),
            p_id: event.pid as i32,
            p_dir: path.to_string(),
            p_param: None,
            pp_hash,
            pp_id: ppid,
            pp_dir,
            pp_param: None,
            time: now,
            log_type: 4,
        });
    }

    /// 白名单/信任目录进程的启动事件：只在 syslog_process_switch 打开时产生，
    /// 仅走 putsyslog；白名单进程(type=0)不进 autouploadprocess（对齐驱动）。
    fn report_proc_start_event(&self, event: &UnifiedEvent, path: &str) {
        let key = (event.dev, event.inode);
        let (hash, real_path) = self.resolve_proc_md5(
            event.pid,
            key,
            path,
            None,
            event.is_overlay != 0,
        );
        let display_path = if Self::event_path_matches(path, key) {
            real_path.clone()
        } else {
            real_path
        };
        self.emit_edr_process_log(event, &display_path, hash.as_deref(), false);
    }

    fn report_process_event(
        &self,
        event: &UnifiedEvent,
        path: &str,
        comm: &str,
        n_type: u16,
        action: &str,
    ) {
        //            log::info!("[EbpfBackend] 📋 report_process_event BEGIN: n_type={} pid={} uid={} dev={} inode={} path={} comm={}", n_type, event.pid, event.uid, event.dev, event.inode, path, comm);
        let key = (event.dev, event.inode);
        // cgid -> 容器（O(1)）。命中=容器进程，未命中=宿主机进程（或新容器尚未扫描到）。
        // 新子 cgroup 可能还没被 reconcile 收录，用 /proc/<pid>/cgroup 向上补查一次。
        let container = self.container_watcher.lookup(event.cgid).or_else(|| {
            if event.pid > 0 {
                self.container_watcher.lookup_pid_cgroup(event.pid as i32)
            } else {
                None
            }
        });
        let (mut md5_hash, mut real_path) = self.resolve_proc_md5(
            event.pid,
            key,
            path,
            container.as_ref(),
            event.is_overlay != 0,
        );
        // 容器未识别/瞬时进程已退出时，按 overlay 底层 inode 从磁盘扫描索引兜底。
        // 该索引现在同时包含宿主机可执行文件，用于 runc-dmz：dev 变化但 inode 保留。
        let mut is_container = container.is_some();
        if md5_hash.is_none() && event.is_overlay != 0 {
            match self.overlay_index_lookup(event.inode) {
                Some(rec) => {
                    info!(
                        "[EbpfBackend] 🔍 overlay inode 兜底命中: inode={} md5={} path={} container={}",
                        event.inode,
                        &rec.md5[..8.min(rec.md5.len())],
                        rec.path,
                        rec.is_container
                    );
                    md5_hash = Some(rec.md5);
                    real_path = rec.path;
                    is_container |= rec.is_container;
                }
                None => {
                    log::info!("[EbpfBackend] 🔍 overlay inode 兜底未命中: inode={} (索引未覆盖或存在冲突)",
                        event.inode);
                }
            }
        }
        // 展示层只把真正的容器路径标记为 container；overlay 只代表文件在 overlayfs 上，
        // 不能直接等同容器（runc-dmz 就是宿主机进程 exec overlay 克隆文件）。
        is_container |= real_path.starts_with("/proc/");
        log::info!(
            "[EbpfBackend] 📋 进程归属: pid={} cgid={} container={:?} md5={} real_path={} event_path={}",
            event.pid,
            event.cgid,
            container
                .as_ref()
                .map(|c| (c.runtime.as_str(), c.container_id.as_str())),
            md5_hash.as_deref().unwrap_or("(none)"),
            real_path,
            path
        );
        // 容器进程或 overlay 文件且 md5 未命中 → 按需补扫容器 overlay
        //（防止启动后新容器的可执行文件漏扫，也兼容 dev 变化的 overlay 克隆）。
        if (is_container || event.is_overlay != 0) && md5_hash.is_none() {
            self.maybe_rescan_container_overlays();
            // 补扫后重新解析 md5（新扫描的数据已入 md5_map/inode_md5_map）
            let (h, p) = self.resolve_proc_md5(
                event.pid,
                key,
                path,
                container.as_ref(),
                event.is_overlay != 0,
            );
            md5_hash = h;
            real_path = p;
            if md5_hash.is_none() && event.is_overlay != 0 {
                if let Some(rec) = self.overlay_index_lookup(event.inode) {
                    info!(
                        "[EbpfBackend] 🔍 补扫后 overlay inode 命中: inode={} md5={} path={} container={}",
                        event.inode,
                        &rec.md5[..8.min(rec.md5.len())],
                        rec.path,
                        rec.is_container
                    );
                    md5_hash = Some(rec.md5);
                    real_path = rec.path;
                    is_container |= rec.is_container;
                }
            }
            if md5_hash.is_some() {
                info!(
                    "[EbpfBackend] 🔍 补扫后命中: dev={} inode={} md5={}",
                    event.dev,
                    event.inode,
                    md5_hash.as_deref().unwrap_or("")
                );
            }
        }
        // 不明进程命中时，通过 inode→MD5→全量名单表查找，即时补写 proc_rules，
        // 让下一次 exec 能按名单放行/拦截。
        // resolved_action: None=真未知, Some(0)=白名单, Some(1)=黑名单
        let mut resolved_action: Option<u8> = None;
        if matches!(n_type, 1001 | 1101) {
            if let Some(h) = md5_hash.as_deref() {
                //log::info!("[EbpfBackend] 📋 尝试解析待定规则: n_type={} hash={}", n_type, h);
                resolved_action = self.try_resolve_pending_rule(key, h, &real_path);
                //log::info!("[EbpfBackend] 📋 resolved_action={:?} (None=真未知,0=白名单,1=黑名单)", resolved_action);
            } else {
                log::info!("[EbpfBackend] 📋 无 md5，跳过 try_resolve_pending_rule");
            }
        }

        if resolved_action == Some(0) {
            log::info!(
                "[EbpfBackend] 白名单进程放行: pid={} uid={} comm={} dev={} inode={}",
                event.pid,
                event.uid,
                comm,
                event.dev,
                event.inode
            );
            return;
        }

        let final_n_type = match resolved_action {
            Some(1) => {
                // 黑名单：修改标记（与 EVENT_PROC 的 n_type 对齐）
                if event.blocked == 1 {
                    1102
                } else {
                    1002
                }
            }
            _ => n_type, // 真未知（None 或意外值）
        };

        // 黑名单命中：同步 BPF 后仍上报告警（标记为黑名单 n_type）
        // 真未知：正常上报，让服务器有机会评判
        // 容器进程路径格式：去掉 /proc/<pid>/root/ 前缀，加 ;container 后缀
        // /proc/<pid>/root/<path> 结构固定：第4个/之后就是容器内路径
        // 宿主机进程优先用事件里的可执行路径（execve 实际路径），
        // 这样 coreutils/busybox 这类硬链接多合一程序能显示真实命令名（ls/chmod/...），
        // 而不是按 md5/inode 反查时随机命中的同 inode 别名。
        let display_path = if is_container {
            let clean = Self::strip_proc_root_prefix(&real_path);
            format!("{};container", clean)
        } else if Self::event_path_matches(path, key) {
            path.to_string()
        } else {
            real_path.clone()
        };
        let log = reporter::AuditLogInfo {
            file_path: Some(display_path.clone()),
            md5: md5_hash.clone(),
            n_type: final_n_type,
            n_level: if final_n_type >= 1100 { 3 } else { 2 },
            n_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            rename_dir: None,
            notice_remark: Some(format!(
                "进程{}: pid={} uid={}",
                action, event.pid, event.uid
            )),
            exception_process: Some(comm.to_string()),
            peripheral_name: None,
            peripheral_remark: None,
            peripheral_eid: None,
            p_param: Some(display_path.clone()),
        };
        log::info!(
            "[EbpfBackend] 📋 broadcasting alert: n_type={} level={} path={}",
            final_n_type,
            log.n_level,
            display_path
        );
        reporter::broadcast_audit_log(&log);
        log::info!(
            "[EbpfBackend] 📋 sending http upload: n_type={}",
            final_n_type
        );
        reporter::send_to_http_upload(&log);

        let hash_for_edr = md5_hash.clone();
        if self.proc_switch.load(Ordering::SeqCst) && matches!(final_n_type, 1001 | 1101) {
            log::info!(
                "[EbpfBackend] 📋 sending autoupload_process: pid={} hash={}",
                event.pid,
                md5_hash.as_deref().unwrap_or("(none)")
            );
            reporter::send_to_autoupload_process(&reporter::AuditProcess {
                n_time: 0,
                str_name: String::new(),
                str_vendor: String::new(),
                str_package: String::new(),
                n_process_id: event.pid,
                n_parent_id: Self::parent_pid(event.pid) as u32,
                n_priority: 0,
                n_thread_count: 0,
                n_working_set_size: 0,
                str_start_time: String::new(),
                str_executable_path: display_path.clone(),
                str_user: reporter::get_user_name(event.uid),
                hash: md5_hash.unwrap_or_default(),
                map_depends: vec![],
            });
        }
        // 同一条 BPF 事件再扇出进程启动系统日志（syslog_process_switch）
        self.emit_edr_process_log(event, &display_path, hash_for_edr.as_deref(), is_container);
        log::info!(
            "[EbpfBackend] 📋 report_process_event END: n_type={} pid={}",
            final_n_type,
            event.pid
        );
    }

    /// 把 `/proc/self/...` 展开成 `/proc/<pid>/...`。
    /// 事件里的 `self` 指触发 exec 的进程，不是 agent 进程；直接在 agent 上
    /// stat `/proc/self/fd/N` 会读到 agent 自己的 fd，这是错误的。
    fn expand_proc_self_path(pid: u32, path: &str) -> String {
        if pid != 0 && path.starts_with("/proc/self/") {
            return format!("/proc/{}/{}", pid, &path["/proc/self/".len()..]);
        }
        path.to_string()
    }

    /// 事件里的路径是否可用来展示：必须是绝对路径、非 /proc 伪路径，
    /// 且 stat 后的 (dev,inode) 与事件一致（防止 exec 后文件已被替换）。
    /// 用于硬链接多合一程序（coreutils/busybox）：事件路径保留被调用的命令名。
    fn event_path_matches(event_path: &str, key: (u64, u64)) -> bool {
        use std::os::unix::fs::MetadataExt;
        if !event_path.starts_with('/') || event_path.starts_with("/proc/") {
            return false;
        }
        match std::fs::metadata(event_path) {
            Ok(meta) => meta.dev() == key.0 && meta.ino() == key.1,
            Err(_) => false,
        }
    }

    /// 从已知 MD5 记录里挑一个适合展示的路径，优先真实宿主路径。
    fn preferred_path_for_md5(&self, hash: &str) -> Option<String> {
        let map = self.md5_map.read().ok()?;
        let entries = map.get(hash)?;
        entries
            .iter()
            .find(|e| e.mtime > 0 && e.path.starts_with('/') && !e.path.starts_with("/proc/"))
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.path.starts_with('/') && !e.path.starts_with("/proc/"))
            })
            .map(|e| e.path.clone())
    }

    /// 候选路径：绝对路径直接用；相对路径按常见 bin 目录补全。
    fn candidate_paths(hint_path: &str) -> Vec<String> {
        if hint_path.starts_with('/') {
            return vec![hint_path.to_string()];
        }
        let name = hint_path.trim_start_matches("./");
        [
            "/bin",
            "/usr/bin",
            "/usr/local/bin",
            "/sbin",
            "/usr/sbin",
            "/usr/local/sbin",
        ]
        .iter()
        .map(|prefix| format!("{}/{}", prefix, name))
        .collect()
    }

    /// 去掉容器内路径的 `/proc/<pid>/root` 前缀。
    fn strip_proc_root_prefix(path: &str) -> &str {
        if let Some(rest) = path.strip_prefix("/proc/") {
            if let Some(idx) = rest.find("/root/") {
                return &rest[idx + "/root/".len()..];
            }
            if rest.ends_with("/root") {
                return "/";
            }
        }
        path
    }

    /// 按文件身份 (dev, inode) 解析进程可执行文件的 MD5 与展示路径。
    /// - 容器进程：优先 event.pid，其次容器表内的存活 pid，走 /proc/<pid>/root/<path>
    /// - 宿主机进程：直接 stat 宿主机路径；失败再用 event.pid 的 root 兜底
    fn resolve_proc_md5(
        &self,
        pid: u32,
        key: (u64, u64),
        hint_path: &str,
        container: Option<&container_watch::ContainerEntry>,
        is_overlay: bool,
    ) -> (Option<String>, String) {
        // 1) (dev,inode) 缓存命中（inode 全局唯一，不区分宿主/容器）
        if let Ok(map) = self.inode_md5_map.read() {
            if let Some(rec) = map.get(&key) {
                return (Some(rec.md5.clone()), rec.path.clone());
            }
        }

        // runc-dmz 等场景会把执行路径写成 /proc/self/fd/N 或 /proc/self/exe。
        // 这里的 self 是事件进程，不是 agent 自己，必须展开成事件 pid。
        let expanded_hint = Self::expand_proc_self_path(pid, hint_path);
        let hint_path = expanded_hint.as_str();
        let candidates = Self::candidate_paths(hint_path);

        // 2) 容器进程：优先用扫描阶段打开的容器根目录 fd（与 pid 生命周期解耦），
        //    fd 失效时再退回 init_pid / event.pid / 其它存活 pid。
        //    全部用 openat2(RESOLVE_IN_ROOT)，绝对符号链接不会逃逸到宿主机。
        if let Some(entry) = container {
            if let Some(fd) = &entry.root_fd {
                let root_fd = fd.as_raw_fd();
                for cand in &candidates {
                    if let Some(hash) = self.read_md5_via_root_fd(key, cand, root_fd) {
                        log::info!(
                            "[EbpfBackend] 🔍 容器fd命中: init_pid={:?} cid={} md5={} path={}",
                            entry.init_pid,
                            entry.container_id,
                            &hash[..8.min(hash.len())],
                            cand
                        );
                        // 展示路径用容器内逻辑路径
                        return (Some(hash), cand.clone());
                    }
                }
            }

            let mut tried = Vec::new();
            if let Some(init_pid) = entry.init_pid {
                if init_pid > 0 {
                    tried.push(init_pid as u32);
                }
            }
            if pid != 0 && !tried.contains(&pid) {
                tried.push(pid);
            }
            for p in &entry.pids {
                if p.pid > 0 && !tried.contains(&(p.pid as u32)) {
                    tried.push(p.pid as u32);
                }
            }
            for candidate_pid in tried {
                let Some(rfd) = container_watch::open_proc_root_fd(candidate_pid as i32) else {
                    continue;
                };
                let root_fd = rfd.as_raw_fd();
                for cand in &candidates {
                    if let Some(hash) = self.read_md5_via_root_fd(key, cand, root_fd) {
                        log::info!(
                            "[EbpfBackend] 🔍 容器pid命中: pid={} init_pid={:?} cid={} md5={}",
                            candidate_pid,
                            entry.init_pid,
                            entry.container_id,
                            &hash[..8.min(hash.len())]
                        );
                        return (Some(hash), cand.clone());
                    }
                }
            }
            if let Some((hash, rp)) = self.read_md5_via_proc_exe(pid, key, hint_path, is_overlay) {
                log::info!(
                    "[EbpfBackend] 🔍 容器进程 /proc/<pid>/exe 命中: pid={} md5={} exe={}",
                    pid,
                    &hash[..8.min(hash.len())],
                    rp
                );
                return (Some(hash), rp);
            }
            log::info!(
                "[EbpfBackend] 🔍 容器内未找到匹配: pid={} init_pid={:?} cgid={} cid={} dev={} inode={}",
                pid, entry.init_pid, entry.root_cgid, entry.container_id, key.0, key.1
            );
            return (None, hint_path.to_string());
        }

        // 3) 宿主机进程：直接 stat 宿主路径（带 dev/inode 校验）
        for cand in &candidates {
            if let Some((hash, rp)) = self.lookup_or_compute_md5(key, cand) {
                log::info!(
                    "[EbpfBackend] 🔍 宿主机命中: md5={} path={}",
                    &hash[..8.min(hash.len())],
                    rp
                );
                return (Some(hash), rp);
            }
        }

        // 4) 兜底：cgid 未命中但进程实际在其它 mount ns（新容器尚未扫描到）
        if pid != 0 {
            if let Some(rfd) = container_watch::open_proc_root_fd(pid as i32) {
                let root_fd = rfd.as_raw_fd();
                for cand in &candidates {
                    if let Some(hash) = self.read_md5_via_root_fd(key, cand, root_fd) {
                        log::info!(
                            "[EbpfBackend] 🔍 mount ns 兜底命中: pid={} md5={}",
                            pid,
                            &hash[..8.min(hash.len())]
                        );
                        // 仍然带上 /proc 前缀，让上层识别为容器并去掉
                        return (Some(hash), format!("/proc/{}/root/{}", pid, cand));
                    }
                }
            }
        }

        // 5) 最后兜底：直接读取事件进程的 /proc/<pid>/exe。
        //    适配 runc-dmz、/proc/self/fd/N、临时克隆文件、已被 unlink 的 exe 等
        //    路径无法稳定 stat 的情况；用 inode 校验避免 pid 复用误判。
        if let Some((hash, rp)) = self.read_md5_via_proc_exe(pid, key, hint_path, is_overlay) {
            log::info!(
                "[EbpfBackend] 🔍 /proc/<pid>/exe 兜底命中: pid={} md5={} exe={}",
                pid,
                &hash[..8.min(hash.len())],
                rp
            );
            return (Some(hash), rp);
        }

        (None, hint_path.to_string())
    }

    /// 直接读取事件进程的 `/proc/<pid>/exe` 计算 MD5。
    /// - 普通文件要求 (dev,inode) 完全一致；
    /// - overlay 文件 dev 会随 dmz 挂载变化，允许只校验 inode。
    /// - 命中后优先用 md5_map 中的真实宿主路径作为展示路径。
    fn read_md5_via_proc_exe(
        &self,
        pid: u32,
        key: (u64, u64),
        hint_path: &str,
        is_overlay: bool,
    ) -> Option<(String, String)> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        if pid == 0 {
            return None;
        }
        let link = format!("/proc/{}/exe", pid);
        let mut file = std::fs::File::open(&link).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let same_identity = (meta.dev(), meta.ino()) == key;
        let same_overlay_inode = is_overlay && meta.ino() == key.1;
        if !same_identity && !same_overlay_inode {
            return None;
        }
        // 避免异常大文件拖垮事件处理线程；正常可执行文件远小于该上限。
        if meta.len() > 1024 * 1024 * 1024 {
            return None;
        }
        let mut data = Vec::with_capacity(meta.len().min(16 * 1024 * 1024) as usize);
        file.read_to_end(&mut data).ok()?;
        let hash = hex::encode(md5::compute(&data).0);
        let mut rp = std::fs::read_link(&link)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| hint_path.to_string());
        if let Some(stripped) = rp.strip_suffix(" (deleted)") {
            rp = stripped.to_string();
        }
        if let Some(known) = self.preferred_path_for_md5(&hash) {
            rp = known;
        }
        Some((hash, rp))
    }

    /// 以容器根 fd 为锚点，用 openat2(RESOLVE_IN_ROOT) 打开容器内文件：
    /// - 绝对符号链接按容器根解析，不会逃逸到宿主机；
    /// - fstat 校验 (dev,inode)==event key 后从 fd 读取并算 MD5。
    fn read_md5_via_root_fd(
        &self,
        key: (u64, u64),
        hint_path: &str,
        root_fd: std::os::fd::RawFd,
    ) -> Option<String> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let fd = container_watch::open_file_in_root(root_fd, hint_path)?;
        let mut file = std::fs::File::from(fd);
        let meta = file.metadata().ok()?;
        if !meta.is_file() || (meta.dev(), meta.ino()) != key {
            return None;
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data).ok()?;
        let hash = hex::encode(md5::compute(&data).0);
        match self.inode_md5_map.write() {
            Ok(mut map) => {
                map.insert(
                    key,
                    InodeMd5Rec {
                        md5: hash.clone(),
                        mtime: 0,
                        path: hint_path.to_string(),
                    },
                );
            }
            Err(e) => {
                log::error!("[EbpfBackend] ❌ inode_md5_map write poisoned (read_md5_via_root_fd), recovering");
                e.into_inner().insert(
                    key,
                    InodeMd5Rec {
                        md5: hash.clone(),
                        mtime: 0,
                        path: hint_path.to_string(),
                    },
                );
            }
        }
        Some(hash)
    }

    /// 缓存未命中时用宿主机真实路径解析：stat(real_path) 身份 (dev,ino)==key → 现场算 MD5 入表。
    /// 身份不符（如容器 ns 路径指向宿主机同名文件）返回 None。
    fn lookup_or_compute_md5(&self, key: (u64, u64), real_path: &str) -> Option<(String, String)> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(real_path).ok()?;
        if (meta.dev(), meta.ino()) != key {
            return None; // 身份不符：路径只是同名巧合，不可信
        }
        let mtime = meta
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        let hash = Self::compute_file_md5(real_path)?;
        match self.inode_md5_map.write() {
            Ok(mut map) => {
                map.insert(
                    key,
                    InodeMd5Rec {
                        md5: hash.clone(),
                        mtime,
                        path: real_path.to_string(),
                    },
                );
            }
            Err(e) => {
                log::error!("[EbpfBackend] ❌ inode_md5_map write poisoned (lookup_or_compute_md5), recovering");
                e.into_inner().insert(
                    key,
                    InodeMd5Rec {
                        md5: hash.clone(),
                        mtime,
                        path: real_path.to_string(),
                    },
                );
            }
        }
        Some((hash, real_path.to_string()))
    }

    fn compute_file_md5(path: &str) -> Option<String> {
        let data = std::fs::read(path).ok()?;
        Some(hex::encode(md5::compute(&data).0))
    }

    /// 文件 mtime（秒）；不可读取时返回 0。
    fn file_mtime_secs(path: &str) -> u64 {
        std::fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// 进程身份路径：去掉容器 /proc/<pid>/root 前缀，保留可持久化的逻辑路径。
    fn clean_identity_path(path: &str) -> String {
        Self::strip_proc_root_prefix(path).to_string()
    }

    /// 读取 md5_map 中某 hash 的全部 (dev,inode) 快照（克隆后立即释放读锁）。
    fn md5_entries(&self, hash: &str) -> Option<Vec<Md5Entry>> {
        let map = match self.md5_map.read() {
            Ok(g) => g,
            Err(e) => {
                log::error!("[EbpfBackend] ❌ md5_map read poisoned (md5_entries), recovering");
                e.into_inner()
            }
        };
        map.get(hash).cloned()
    }

    /// 校验宿主条目的 (dev,inode,mtime) 仍与磁盘一致；容器条目（mtime=0）跳过校验。
    /// 用于规则下发前过滤 inode 复用/文件替换产生的过期映射。
    fn md5_entry_valid(entry: &Md5Entry) -> bool {
        use std::os::unix::fs::MetadataExt;
        if entry.mtime == 0 {
            return true;
        }
        match std::fs::metadata(&entry.path) {
            Ok(m) => {
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                m.dev() == entry.dev && m.ino() == entry.inode && mtime == entry.mtime
            }
            Err(_) => false,
        }
    }

    /// 记录一次已解析的进程身份（不涉及策略动作）：
    /// - inode_md5_map 反查（后续事件免重复算 MD5）
    /// - md5_map 正查（规则下发时把 hash 翻译成 (dev,inode)）
    /// - md5_inode_cache 持久化（重启后 load_md5_inode_cache 重建 md5_map）
    /// 按 (dev,inode) 去重，避免同一进程反复上报导致表膨胀。
    /// 发现进程身份后，补写之前未解析的勒索/防篡改信任位图。
    fn apply_pending_trust(&self, dev: u64, inode: u64, hash: &str) {
        let extort_mask = self
            .extort_trust_hashes
            .lock()
            .ok()
            .and_then(|m| m.get(hash).copied());
        if let Some(mask) = extort_mask {
            self.write_extort_trust_bpf(ExtortProcKey { dev: dev as u32, inode }, mask);
        }
        let tamper_mask = self
            .tamper_trust_hashes
            .lock()
            .ok()
            .and_then(|m| m.get(hash).copied());
        if let Some(mask) = tamper_mask {
            self.write_tamper_trust_bpf(ExtortProcKey { dev: dev as u32, inode }, mask);
        }
    }

    fn record_process_identity(&self, dev: u64, inode: u64, hash: &str, path: &str, mtime: u64) {
        if hash.is_empty() || path.is_empty() {
            return;
        }

        // 同一 inode 内容变化（hash 变了）时，从旧 hash 桶移除，避免残留过期映射。
        let prev_hash = match self.inode_md5_map.read() {
            Ok(g) => g.get(&(dev, inode)).map(|r| r.md5.clone()),
            Err(e) => e.into_inner().get(&(dev, inode)).map(|r| r.md5.clone()),
        };
        if let Some(old_hash) = prev_hash {
            if old_hash != hash {
                if let Ok(mut map) = self.md5_map.write() {
                    if let Some(entries) = map.get_mut(&old_hash) {
                        entries.retain(|e| !(e.dev == dev && e.inode == inode));
                    }
                }
            }
        }

        {
            let mut map = match self.inode_md5_map.write() {
                Ok(g) => g,
                Err(e) => {
                    log::error!(
                        "[EbpfBackend] ❌ inode_md5_map write poisoned (record), recovering"
                    );
                    e.into_inner()
                }
            };
            map.insert(
                (dev, inode),
                InodeMd5Rec {
                    md5: hash.to_string(),
                    mtime,
                    path: path.to_string(),
                },
            );
        }

        let inserted = {
            let mut map = match self.md5_map.write() {
                Ok(g) => g,
                Err(e) => {
                    log::error!("[EbpfBackend] ❌ md5_map write poisoned (record), recovering");
                    e.into_inner()
                }
            };
            let entries = map.entry(hash.to_string()).or_insert_with(Vec::new);
            if let Some(existing) = entries
                .iter_mut()
                .find(|e| e.dev == dev && e.inode == inode)
            {
                // 同一身份再次出现：刷新 path/mtime，避免残留过期校验值。
                existing.path = path.to_string();
                existing.mtime = mtime;
                false
            } else {
                entries.push(Md5Entry {
                    inode,
                    dev,
                    path: path.to_string(),
                    mtime,
                });
                true
            }
        };

        if inserted {
            local_store::md5_inode_cache::persist_if_enabled(hash, path);
        }

        // 勒索/防篡改策略下发时尚未发现该信任进程：现在拿到 (dev,inode) 后即时补写。
        self.apply_pending_trust(dev, inode, hash);
    }

    /// 规则下发时若 md5_map 尚无该 hash，尝试用持久化的 hash→path 反查文件：
    /// stat 校验 (dev,inode) 并按内容重算 MD5，命中后补全身份，供直接写 BPF。
    fn resolve_identity_from_cache(&self, hash: &str) -> Option<Md5Entry> {
        use std::os::unix::fs::MetadataExt;

        let path = local_store::md5_inode_cache::get_path(hash)?;
        if !path.starts_with('/') {
            return None;
        }
        let data = std::fs::read(&path).ok()?;
        if data.len() < 4 || &data[..4] != b"\x7fELF" {
            return None;
        }
        // 文件内容已变化则放弃，避免沿用旧 hash 误放行/误拦。
        if hex::encode(md5::compute(&data).0) != hash {
            return None;
        }
        let meta = std::fs::metadata(&path).ok()?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = Md5Entry {
            inode: meta.ino(),
            dev: meta.dev(),
            path: path.clone(),
            mtime,
        };
        self.record_process_identity(entry.dev, entry.inode, hash, &path, mtime);
        if let Ok(mut cache) = self.path_hash_cache.write() {
            cache.insert(path, (hash.to_string(), mtime));
        }
        Some(entry)
    }

    /// 上报文件告警
    fn report_file_event(
        &self,
        path: &str,
        comm: &str,
        n_type: u16,
        action: &str,
        pid: u32,
        op_type: u8,
        op_name: &str,
        proc_md5: Option<&str>,
    ) {
        // 文件/勒索告警的 identifier 使用“操作进程”的 MD5（对齐驱动），
        // 不是被操作文件本身的 MD5。
        let md5_hash = proc_md5.map(|s| s.to_string());
        /*
        log::info!(
            "[EbpfBackend] 文件告警: n_type={} path={} comm={} proc_md5={:?}",
            n_type, path, comm, md5_hash
        );*/
        let log = reporter::AuditLogInfo {
            file_path: Some(path.to_string()),
            md5: md5_hash,
            n_type,
            n_level: if action == "拦截" { 3 } else { 2 },
            n_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            rename_dir: None,
            notice_remark: Some(format!(
                "文件{}: pid={} op=0x{:02X}({}) n_type={}",
                action, pid, op_type, op_name, n_type
            )),
            exception_process: Some(comm.to_string()),
            peripheral_name: None,
            peripheral_remark: None,
            peripheral_eid: None,
            p_param: Some(path.to_string()),
        };
        reporter::broadcast_audit_log(&log); // gRPC 推送
        reporter::send_to_http_upload(&log); // HTTP 上报到服务器
    }

    // ── 内部 helper ──

    fn add_proc_rule_by_inode(
        &self,
        dev: u32,
        inode: u64,
        action: u8,
        mode: u8,
    ) -> anyhow::Result<()> {
        let mut loader = self.loader.lock().unwrap();
        let bpf = loader
            .proc_bpf_mut()
            .ok_or_else(|| anyhow::anyhow!("Proc agent not loaded"))?;
        let mut proc_rules: AyaHashMap<_, ProcKey, ProcRuleVal> =
            AyaHashMap::try_from(bpf.map_mut("proc_rules").unwrap())?;
        proc_rules.insert(ProcKey { dev, inode }, ProcRuleVal::new(action, mode), 0)?;
        Ok(())
    }

    /// 写 overlay 文件 inode-only 规则（proc_rules_ino）。
    fn add_proc_rule_ino_by_inode(
        &self,
        inode: u64,
        action: u8,
        mode: u8,
        size: u64,
        prefix_hash: u64,
    ) -> anyhow::Result<()> {
        let mut loader = self.loader.lock().unwrap();
        let bpf = loader
            .proc_bpf_mut()
            .ok_or_else(|| anyhow::anyhow!("Proc agent not loaded"))?;
        let map_data = bpf
            .map_mut("proc_rules_ino")
            .ok_or_else(|| anyhow::anyhow!("proc_rules_ino map not found"))?;
        let mut map: AyaHashMap<_, u64, ProcRuleInoVal> = AyaHashMap::try_from(map_data)?;
        map.insert(
            inode,
            ProcRuleInoVal::new(action, mode, size, prefix_hash),
            0,
        )?;
        drop(map);
        drop(loader);
        let mut active = self.active_ino_rules.lock().unwrap();
        if !active.contains(&inode) {
            active.push(inode);
        }
        Ok(())
    }

    fn remove_proc_rule_ino_by_inode(&self, inode: u64) {
        if let Ok(mut loader) = self.loader.lock() {
            if let Some(bpf) = loader.proc_bpf_mut() {
                if let Some(map_data) = bpf.map_mut("proc_rules_ino") {
                    if let Ok(mut map) = AyaHashMap::<_, u64, ProcRuleInoVal>::try_from(map_data) {
                        let _ = map.remove(&inode);
                    }
                }
            }
        }
        self.active_ino_rules
            .lock()
            .unwrap()
            .retain(|x| *x != inode);
    }

    /// 记录/更新 overlay 底层 inode 索引。同一 inode 出现不同 md5 时保留多条，
    /// 查询阶段会判定为冲突并拒绝用于 allow。
    fn overlay_index_insert(&self, inode: u64, rec: OverlayInodeRec) {
        let mut idx = self.overlay_inode_index.write().unwrap();
        let list = idx.entry(inode).or_insert_with(Vec::new);
        if let Some(existing) = list
            .iter_mut()
            .find(|r| r.underlying_dev == rec.underlying_dev && r.md5 == rec.md5)
        {
            existing.path = rec.path;
            existing.size = rec.size;
            existing.prefix_hash = rec.prefix_hash;
            existing.is_container |= rec.is_container;
            return;
        }
        if let Some(other) = list
            .iter()
            .find(|r| r.underlying_dev != rec.underlying_dev || r.md5 != rec.md5)
        {
            if other.md5 != rec.md5 {
                log::warn!("[EbpfBackend] ⚠️ overlay inode 冲突: inode={} md5_a={} md5_b={} dev_a={} dev_b={}",
                    inode, &other.md5[..8.min(other.md5.len())], &rec.md5[..8.min(rec.md5.len())],
                    other.underlying_dev, rec.underlying_dev);
            }
        }
        list.push(rec);
    }

    /// 查询 overlay inode 的 md5/path；若存在多个不同 md5（冲突）返回 None。
    fn overlay_index_lookup(&self, inode: u64) -> Option<OverlayInodeRec> {
        let idx = self.overlay_inode_index.read().unwrap();
        let list = idx.get(&inode)?;
        let first = list.first()?;
        if list.iter().any(|r| r.md5 != first.md5) {
            return None;
        }
        Some(first.clone())
    }

    // ── 进程信任白名单（PROCESS_PATTERNS）→ proc_rules (dev,inode) ──

    /// 移除之前下发的信任进程白名单 proc_rules 条目。
    fn clear_proc_whitelist_bpf(&self) {
        let keys = std::mem::take(&mut *self.active_proc_whitelist.lock().unwrap());
        if keys.is_empty() {
            return;
        }
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.proc_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        let map_data = match bpf.map_mut("proc_rules") {
            Some(m) => m,
            None => return,
        };
        let mut proc_rules = match AyaHashMap::<_, ProcKey, ProcRuleVal>::try_from(map_data) {
            Ok(m) => m,
            Err(_) => return,
        };
        for key in &keys {
            let _ = proc_rules.remove(key);
        }
        info!("[EbpfBackend] 已清除进程信任白名单 {} 条", keys.len());
    }

    /// 解析累积的进程模式文本，把每个信任进程解析成 (dev,inode) 写入 proc_rules 白名单。
    /// action=ALLOW(0), mode=0(继承)；BPF 命中后按 (dev,inode) 做 O(1) hash 查找并放行，
    /// 不做任何字符串比对。信任目录 trueDir_* 在此跳过（由 file DPI dir_policies 处理）。
    fn commit_proc_whitelist_bpf(&self) {
        let text = self.proc_pat_buffer.lock().unwrap().clone();
        if text.trim().is_empty() {
            log_info!("[EbpfBackend] 信任进程白名单: proc_pat_buffer 为空，跳过下发");
            return;
        }

        let search_dirs = self.trusted_process_search_dirs();
        log_info!(
            "[EbpfBackend] 信任进程白名单: 开始解析 {} 行, search_dirs={:?}",
            text.lines().count(),
            search_dirs
        );
        let mut keys: Vec<ProcKey> = Vec::new();
        let mut seen = std::collections::HashSet::<(u64, u64)>::new();

        for line in text.lines() {
            let Some((name, key, full_path)) = parse_process_pattern_line(line) else {
                continue;
            };
            // 只处理信任进程，跳过信任目录
            if name.starts_with("trueDir_") {
                continue;
            }
            if key.is_empty() {
                continue;
            }

            if full_path {
                // match_full_path=1：key 是完整路径，直接 stat
                match stat_path_to_proc_key(key) {
                    Some(dk) => {
                        let (dk_dev, dk_ino) = (dk.dev, dk.inode);
                        if seen.insert((dk_dev as u64, dk_ino)) {
                            log_info!("[EbpfBackend] 信任进程白名单 ✅ {} (full) -> dev={} inode={}",
                                key, dk_dev, dk_ino);
                            keys.push(dk);
                        }
                    }
                    None => log_info!("[EbpfBackend] 信任进程白名单 ⚠️ {} (full) 未解析到 dev/inode（文件不存在或非普通文件）", key),
                }
            } else {
                // 子串/裸名：取 basename，在 $PATH + 系统目录中搜索
                let basename = key.rsplit('/').next().unwrap_or(key);
                if basename.is_empty() {
                    continue;
                }
                let mut hit = false;
                for dir in &search_dirs {
                    let cand = format!("{}/{}", dir, basename);
                    if let Some(dk) = stat_path_to_proc_key(&cand) {
                        if seen.insert((dk.dev as u64, dk.inode)) {
                            /*log_info!("[EbpfBackend] 信任进程白名单 ✅ {} (basename={}) -> {} dev={} inode={}",
                            key, basename, cand, dk.dev, dk.inode);*/
                            keys.push(dk);
                        }
                        hit = true;
                    }
                }
                if !hit {
                    log_info!(
                        "[EbpfBackend] 信任进程白名单 ⚠️ {} (basename={}) 在 search_dirs 中未找到",
                        key,
                        basename
                    );
                }
            }
        }

        let mut written = 0usize;
        let mut tracked: Vec<ProcKey> = Vec::new();
        for dk in &keys {
            match self.add_proc_rule_by_inode(
                dk.dev as u32,
                dk.inode,
                0, /*allow*/
                0, /*inherit*/
            ) {
                Ok(_) => {
                    written += 1;
                    tracked.push(*dk);
                }
                Err(e) => {
                    let (dk_dev, dk_ino) = (dk.dev, dk.inode);
                    warn!(
                        "[EbpfBackend] 信任进程白名单写入失败 dev={} inode={}: {}",
                        dk_dev, dk_ino, e
                    );
                }
            }
        }
        *self.active_proc_whitelist.lock().unwrap() = tracked;
        log_info!(
            "[EbpfBackend] 🛡️ 信任进程白名单: 解析 {} 条, 写入 proc_rules {} 条",
            keys.len(),
            written
        );
    }

    /// 信任进程搜索目录：$PATH + 常见系统目录（去重）。
    fn trusted_process_search_dirs(&self) -> Vec<String> {
        let mut dirs: Vec<String> = Vec::new();
        if let Ok(path) = std::env::var("PATH") {
            for d in path.split(':') {
                let d = d.trim();
                if !d.is_empty() {
                    dirs.push(d.to_string());
                }
            }
        }
        for d in [
            "/sbin",
            "/usr/sbin",
            "/bin",
            "/usr/bin",
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/lib/systemd",
            "/lib/systemd",
            "/usr/lib",
            "/lib",
        ] {
            let d = d.to_string();
            if !dirs.contains(&d) {
                dirs.push(d);
            }
        }
        dirs
    }

    // ── DPI → dir_policies BPF map ──

    /// 清空 BPF 侧由 vfs_mkdir 动态写入的继承表。
    /// 这些 key 不在 active_dir_keys 名单里，策略刷新时必须单独清空。
    fn clear_dynamic_dir_policies_bpf(&self) {
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        if let Some(map) = bpf.map_mut("dir_policies_dynamic") {
            if let Ok(mut dirs) = AyaHashMap::<_, DirKey, DirPolicy>::try_from(map) {
                let keys: Vec<DirKey> = dirs.keys().flatten().collect();
                for key in keys {
                    let _ = dirs.remove(&key);
                }
            }
        }
        if let Some(map) = bpf.map_mut("extort_dirs_dynamic") {
            if let Ok(mut dirs) = AyaHashMap::<_, DirKey, u32>::try_from(map) {
                let keys: Vec<DirKey> = dirs.keys().flatten().collect();
                for key in keys {
                    let _ = dirs.remove(&key);
                }
            }
        }
    }

    /// Remove all entries from the dir_policies BPF map.
    fn clear_dir_policies_bpf(&self) {
        // 动态表不在 active_* 名单里，先无条件清理。
        self.clear_dynamic_dir_policies_bpf();
        let dir_keys = std::mem::take(&mut *self.active_dir_keys.lock().unwrap());
        let dir_ancestor_keys =
            std::mem::take(&mut *self.active_dir_ancestor_keys.lock().unwrap());
        let file_keys = std::mem::take(&mut *self.active_file_keys.lock().unwrap());
        let file_name_keys = std::mem::take(&mut *self.active_file_name_keys.lock().unwrap());
        if dir_keys.is_empty()
            && dir_ancestor_keys.is_empty()
            && file_keys.is_empty()
            && file_name_keys.is_empty()
        {
            return;
        }
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        if !dir_keys.is_empty() {
            if let Some(map) = bpf.map_mut("dir_policies") {
                if let Ok(mut dirs) = AyaHashMap::<_, DirKey, DirPolicy>::try_from(map) {
                    for key in &dir_keys {
                        let _ = dirs.remove(key);
                    }
                }
            }
        }
        if !dir_ancestor_keys.is_empty() {
            if let Some(map) = bpf.map_mut("dir_policy_ancestors") {
                if let Ok(mut dirs) = AyaHashMap::<_, DirKey, AncestorGuard>::try_from(map) {
                    for key in &dir_ancestor_keys {
                        let _ = dirs.remove(key);
                    }
                }
            }
        }
        if !file_keys.is_empty() {
            if let Some(map) = bpf.map_mut("file_policies") {
                if let Ok(mut files) = AyaHashMap::<_, DirKey, DirPolicy>::try_from(map) {
                    for key in &file_keys {
                        let _ = files.remove(key);
                    }
                }
            }
        }
        if !file_name_keys.is_empty() {
            if let Some(map) = bpf.map_mut("file_name_policies") {
                if let Ok(mut files) = AyaHashMap::<_, FileNameKey, DirPolicy>::try_from(map) {
                    for key in &file_name_keys {
                        let _ = files.remove(key);
                    }
                }
            }
        }
        if let Some(map) = bpf.map_mut("file_name_policy_count") {
            if let Ok(mut count) = AyaArray::<_, u32>::try_from(map) {
                let _ = count.set(0u32, &0u32, 0);
            }
        }
    }

    /// 清空全局信任目录表。file_agent / proc_agent 是两个独立 BPF 对象，
    /// trusted_dirs 各有一份，需要都清理。
    fn clear_trusted_dirs_bpf(&self) {
        let keys = std::mem::take(&mut *self.active_trusted_dir_keys.lock().unwrap());
        if keys.is_empty() {
            return;
        }
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        if let Some(bpf) = loader.file_bpf_mut() {
            if let Some(map) = bpf.map_mut("trusted_dirs") {
                if let Ok(mut trusted) = AyaHashMap::<_, DirKey, u8>::try_from(map) {
                    for key in &keys {
                        let _ = trusted.remove(key);
                    }
                }
            }
        }
        if let Some(bpf) = loader.proc_bpf_mut() {
            if let Some(map) = bpf.map_mut("trusted_dirs") {
                if let Ok(mut trusted) = AyaHashMap::<_, DirKey, u8>::try_from(map) {
                    for key in &keys {
                        let _ = trusted.remove(key);
                    }
                }
            }
        }
        self.set_trusted_dir_count(&mut loader, 0);
    }

    /// 同步 trusted_dir_count：BPF 侧据此在空表时短路遍历。
    fn set_trusted_dir_count(&self, loader: &mut crate::loader::ModularLoader, count: u32) {
        if let Some(bpf) = loader.file_bpf_mut() {
            if let Some(map) = bpf.map_mut("trusted_dir_count") {
                if let Ok(mut arr) = AyaArray::<_, u32>::try_from(map) {
                    let _ = arr.set(0, &count, 0);
                }
            }
        }
        if let Some(bpf) = loader.proc_bpf_mut() {
            if let Some(map) = bpf.map_mut("trusted_dir_count") {
                if let Ok(mut arr) = AyaArray::<_, u32>::try_from(map) {
                    let _ = arr.set(0, &count, 0);
                }
            }
        }
    }

    fn write_trusted_dir_to_bpf(bpf: &mut aya::Bpf, key: DirKey, whole_dir: u8) -> Result<(), String> {
        let map = bpf
            .map_mut("trusted_dirs")
            .ok_or_else(|| "trusted_dirs map unavailable".to_string())?;
        let mut trusted = AyaHashMap::<_, DirKey, u8>::try_from(map).map_err(|e| e.to_string())?;
        trusted.insert(key, whole_dir, 0).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 写入一条全局信任目录（whole_dir=1 表示信任整个子树）。
    /// 两个 BPF 对象各写一份，并追踪 key 供 clear 使用。
    fn write_trusted_dir_bpf(&self, key: DirKey, whole_dir: u8) {
        {
            let mut loader = match self.loader.lock() {
                Ok(l) => l,
                Err(e) => {
                    warn!("[EbpfBackend] trusted_dirs lock error: {}", e);
                    return;
                }
            };
            if let Some(bpf) = loader.file_bpf_mut() {
                if let Err(e) = Self::write_trusted_dir_to_bpf(bpf, key, whole_dir) {
                    warn!("[EbpfBackend] 写 trusted_dirs(file) 失败: {}", e);
                    return;
                }
            }
            if let Some(bpf) = loader.proc_bpf_mut() {
                if let Err(e) = Self::write_trusted_dir_to_bpf(bpf, key, whole_dir) {
                    warn!("[EbpfBackend] 写 trusted_dirs(proc) 失败: {}", e);
                    return;
                }
            }
        }
        let count = {
            let mut keys = self.active_trusted_dir_keys.lock().unwrap();
            keys.push(key);
            keys.len() as u32
        };
        if let Ok(mut loader) = self.loader.lock() {
            self.set_trusted_dir_count(&mut loader, count);
        }
        info!(
            "[EbpfBackend] 全局信任目录: dev={} inode={} whole_dir={}",
            key.dev, key.inode, whole_dir
        );
    }

    /// Write a single DirPolicy entry to the dir_policies BPF map.
    fn write_dir_policy_bpf(&self, key: DirKey, policy: DirPolicy) {
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(e) => {
                warn!("[EbpfBackend] DPI lock error: {}", e);
                return;
            }
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => {
                warn!("[EbpfBackend] DPI: file_bpf not loaded");
                return;
            }
        };
        let map_data = match bpf.map_mut("dir_policies") {
            Some(m) => m,
            None => {
                warn!("[EbpfBackend] DPI: dir_policies map unavailable");
                return;
            }
        };
        let mut dir_policies = match AyaHashMap::<_, DirKey, DirPolicy>::try_from(map_data) {
            Ok(m) => m,
            Err(e) => {
                warn!("[EbpfBackend] DPI: try_from failed: {}", e);
                return;
            }
        };
        match dir_policies.insert(key, policy, 0) {
            Ok(_) => {
                self.active_dir_keys.lock().unwrap().push(key);
                info!("[EbpfBackend] DPI: wrote dir_policy dev={} inode={} ops_mask={} action={} rec={} ft={}",
                    key.dev, key.inode, policy.ops_mask, policy.action, policy.recursive, policy.filter_type);
            }
            Err(e) => warn!("[EbpfBackend] DPI: insert dir_policy failed: {}", e),
        }
    }

    /// 写入（覆盖）某祖先的聚合守卫；key 的清理跟踪由调用方按本次下发去重。
    fn write_dir_policy_ancestor_bpf(&self, key: DirKey, guard: AncestorGuard) {
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        let map_data = match bpf.map_mut("dir_policy_ancestors") {
            Some(m) => m,
            None => {
                warn!("[EbpfBackend] DPI: dir_policy_ancestors map unavailable");
                return;
            }
        };
        let mut ancestors = match AyaHashMap::<_, DirKey, AncestorGuard>::try_from(map_data) {
            Ok(m) => m,
            Err(e) => {
                warn!("[EbpfBackend] DPI: ancestors try_from failed: {}", e);
                return;
            }
        };
        if let Err(e) = ancestors.insert(key, guard, 0) {
            warn!("[EbpfBackend] DPI: ancestor guard insert failed: {}", e);
        }
    }

    /// 防篡改目录策略：把规则目录自身及其祖先链写入 dir_policy_ancestors。
    /// 每个目录存放覆盖它的所有策略合并后的聚合守卫；严格语义要求对
    /// 每条阻断策略都受信任，所以同一目录被多条规则覆盖时必须逐条合并，
    /// 不能见到已有条目就提前停。guards 为本次下发的累积状态。
    ///
    /// 必须从 root 本身开始：rename 时若把受保护目录整体搬走，BPF 侧按
    /// 被移动目录自身 inode 查这张表；只播祖先会导致受保护目录自己查不到，
    /// 从而可以连同整棵子树被自由移动（见 enforce_inode_rename 的祖先守卫）。
    fn seed_tamper_ancestors(
        &self,
        root: &str,
        policy: DirPolicy,
        guards: &mut std::collections::HashMap<DirKey, AncestorGuard>,
    ) {
        use std::os::linux::fs::MetadataExt;
        // 纯用户态上限，防止异常路径；正常业务层级远小于此。
        const MAX_DEPTH: usize = 32;
        let mut cur = std::path::PathBuf::from(root);
        for _ in 0..MAX_DEPTH {
            if let Ok(md) = std::fs::metadata(&cur) {
                if md.is_dir() {
                    let key = DirKey {
                        dev: md.st_dev(),
                        inode: md.st_ino(),
                    };
                    // 同时缓存路径：rename 等 inode_* 钩子只带叶子名，且 mv/rm
                    // 这类短命进程到用户态时 /proc 可能已消失。祖先路径在策略
                    // commit 时已知，先放进 dir_path_cache，事件侧即可零成本拼全路径。
                    self.cache_dir_path(md.st_dev(), md.st_ino(), &cur.to_string_lossy());
                    let first = !guards.contains_key(&key);
                    let guard = guards.entry(key).or_default();
                    guard.merge(&policy);
                    let merged = *guard;
                    self.write_dir_policy_ancestor_bpf(key, merged);
                    if first {
                        self.active_dir_ancestor_keys.lock().unwrap().push(key);
                    }
                }
            }
            // 先取到 owned 父路径再赋值，避免在借用 cur 的同时改写 cur。
            let parent = match cur.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => break,
            };
            cur = parent;
        }
    }

    fn cache_dir_path(&self, dev: u64, inode: u64, path: &str) {
        if inode == 0 || path.is_empty() {
            return;
        }
        if let Ok(mut m) = self.dir_path_cache.write() {
            m.insert((dev, inode), path.to_string());
        }
    }

    /// 把 path 的所有祖先目录（含父目录）按 (dev,inode) 缓存。
    fn cache_path_ancestors(&self, path: &str) {
        use std::os::linux::fs::MetadataExt;
        let mut cur = std::path::Path::new(path).parent();
        while let Some(dir) = cur {
            if let Ok(md) = std::fs::metadata(dir) {
                if md.is_dir() {
                    let p = dir.to_string_lossy().into_owned();
                    self.cache_dir_path(md.st_dev(), md.st_ino(), &p);
                }
            }
            cur = dir.parent();
        }
    }

    /// 从 start 路径开始向上找 inode 匹配的祖先目录；顺手缓存沿途目录。
    fn path_ancestor_with_inode(&self, start: &str, dev: u64, inode: u64) -> Option<String> {
        use std::os::linux::fs::MetadataExt;
        let mut cur = Some(std::path::PathBuf::from(start));
        while let Some(p) = cur {
            if let Ok(md) = std::fs::metadata(&p) {
                if md.is_dir() {
                    let ps = p.to_string_lossy().into_owned();
                    self.cache_dir_path(md.st_dev(), md.st_ino(), &ps);
                    if md.st_dev() == dev && md.st_ino() == inode {
                        return Some(ps);
                    }
                }
            }
            cur = p.parent().map(|x| x.to_path_buf());
        }
        None
    }

    /// 事件路径补全：file_open 已带全路径；其他钩子只带叶子名，
    /// 用父目录 (dev,inode) 查缓存，缺失时尝试 /proc/<pid>/cwd 和 fd。
    fn resolve_event_full_path(&self, event: &FileEvent, leaf: &str) -> String {
        if leaf.starts_with('/') {
            if let Some(pos) = leaf.rfind('/') {
                let parent = if pos == 0 { "/" } else { &leaf[..pos] };
                self.cache_dir_path(event.parent_dev as u64, event.parent_ino, parent);
            }
            // 应用层补全增强：把全路径事件经过的所有祖先目录都缓存起来，
            // 后续同目录/祖先目录的 delete/rename 只有叶子名时也能拼出全路径。
            self.cache_path_ancestors(leaf);
            return leaf.to_string();
        }
        if event.parent_ino != 0 {
            let key = (event.parent_dev as u64, event.parent_ino);
            if let Some(p) = self.dir_path_cache.read().ok().and_then(|m| m.get(&key).cloned()) {
                return Self::join_path(&p, leaf);
            }
            // 进程参数补全：rm /a/b/c.txt、mv src dst 等，按父目录 inode 校验后取全路径。
            if let Some(full) = self.resolve_path_via_cmdline(event, key.0, key.1, leaf) {
                return full;
            }
            if let Some(p) = self.resolve_parent_path_via_proc(event.pid, key.0, key.1) {
                return Self::join_path(&p, leaf);
            }
            // 运行期新建的子目录：inode 由 BPF 在 vfs_mkdir 里动态继承，用户态没有
            // 它的路径，前面几步又依赖短命进程的 /proc，命中率不高，最后按 inode
            // 在受保护目录树里回查一次。
            if let Some(p) = self.resolve_parent_path_by_walk(key.0, key.1) {
                return Self::join_path(&p, leaf);
            }
        }
        leaf.to_string()
    }

    fn join_path(parent: &str, leaf: &str) -> String {
        if parent.is_empty() || parent == "/" {
            format!("/{}", leaf.trim_start_matches('/'))
        } else {
            format!("{}/{}", parent.trim_end_matches('/'), leaf.trim_start_matches('/'))
        }
    }

    /// 用事件 pid 的 cwd/fd 反查父目录路径（仅缓存缺失时执行，且只在告警路径上）。
    fn resolve_parent_path_via_proc(&self, pid: u32, dev: u64, inode: u64) -> Option<String> {
        use std::os::linux::fs::MetadataExt;
        if pid == 0 {
            return None;
        }
        let cwd = format!("/proc/{}/cwd", pid);
        if let Ok(p) = std::fs::read_link(&cwd) {
            if let Some(hit) = self.path_ancestor_with_inode(&p.to_string_lossy(), dev, inode) {
                return Some(hit);
            }
        }
        // cwd 不匹配时，再试进程打开的目录 fd；同样支持从 fd 目标向上找父目录。
        let fd_dir = format!("/proc/{}/fd", pid);
        let rd = std::fs::read_dir(fd_dir).ok()?;
        for entry in rd.flatten() {
            if let Ok(p) = std::fs::read_link(entry.path()) {
                if let Some(hit) = self.path_ancestor_with_inode(&p.to_string_lossy(), dev, inode) {
                    return Some(hit);
                }
            }
        }
        None
    }

    /// 兜底：在受保护目录树里按 (dev,inode) 回查父目录路径。
    /// 只覆盖"运行期新建的子目录"——BPF 在 vfs_mkdir 里把策略继承给新目录，
    /// 用户态没有它的路径，事件里只带父目录 inode。带深度/条目预算，
    /// 命中的目录会写回 dir_path_cache，后续同目录事件直接走缓存。
    fn resolve_parent_path_by_walk(&self, dev: u64, inode: u64) -> Option<String> {
        use std::os::linux::fs::MetadataExt;
        const MAX_DIRS: usize = 4096;
        const MAX_DEPTH: usize = 8;
        if inode == 0 {
            return None;
        }
        // 根集合：当前生效的目录策略（含递归预展开的子目录）的路径。
        let roots: Vec<String> = {
            let keys = self.active_dir_keys.lock().ok()?.clone();
            let cache = self.dir_path_cache.read().ok()?;
            keys.iter()
                .filter_map(|k| cache.get(&(k.dev, k.inode)).cloned())
                .collect()
        };
        let mut queue: Vec<(std::path::PathBuf, usize)> =
            roots.into_iter().map(|p| (std::path::PathBuf::from(p), 0)).collect();
        let mut visited = 0usize;
        while let Some((dir, depth)) = queue.pop() {
            if visited >= MAX_DIRS {
                break;
            }
            visited += 1;
            let rd = match std::fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(_) => continue,
            };
            for ent in rd.flatten() {
                let Ok(ft) = ent.file_type() else { continue };
                if !ft.is_dir() {
                    continue;
                }
                let Ok(md) = ent.metadata() else { continue };
                let (d, i) = (md.st_dev(), md.st_ino());
                let ps = ent.path().to_string_lossy().into_owned();
                self.cache_dir_path(d, i, &ps);
                if d == dev && i == inode {
                    return Some(ps);
                }
                if depth + 1 < MAX_DEPTH {
                    queue.push((ent.path(), depth + 1));
                }
            }
        }
        None
    }

    /// 用进程命令行参数补全全路径：
    /// 例如 `rm /home/zebra/a/b/3.txt` 直接取绝对参数；`rm 3.txt` 拼 /proc/<pid>/cwd。
    /// 必须校验参数的父目录 inode 与事件父目录一致，避免 mv/多参数误匹配。
    fn resolve_path_via_cmdline(
        &self,
        event: &FileEvent,
        dev: u64,
        inode: u64,
        leaf: &str,
    ) -> Option<String> {
        use std::os::linux::fs::MetadataExt;
        let pid = event.pid;
        if pid == 0 || leaf.is_empty() {
            return None;
        }
        // 优先用 BPF 在事件发生时拷贝的 argv，避免 rm 等短命进程 /proc 已消失。
        let owned = if event.cmdline[0] != 0 {
            None
        } else {
            std::fs::read(format!("/proc/{}/cmdline", pid)).ok()
        };
        let data: &[u8] = owned.as_deref().unwrap_or(&event.cmdline);
        if data.is_empty() {
            return None;
        }
        // 优先用 BPF 在事件发生时捕获的 cwd，避免短命进程 /proc 已消失。
        let cwd = if event.cwd[0] != 0 {
            Some(Self::bytes_to_string(&event.cwd))
        } else {
            std::fs::read_link(format!("/proc/{}/cwd", pid))
                .ok()
                .map(|p| {
                    let s = p.to_string_lossy().into_owned();
                    s.strip_suffix(" (deleted)").unwrap_or(&s).to_string()
                })
        };

        for raw in data.split(|b| *b == 0) {
            if raw.is_empty() {
                continue;
            }
            let arg = String::from_utf8_lossy(raw);
            if arg.is_empty() || arg.starts_with('-') {
                continue;
            }
            let cand = if arg.starts_with('/') {
                std::path::PathBuf::from(arg.as_ref())
            } else if let Some(ref cwd) = cwd {
                let mut p = std::path::PathBuf::from(cwd);
                p.push(arg.as_ref());
                p
            } else {
                continue;
            };
            if cand.file_name().and_then(|s| s.to_str()) != Some(leaf) {
                continue;
            }
            let Some(parent) = cand.parent() else {
                continue;
            };
            let Ok(md) = std::fs::metadata(parent) else {
                continue;
            };
            if md.is_dir() && md.st_dev() == dev && md.st_ino() == inode {
                // 相对参数可能含 . / ..，用父目录 canonicalize 后拼回叶子名。
                let parent_norm = parent
                    .canonicalize()
                    .unwrap_or_else(|_| parent.to_path_buf());
                let ps = parent_norm.to_string_lossy().into_owned();
                self.cache_dir_path(md.st_dev(), md.st_ino(), &ps);
                return Some(Self::join_path(&ps, leaf));
            }
        }
        None
    }

    /// 文件事件上报使用“操作进程”的 MD5（不是被操作文件的 MD5）。
    fn resolve_event_proc_md5(&self, event: &FileEvent) -> Option<String> {
        self.lookup_alert_proc_md5(event.exe_dev as u64, event.exe_ino, event.pid)
    }

    /// 由 BPF 带出的进程 exe (dev,inode) 查 MD5；失败时回退 /proc/<pid>/exe。
    /// 文件事件与进程事件（含自保防杀）共用。
    fn lookup_alert_proc_md5(&self, dev: u64, inode: u64, pid: u32) -> Option<String> {
        if inode != 0 {
            if let Ok(map) = self.inode_md5_map.read() {
                if let Some(rec) = map.get(&(dev, inode)) {
                    let md5 = rec.md5.clone();
                    drop(map);
                    self.apply_pending_trust(dev, inode, &md5);
                    return Some(md5);
                }
            }
        }
        if pid > 0 {
            if let Ok(p) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
                let mut path = p.to_string_lossy().into_owned();
                if let Some(stripped) = path.strip_suffix(" (deleted)") {
                    path = stripped.to_string();
                }
                if let Some(h) = self.get_md5_cached(&path) {
                    return Some(h);
                }
            }
        }
        None
    }

    fn write_file_policy_bpf(&self, key: DirKey, policy: DirPolicy) {
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        let map = match bpf.map_mut("file_policies") {
            Some(m) => m,
            None => {
                warn!("[EbpfBackend] file_policies map 不可用");
                return;
            }
        };
        let mut files = match AyaHashMap::<_, DirKey, DirPolicy>::try_from(map) {
            Ok(m) => m,
            Err(e) => {
                warn!("[EbpfBackend] file_policies try_from 失败: {}", e);
                return;
            }
        };
        match files.insert(key, policy, 0) {
            Ok(_) => {
                self.active_file_keys.lock().unwrap().push(key);
                info!(
                    "[EbpfBackend] 具体文件策略: dev={} inode={} ops=0x{:x} action={}",
                    key.dev, key.inode, policy.ops_mask, policy.action
                );
            }
            Err(e) => warn!("[EbpfBackend] 写 file_policies 失败: {}", e),
        }
    }

    /// 写“父目录 + 文件名”兜底策略，覆盖文件删除后同名重建的场景。
    fn write_file_name_policy_bpf(&self, key: FileNameKey, policy: DirPolicy) {
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => {
                warn!("[EbpfBackend] file_name_policies map 不可用");
                return;
            }
        };
        let map = match bpf.map_mut("file_name_policies") {
            Some(m) => m,
            None => {
                warn!("[EbpfBackend] file_name_policies map 不可用");
                return;
            }
        };
        let mut files = match AyaHashMap::<_, FileNameKey, DirPolicy>::try_from(map) {
            Ok(m) => m,
            Err(e) => {
                warn!("[EbpfBackend] file_name_policies try_from 失败: {}", e);
                return;
            }
        };
        let name = String::from_utf8_lossy(&key.name)
            .trim_end_matches('\0')
            .to_string();
        match files.insert(key, policy, 0) {
            Ok(_) => {
                self.active_file_name_keys.lock().unwrap().push(key);
                info!(
                    "[EbpfBackend] 文件路径策略: dir_dev={} dir_inode={} name={} ops=0x{:x}",
                    key.dir_dev, key.dir_ino, name, policy.ops_mask
                );
            }
            Err(e) => warn!("[EbpfBackend] 写 file_name_policies 失败: {}", e),
        }
    }

    fn update_file_name_policy_count(&self) {
        let count = self.active_file_name_keys.lock().unwrap().len() as u32;
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        if let Some(map) = bpf.map_mut("file_name_policy_count") {
            if let Ok(mut arr) = AyaArray::<_, u32>::try_from(map) {
                let _ = arr.set(0u32, &count, 0);
            }
        }
    }

    /// is_extend=1（recursive）策略：用户态递归遍历已存在的子目录，
    /// 把同一个 dir_policy 写到每个子目录 inode 上。
    /// 这样 BPF 只需要查直接父目录，避免 verifier 里做祖先链循环。
    fn expand_recursive_dir_policy(&self, root: &str, policy: DirPolicy, budget: &mut usize) {
        use std::os::linux::fs::MetadataExt;

        let mut stack: Vec<String> = vec![root.to_string()];
        while let Some(dir) = stack.pop() {
            if *budget == 0 {
                warn!(
                    "[EbpfBackend] 递归策略展开达到上限，剩余子目录未展开: root={}",
                    root
                );
                return;
            }
            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for entry in rd.flatten() {
                if *budget == 0 {
                    break;
                }
                let path = entry.path();
                // 不跟随符号链接，避免目录环
                let md = match std::fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if !md.file_type().is_dir() {
                    continue;
                }
                let key = DirKey {
                    dev: md.st_dev(),
                    inode: md.st_ino(),
                };
                self.write_dir_policy_bpf(key, policy);
                *budget -= 1;
                if let Some(p) = path.to_str() {
                    self.cache_dir_path(key.dev, key.inode, p);
                    stack.push(p.to_string());
                }
            }
        }
    }

    /// 把全局信任目录 root 的子目录按 (dev,inode) 预展开写入 trusted_dirs。
    /// 与 BPF 侧 8 层向上遍历配合，覆盖任意深度的子目录。
    fn expand_trusted_dir_policy(&self, root: &str, whole_dir: u8, budget: &mut usize) {
        use std::os::linux::fs::MetadataExt;

        let mut stack: Vec<String> = vec![root.to_string()];
        while let Some(dir) = stack.pop() {
            if *budget == 0 {
                warn!(
                    "[EbpfBackend] 信任目录展开达到上限，root={}",
                    root
                );
                return;
            }
            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for entry in rd.flatten() {
                if *budget == 0 {
                    break;
                }
                let path = entry.path();
                // 不跟随符号链接，避免目录环。
                let md = match std::fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if !md.file_type().is_dir() {
                    continue;
                }
                let key = DirKey {
                    dev: md.st_dev(),
                    inode: md.st_ino(),
                };
                self.write_trusted_dir_bpf(key, whole_dir);
                *budget -= 1;
                if let Some(p) = path.to_str() {
                    self.cache_dir_path(key.dev, key.inode, p);
                    stack.push(p.to_string());
                }
            }
        }
    }

    // ── 防篡改信任进程 TPNC/88 ──

    fn clear_tamper_trust_bpf(&self) {
        self.tamper_trust_hashes.lock().unwrap().clear();
        let keys = std::mem::take(&mut *self.active_tamper_trust.lock().unwrap());
        if keys.is_empty() {
            return;
        }
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        if let Some(map) = bpf.map_mut("tamper_trusted") {
            if let Ok(mut trusted) = AyaHashMap::<_, ExtortProcKey, u64>::try_from(map) {
                for key in &keys {
                    let _ = trusted.remove(key);
                }
            }
        }
    }

    fn write_tamper_trust_bpf(&self, key: ExtortProcKey, mask: u64) {
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        let map = match bpf.map_mut("tamper_trusted") {
            Some(m) => m,
            None => return,
        };
        let mut trusted = match AyaHashMap::<_, ExtortProcKey, u64>::try_from(map) {
            Ok(m) => m,
            Err(e) => {
                warn!("[EbpfBackend] tamper_trusted map 不可用: {}", e);
                return;
            }
        };
        let existing = trusted.get(&key, 0).ok().unwrap_or(0);
        let merged = existing | mask;
        if trusted.insert(key, merged, 0).is_ok() {
            self.active_tamper_trust.lock().unwrap().push(key);
            let dev = key.dev;
            let inode = key.inode;
            info!(
                "[EbpfBackend] 防篡改信任进程: dev={} inode={} mask=0x{:x}",
                dev, inode, merged
            );
        }
    }

    fn commit_tamper_trust_bpf(&self, true_processes: &[dpi_parser::ParsedTrueProcess]) {
        self.clear_tamper_trust_bpf();

        let mut desired: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        for tp in true_processes {
            if tp.rule_type != 88 {
                continue;
            }
            if tp.rule_id >= 1 && tp.rule_id <= 64 {
                *desired.entry(tp.hash.clone()).or_insert(0) |= 1u64 << (tp.rule_id - 1);
            }
        }
        if desired.is_empty() {
            return;
        }

        let mut pending: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        for (hash, mask) in &desired {
            let mut resolved = false;
            if let Some(entries) = self.md5_entries(hash) {
                for e in entries {
                    if !Self::md5_entry_valid(&e) {
                        continue;
                    }
                    self.write_tamper_trust_bpf(
                        ExtortProcKey { dev: e.dev as u32, inode: e.inode },
                        *mask,
                    );
                    resolved = true;
                }
            }
            if !resolved {
                if let Some(e) = self.resolve_identity_from_cache(hash) {
                    self.write_tamper_trust_bpf(
                        ExtortProcKey { dev: e.dev as u32, inode: e.inode },
                        *mask,
                    );
                    resolved = true;
                }
            }
            if !resolved {
                pending.insert(hash.clone(), *mask);
            }
        }
        let resolved_n = desired.len() - pending.len();
        info!(
            "[EbpfBackend] 防篡改信任进程: {} 个, 已解析 {} 个, 待发现 {} 个",
            desired.len(), resolved_n, pending.len()
        );
        *self.tamper_trust_hashes.lock().unwrap() = pending;
    }

    // ── 勒索防护（extort / lesuo）→ extort_rules + extort_trusted ──

    /// 清空 extort 后缀表与信任进程表（保留 enable/protect 开关）。
    fn clear_extort_policy_bpf(&self) {
        self.extort_trust_hashes.lock().unwrap().clear();

        let suffix_keys = std::mem::take(&mut *self.active_extort_suffix_keys.lock().unwrap());
        let dir_keys = std::mem::take(&mut *self.active_extort_dir_keys.lock().unwrap());
        let ancestor_keys =
            std::mem::take(&mut *self.active_extort_ancestor_keys.lock().unwrap());
        let trust_keys = std::mem::take(&mut *self.active_extort_trust.lock().unwrap());
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        if !suffix_keys.is_empty() {
            if let Some(map) = bpf.map_mut("extort_suffixes") {
                if let Ok(mut suffixes) =
                    AyaHashMap::<_, ExtortSuffixKey, u32>::try_from(map)
                {
                    for key in &suffix_keys {
                        let _ = suffixes.remove(key);
                    }
                }
            }
        }
        if !dir_keys.is_empty() {
            if let Some(map) = bpf.map_mut("extort_dirs") {
                if let Ok(mut dirs) = AyaHashMap::<_, DirKey, u32>::try_from(map) {
                    for key in &dir_keys {
                        let _ = dirs.remove(key);
                    }
                }
            }
        }
        if !ancestor_keys.is_empty() {
            if let Some(map) = bpf.map_mut("extort_dir_ancestors") {
                if let Ok(mut ancestors) = AyaHashMap::<_, DirKey, u32>::try_from(map) {
                    for key in &ancestor_keys {
                        let _ = ancestors.remove(key);
                    }
                }
            }
        }
        if !trust_keys.is_empty() {
            if let Some(map) = bpf.map_mut("extort_trusted") {
                if let Ok(mut trusted) =
                    AyaHashMap::<_, ExtortProcKey, u32>::try_from(map)
                {
                    for key in &trust_keys {
                        let _ = trusted.remove(key);
                    }
                }
            }
        }
    }

    fn write_extort_suffix_bpf(&self, index: u32, suffix: &str) {
        let bytes = suffix.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_EXTORT_SUFFIX {
            warn!("[EbpfBackend] 勒索后缀非法，跳过: {:?}", suffix);
            return;
        }
        let mut key = ExtortSuffixKey([0u8; MAX_EXTORT_SUFFIX]);
        key.0[..bytes.len()].copy_from_slice(bytes);

        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        let map = match bpf.map_mut("extort_suffixes") {
            Some(m) => m,
            None => return,
        };
        let mut suffixes = match AyaHashMap::<_, ExtortSuffixKey, u32>::try_from(map) {
            Ok(m) => m,
            Err(e) => {
                warn!("[EbpfBackend] extort_suffixes map 不可用: {}", e);
                return;
            }
        };
        if suffixes.insert(key, index, 0).is_ok() {
            self.active_extort_suffix_keys.lock().unwrap().push(key);
        }
    }

    fn write_extort_dir_bpf(&self, key: DirKey, index: u32) {
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        let map = match bpf.map_mut("extort_dirs") {
            Some(m) => m,
            None => return,
        };
        let mut dirs = match AyaHashMap::<_, DirKey, u32>::try_from(map) {
            Ok(m) => m,
            Err(e) => {
                warn!("[EbpfBackend] extort_dirs map 不可用: {}", e);
                return;
            }
        };
        if dirs.insert(key, index, 0).is_ok() {
            self.active_extort_dir_keys.lock().unwrap().push(key);
        }
    }

    /// 目录型勒索：把规则目录及其已存在子目录写入 extort_dirs（O(1) 父目录查找）。
    fn expand_extort_dir(&self, root: &str, index: u32, budget: &mut usize) {
        use std::os::linux::fs::MetadataExt;
        let md = match std::fs::metadata(root) {
            Ok(m) if m.is_dir() => m,
            _ => return,
        };
        let root_key = DirKey {
            dev: md.st_dev(),
            inode: md.st_ino(),
        };
        self.write_extort_dir_bpf(root_key, index);
        self.cache_dir_path(root_key.dev, root_key.inode, root);
        *budget = budget.saturating_sub(1);

        let mut stack: Vec<String> = vec![root.to_string()];
        while let Some(dir) = stack.pop() {
            if *budget == 0 {
                warn!(
                    "[EbpfBackend] 目录型勒索规则展开达到上限: root={}",
                    root
                );
                return;
            }
            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for entry in rd.flatten() {
                if *budget == 0 {
                    break;
                }
                let path = entry.path();
                let md = match std::fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if !md.file_type().is_dir() {
                    continue;
                }
                let key = DirKey {
                    dev: md.st_dev(),
                    inode: md.st_ino(),
                };
                self.write_extort_dir_bpf(key, index);
                *budget -= 1;
                if let Some(p) = path.to_str() {
                    self.cache_dir_path(key.dev, key.inode, p);
                    stack.push(p.to_string());
                }
            }
        }
    }

    /// 写入（覆盖）某祖先的规则覆盖位图；key 的清理跟踪由调用方按本次下发去重。
    fn write_extort_ancestor_bpf(&self, key: DirKey, covering: u32) {
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        let map = match bpf.map_mut("extort_dir_ancestors") {
            Some(m) => m,
            None => return,
        };
        let mut ancestors = match AyaHashMap::<_, DirKey, u32>::try_from(map) {
            Ok(m) => m,
            Err(e) => {
                warn!("[EbpfBackend] extort_dir_ancestors map 不可用: {}", e);
                return;
            }
        };
        if let Err(e) = ancestors.insert(key, covering, 0) {
            warn!("[EbpfBackend] extort_dir_ancestors insert failed: {}", e);
        }
    }

    /// 目录型勒索：把规则目录的祖先链写入 extort_dir_ancestors。
    /// 每个祖先的值是“覆盖它的规则位图”。同一祖先可能被多条规则覆盖，
    /// 严格模式要求进程对所有覆盖规则都受信任，所以不能见到已有值就提前停。
    /// masks 是本次下发的累积状态：按位 OR 合并，并用于清理去重。
    fn seed_extort_ancestors(
        &self,
        root: &str,
        index: u32,
        masks: &mut std::collections::HashMap<DirKey, u32>,
    ) {
        use std::os::linux::fs::MetadataExt;
        // 纯用户态上限，防止异常路径；正常业务层级远小于此。
        const MAX_DEPTH: usize = 32;
        let bit = 1u32 << index; // index < MAX_EXTORT_RULES(32)，调用方保证
        let mut cur = match std::path::Path::new(root).parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => return,
        };
        for _ in 0..MAX_DEPTH {
            if let Ok(md) = std::fs::metadata(&cur) {
                if md.is_dir() {
                    let key = DirKey {
                        dev: md.st_dev(),
                        inode: md.st_ino(),
                    };
                    let first = !masks.contains_key(&key);
                    let mask = masks.entry(key).or_insert(0);
                    *mask |= bit;
                    let merged = *mask;
                    self.write_extort_ancestor_bpf(key, merged);
                    if first {
                        self.active_extort_ancestor_keys.lock().unwrap().push(key);
                    }
                }
            }
            // 先取到 owned 父路径再赋值，避免在借用 cur 的同时改写 cur。
            let parent = match cur.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => break,
            };
            cur = parent;
        }
    }

    fn write_extort_trust_bpf(&self, key: ExtortProcKey, mask: u32) {
        let mut loader = match self.loader.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let bpf = match loader.file_bpf_mut() {
            Some(b) => b,
            None => return,
        };
        let map = match bpf.map_mut("extort_trusted") {
            Some(m) => m,
            None => return,
        };
        let mut trusted = match AyaHashMap::<_, ExtortProcKey, u32>::try_from(map) {
            Ok(m) => m,
            Err(e) => {
                warn!("[EbpfBackend] extort_trusted map 不可用: {}", e);
                return;
            }
        };
        // 同一 (dev,inode) 可能来自多个 trusted hash：合并 mask，避免后写覆盖前写。
        let existing = trusted.get(&key, 0).ok().unwrap_or(0);
        let merged = existing | mask;
        if trusted.insert(key, merged, 0).is_ok() {
            self.active_extort_trust.lock().unwrap().push(key);
            let dev = key.dev;
            let inode = key.inode;
            info!(
                "[EbpfBackend] 勒索信任进程: dev={} inode={} mask=0x{:x}",
                dev, inode, merged
            );
        }
    }

    /// 应用勒索策略：写全局后缀表 + 目录表，并把 TPNC 的 MD5 翻译成 (dev,inode) 写信任表。
    fn commit_extort_bpf(
        &self,
        rules: &[dpi_parser::ParsedExtortRule],
        dir_rules: &[dpi_parser::ParsedExtortDirRule],
        true_processes: &[dpi_parser::ParsedTrueProcess],
    ) {
        self.clear_extort_policy_bpf();

        if rules.is_empty() && dir_rules.is_empty() {
            info!("[EbpfBackend] 勒索防护: 无后缀/目录规则");
            return;
        }

        let mut rule_id_to_idx: std::collections::HashMap<u32, u32> =
            std::collections::HashMap::new();
        for (i, rule) in rules.iter().enumerate() {
            self.write_extort_suffix_bpf(i as u32, &rule.suffix);
            if let Some(rid) = rule.rule_id {
                rule_id_to_idx.insert(rid, i as u32);
            }
        }

        // 目录规则的位号接在后缀规则之后，整体不超过 32 位信任位图。
        let mut dir_budget = MAX_EXTORT_RULES as usize - rules.len().min(MAX_EXTORT_RULES as usize);
        let mut expand_budget = 900usize;
        let mut dir_written = 0usize;
        // 本次下发的祖先覆盖位图累积状态（按位 OR，并用于清理去重）。
        let mut ancestor_masks: std::collections::HashMap<DirKey, u32> =
            std::collections::HashMap::new();
        for (i, rule) in dir_rules.iter().enumerate() {
            if dir_budget == 0 {
                break;
            }
            let idx = rules.len() as u32 + i as u32;
            if idx >= MAX_EXTORT_RULES {
                break;
            }
            self.expand_extort_dir(&rule.path, idx, &mut expand_budget);
            self.seed_extort_ancestors(&rule.path, idx, &mut ancestor_masks);
            if let Some(rid) = rule.rule_id {
                rule_id_to_idx.insert(rid, idx);
            }
            dir_written += 1;
            dir_budget = dir_budget.saturating_sub(1);
        }

        // TPNC：hash → 允许的规则索引位图（仅 rule_type=99 为勒索信任进程）。
        let mut desired: std::collections::HashMap<String, u32> =
            std::collections::HashMap::new();
        for tp in true_processes {
            if tp.rule_type != 99 {
                continue;
            }
            if let Some(&idx) = rule_id_to_idx.get(&tp.rule_id) {
                *desired.entry(tp.hash.clone()).or_insert(0) |= 1u32 << idx;
            }
        }

        if desired.is_empty() {
            info!(
                "[EbpfBackend] 勒索防护: {} 条后缀规则, {} 条目录规则，无信任进程",
                rules.len(), dir_written
            );
            self.extort_trust_hashes.lock().unwrap().clear();
            return;
        }

        // 先尝试用现有 md5_map / 持久化缓存把 hash 翻译成 (dev,inode)。
        let mut pending: std::collections::HashMap<String, u32> =
            std::collections::HashMap::new();
        for (hash, mask) in &desired {
            let mut resolved = false;
            if let Some(entries) = self.md5_entries(hash) {
                for e in entries {
                    if !Self::md5_entry_valid(&e) {
                        continue;
                    }
                    self.write_extort_trust_bpf(
                        ExtortProcKey {
                            dev: e.dev as u32,
                            inode: e.inode,
                        },
                        *mask,
                    );
                    resolved = true;
                }
            }
            if !resolved {
                if let Some(e) = self.resolve_identity_from_cache(hash) {
                    self.write_extort_trust_bpf(
                        ExtortProcKey {
                            dev: e.dev as u32,
                            inode: e.inode,
                        },
                        *mask,
                    );
                    resolved = true;
                }
            }
            if !resolved {
                pending.insert(hash.clone(), *mask);
            }
        }

        let resolved_n = desired.len() - pending.len();
        info!(
            "[EbpfBackend] 勒索防护: {} 条后缀规则, {} 条目录规则, {} 个信任进程, 已解析 {} 个, 待发现 {} 个",
            rules.len(),
            dir_written,
            desired.len(),
            resolved_n,
            pending.len()
        );
        // 未解析的保留下来，进程后续被发现时在 record_process_identity 补写。
        *self.extort_trust_hashes.lock().unwrap() = pending;
    }

    /// Parse accumulated patterns+rules, match them, resolve directories,
    /// and write DirPolicy entries to the BPF map.
    fn commit_dpi_to_bpf(&self) -> Result<(), String> {
        let pat_text = self.dpi_pat_buffer.lock().unwrap().clone();
        let rule_text = self.dpi_rule_buffer.lock().unwrap().clone();
        if pat_text.is_empty() && rule_text.is_empty() {
            return Ok(());
        }

        let patterns = dpi_parser::parse_patterns(&pat_text);
        let rules = dpi_parser::parse_rules(&rule_text);
        info!(
            "[EbpfBackend] DPI commit: {} patterns, {} rules parsed",
            patterns.len(),
            rules.len()
        );

        let entries = dpi_parser::match_patterns_to_rules(&patterns, &rules);
        info!(
            "[EbpfBackend] DPI commit: {} dir_policy entries resolved",
            entries.len()
        );

        // dir_policies max_entries=1024，预留空间给递归展开，避免写满。
        let mut expand_budget = 900usize.saturating_sub(entries.len());
        let mut expanded = 0usize;
        let mut file_count = 0usize;
        // 本次下发的祖先聚合守卫累积状态（逐条策略合并，并用于清理去重）。
        let mut ancestor_guards: std::collections::HashMap<DirKey, AncestorGuard> =
            std::collections::HashMap::new();
        for entry in &entries {
            let is_file = std::fs::metadata(&entry.path)
                .map(|m| m.is_file())
                .unwrap_or(false);
            if is_file {
                // 具体文件：只对存在的文件按文件自身 inode 下发，不递归、不做后缀过滤。
                let mut fp = entry.policy;
                fp.recursive = 0;
                fp.filter_type = 0;
                fp.suffix_count = 0;
                self.write_file_policy_bpf(entry.key, fp);
                file_count += 1;
                // 缓存父目录，方便 delete/rename 事件补全路径。
                if let Some(parent) = std::path::Path::new(&entry.path).parent() {
                    if let Ok(md) = std::fs::metadata(parent) {
                        use std::os::linux::fs::MetadataExt;
                        if md.is_dir() {
                            if let Some(file_name) =
                                std::path::Path::new(&entry.path).file_name().and_then(|n| n.to_str())
                            {
                                match FileNameKey::new(md.st_dev(), md.st_ino(), file_name) {
                                    Some(name_key) => {
                                        self.write_file_name_policy_bpf(name_key, fp)
                                    }
                                    None => warn!(
                                        "[EbpfBackend] 文件名过长，跳过路径策略: {}",
                                        entry.path
                                    ),
                                }
                            }
                            self.cache_dir_path(
                                md.st_dev(),
                                md.st_ino(),
                                &parent.to_string_lossy(),
                            );
                        }
                    }
                }
                continue;
            }
            self.write_dir_policy_bpf(entry.key, entry.policy);
            self.seed_tamper_ancestors(&entry.path, entry.policy, &mut ancestor_guards);
            self.cache_dir_path(entry.key.dev, entry.key.inode, &entry.path);
            if entry.policy.recursive != 0 && !entry.path.is_empty() {
                let before = expand_budget;
                self.expand_recursive_dir_policy(&entry.path, entry.policy, &mut expand_budget);
                expanded += before - expand_budget;
            }
        }
        if file_count > 0 {
            info!("[EbpfBackend] DPI commit: {} 条具体文件策略", file_count);
        }
        if expanded > 0 {
            info!(
                "[EbpfBackend] DPI commit: 递归策略预展开 {} 个子目录",
                expanded
            );
        }
        self.update_file_name_policy_count();

        // 全局信任目录（type=0 / TDir_rule）：独立于 dir_policies 下发，
        // 命中时 BPF 侧直接放行，不产生文件/进程告警。
        let trusted_dirs = dpi_parser::parse_trusted_dirs(&patterns, &rules);
        let mut trusted_budget = 400usize;
        for entry in &trusted_dirs {
            self.write_trusted_dir_bpf(entry.key, entry.whole_dir);
            self.cache_dir_path(entry.key.dev, entry.key.inode, &entry.path);
            if entry.whole_dir != 0 {
                self.expand_trusted_dir_policy(&entry.path, entry.whole_dir, &mut trusted_budget);
            }
        }
        if !trusted_dirs.is_empty() {
            info!(
                "[EbpfBackend] DPI commit: {} 条全局信任目录（含 {} 个展开子目录）",
                trusted_dirs.len(),
                400usize.saturating_sub(trusted_budget)
            );
        }

        // 勒索防护：全局后缀规则 + TPNC 信任进程（与 dir_policies 独立）。
        let extort_rules = dpi_parser::parse_extort_rules(&patterns, &rules);
        let extort_dir_rules = dpi_parser::parse_extort_dir_rules(&patterns, &rules);
        let tp_text = self.dpi_tp_buffer.lock().unwrap().clone();
        let true_processes = dpi_parser::parse_true_processes(&tp_text);
        self.commit_extort_bpf(&extort_rules, &extort_dir_rules, &true_processes);
        self.commit_tamper_trust_bpf(&true_processes);

        Ok(())
    }

    /// 按 hash 删除 proc_rule（从 proc_rules map 中移除所有匹配 inode）
    fn remove_proc_rule_by_hash(&self, hash: &str) -> anyhow::Result<()> {
        let entries: Vec<(u64, u64)> = {
            let md5_map = self.md5_map.read().unwrap();
            md5_map
                .get(hash)
                .map(|es| es.iter().map(|e| (e.dev, e.inode)).collect())
                .unwrap_or_default()
        };
        {
            let mut loader = self.loader.lock().unwrap();
            let bpf = loader
                .proc_bpf_mut()
                .ok_or_else(|| anyhow::anyhow!("Proc agent not loaded"))?;
            let mut proc_rules: AyaHashMap<_, ProcKey, ProcRuleVal> =
                AyaHashMap::try_from(bpf.map_mut("proc_rules").unwrap())?;
            for (dev, inode) in &entries {
                let _ = proc_rules.remove(&ProcKey {
                    dev: *dev as u32,
                    inode: *inode,
                });
            }
        }
        let mut inodes: Vec<u64> = entries.iter().map(|(_, inode)| *inode).collect();
        // md5_map 可能没有该 hash（例如规则来自其它路径），再从 overlay 索引按 hash 兜底收集。
        {
            let idx = self.overlay_inode_index.read().unwrap();
            for (inode, list) in idx.iter() {
                if list.iter().any(|r| r.md5 == hash) && !inodes.contains(inode) {
                    inodes.push(*inode);
                }
            }
        }
        for inode in inodes {
            self.remove_proc_rule_ino_by_inode(inode);
        }
        Ok(())
    }

    /// 不明进程首次命中时，通过 (dev,inode) → MD5 → 全量黑白名单表查找，
    /// 若命中则即时补写 proc_rules 并同步 BPF。
    /// 查找优先级：pending_rules → process_cache (白名单→黑名单) → 真未知
    /// 返回 Some(action): 0=白名单, 1=黑名单（已同步 BPF，不应重复上报 autoupload）
    /// 返回 None: 真正的不明进程（需正常上报 + autoupload）
    fn try_resolve_pending_rule(&self, key: (u64, u64), hash: &str, path: &str) -> Option<u8> {
        // 1. 优先查 pending_rules（尚未 applied 的增量规则）
        let action = {
            let guard = match self.pending_rules.lock() {
                Ok(g) => g,
                Err(e) => {
                    log::error!(
                        "[EbpfBackend] ❌ pending_rules mutex poisoned! recovering... err={}",
                        e
                    );
                    e.into_inner()
                }
            };
            guard.get(hash).copied()
        };
        let (pending_len, cache_white_len, cache_black_len) = {
            let pr = match self.pending_rules.lock() {
                Ok(g) => g,
                Err(e) => {
                    log::error!(
                        "[EbpfBackend] ❌ pending_rules mutex poisoned (len) err={}",
                        e
                    );
                    e.into_inner()
                }
            };
            let pc = match self.process_cache.lock() {
                Ok(g) => g,
                Err(e) => {
                    log::error!(
                        "[EbpfBackend] ❌ process_cache mutex poisoned (len) err={}",
                        e
                    );
                    e.into_inner()
                }
            };
            (pr.len(), pc.0.len(), pc.1.len())
        };
        log::info!("[EbpfBackend] 🔎 try_resolve: hash={} path={} pending_hit={:?} pending_len={} cache_white_len={} cache_black_len={}",
            hash, path, action, pending_len, cache_white_len, cache_black_len);

        // 2. pending 中没有 → 查 process_cache 全量黑白名单
        let action = match action {
            Some(a) => Some(a),
            None => {
                let cache = match self.process_cache.lock() {
                    Ok(g) => g,
                    Err(e) => {
                        log::error!(
                            "[EbpfBackend] ❌ process_cache mutex poisoned! recovering... err={}",
                            e
                        );
                        e.into_inner()
                    }
                };
                if cache.0.iter().any(|h| h == hash) {
                    Some(0u8) // 白名单
                } else if cache.1.iter().any(|h| h == hash) {
                    Some(1u8) // 黑名单
                } else {
                    None // 真未知
                }
            }
        };

        // 3. 无论是否命中名单，都记录该进程身份（去重）。
        //    这样后续服务器下发规则、或重启后重建 md5_map 时，可把 hash 直接翻译成
        //    (dev,inode) 写入 BPF，而不必等第一次 exec 被拦后再补。
        let (dev, inode) = key;
        if !path.is_empty() {
            let clean_path = Self::clean_identity_path(path);
            // 容器逻辑路径宿主机不可 stat，mtime 记 0；宿主路径取真实 mtime。
            let mtime = if clean_path == path {
                Self::file_mtime_secs(&clean_path)
            } else {
                0
            };
            self.record_process_identity(dev, inode, hash, &clean_path, mtime);
        }

        let action = match action {
            Some(a) => a,
            None => return None, // 不在任何名单：真正的不明进程（身份已记录）
        };

        // 4. 命中黑白名单 → 把同 MD5 的所有已知 (dev,inode) 都补写入 BPF proc_rules
        //    不仅当前命中这对，md5_map 中同一 MD5 的其他 (dev,inode) 也必须覆盖，
        //    否则同一二进制在不同 mount ns / overlay 路径执行时仍会被当作未知进程。
        let mode = if self.proc_protect { 2u8 } else { 1u8 };
        if let Err(e) = self.add_proc_rule_by_inode(dev as u32, inode, action, mode) {
            log::warn!("[EbpfBackend] 补写 proc_rules 失败 (当前 key): {}", e);
        }
        // overlay 文件：同步写 inode-only allow（当前 inode 及同 md5 的其它 inode）
        if action == 0 {
            if let Some(rec) = self.overlay_index_lookup(inode) {
                if rec.md5 == hash {
                    let _ = self.add_proc_rule_ino_by_inode(
                        inode,
                        action,
                        mode,
                        rec.size,
                        rec.prefix_hash,
                    );
                }
            }
        }
        // 读取 md5_map 中该 MD5 的全部 (dev,inode)，批量补写 BPF proc_rules
        if let Some(entries) = self.md5_entries(hash) {
            let mut written = 0;
            for entry in entries {
                if entry.dev == dev && entry.inode == inode {
                    continue; // 当前 key 已写过，跳过
                }
                if !Self::md5_entry_valid(&entry) {
                    continue; // 过期映射，跳过
                }
                if let Err(err) =
                    self.add_proc_rule_by_inode(entry.dev as u32, entry.inode, action, mode)
                {
                    log::warn!(
                        "[EbpfBackend] 批量补写 proc_rules 失败: dev={} inode={} err={}",
                        entry.dev,
                        entry.inode,
                        err
                    );
                } else {
                    written += 1;
                }
            }
            if written > 0 {
                log::info!(
                    "[EbpfBackend] 🔎 同 MD5 批量补写 {} 条 proc_rules (hash={})",
                    written,
                    &hash[..8.min(hash.len())]
                );
            }
        }
        {
            let mut pr = match self.pending_rules.lock() {
                Ok(g) => g,
                Err(e) => {
                    log::error!(
                        "[EbpfBackend] ❌ pending_rules mutex poisoned (remove) err={}",
                        e
                    );
                    e.into_inner()
                }
            };
            pr.remove(hash);
        }
        {
            let mut ar = match self.applied_rules.lock() {
                Ok(g) => g,
                Err(e) => {
                    log::error!(
                        "[EbpfBackend] ❌ applied_rules mutex poisoned (insert) err={}",
                        e
                    );
                    e.into_inner()
                }
            };
            ar.insert(hash.to_string(), action);
        }

        let kind = if action == 0 {
            "白名单"
        } else {
            "黑名单"
        };
        log::info!("[EbpfBackend] ✅ 不明进程命中{}，即时补写 proc_rules: dev={} inode={} path={} action={}",
            kind, dev, inode, path, action);
        Some(action)
    }

    /// 将 pending_rules 中已有 md5_map 的条目重新下发，
    /// 同时扫描 applied_rules：若某 MD5 在 md5_map 中有新增 (dev,inode) 但尚未写入 BPF，也补写。
    fn replay_pending_rules(&self) {
        let mut pending = match self.pending_rules.lock() {
            Ok(g) => g,
            Err(e) => {
                log::error!("[EbpfBackend] ❌ pending_rules mutex poisoned (replay), recovering");
                e.into_inner()
            }
        };
        let md5_map = match self.md5_map.read() {
            Ok(g) => g,
            Err(e) => {
                log::error!("[EbpfBackend] ❌ md5_map mutex poisoned (replay), recovering");
                e.into_inner()
            }
        };
        let mode = if self.proc_protect { 2u8 } else { 1u8 };

        // 1. 处理 pending_rules（之前 md5_map 里没有的 MD5）
        let mut replayed = 0;
        let to_remove: Vec<String> = pending
            .iter()
            .filter_map(|(hash, action)| {
                if let Some(entries) = md5_map.get(hash.as_str()) {
                    let valid: Vec<&Md5Entry> = entries
                        .iter()
                        .filter(|e| Self::md5_entry_valid(e))
                        .collect();
                    if valid.is_empty() {
                        return None; // 仅有过期映射，继续等待扫描/反查
                    }
                    for e in valid {
                        let _ = self.add_proc_rule_by_inode(e.dev as u32, e.inode, *action, mode);
                        if *action == 0 {
                            if let Some(rec) = self.overlay_index_lookup(e.inode) {
                                if rec.md5 == *hash {
                                    let _ = self.add_proc_rule_ino_by_inode(
                                        e.inode,
                                        *action,
                                        mode,
                                        rec.size,
                                        rec.prefix_hash,
                                    );
                                }
                            }
                        }
                    }
                    replayed += 1;
                    Some(hash.clone())
                } else {
                    None
                }
            })
            .collect();
        for h in &to_remove {
            pending.remove(h);
        }

        // 2. 扫描 applied_rules：同一 MD5 新增的 (dev,inode) 也要补写 BPF
        //    场景：规则下发时 md5_map 只有部分映射，后续扫描/运行时发现同一二进制的新身份
        let mut patched = 0u32;
        {
            let applied = match self.applied_rules.lock() {
                Ok(g) => g,
                Err(e) => {
                    log::error!(
                        "[EbpfBackend] ❌ applied_rules mutex poisoned (replay), recovering"
                    );
                    e.into_inner()
                }
            };
            for (hash, &action) in applied.iter() {
                if let Some(entries) = md5_map.get(hash.as_str()) {
                    for e in entries {
                        if !Self::md5_entry_valid(e) {
                            continue;
                        }
                        if self
                            .add_proc_rule_by_inode(e.dev as u32, e.inode, action, mode)
                            .is_ok()
                        {
                            patched += 1;
                            if action == 0 {
                                if let Some(rec) = self.overlay_index_lookup(e.inode) {
                                    if rec.md5 == *hash {
                                        let _ = self.add_proc_rule_ino_by_inode(
                                            e.inode,
                                            action,
                                            mode,
                                            rec.size,
                                            rec.prefix_hash,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        drop(md5_map);

        if replayed > 0 || patched > 0 {
            info!("[EbpfBackend] replay_pending_rules: pending补写 {} 条 (剩余 {} 条), applied补写 {} 条",
                replayed, pending.len(), patched);
        }
        self.enable_proc_detection();
    }

    /// 启动时枚举所有运行中进程（含容器/其它 mount ns 进程），用 /proc/<pid>/exe
    /// 拿到每个进程可执行文件的 (dev,inode) 与内容 MD5，预填 inode_md5_map。
    /// 这样容器里已运行的二进制，后续 exec 时能直接命中缓存，不再依赖
    /// /proc/<pid>/root 的瞬时进程时序（瞬时进程秒退时可能读不到）。
    /// 只补空位，不覆盖扫描目录/DB 已填的宿主条目。
    pub fn scan_running_processes(&self) -> anyhow::Result<usize> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let mut recs: Vec<((u64, u64), InodeMd5Rec)> = Vec::new();
        for entry in std::fs::read_dir("/proc")?.flatten() {
            let pid: u32 = match entry.file_name().to_string_lossy().parse() {
                Ok(p) => p,
                Err(_) => continue,
            };
            // 进程全路径：readlink 只取路径字符串，不据此取 inode/dev。
            let exe_link = format!("/proc/{}/exe", pid);
            let full_path = match std::fs::read_link(&exe_link) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(_) => continue, // 内核线程/无权限/已退出
            };
            if !full_path.starts_with('/') {
                continue;
            }

            // 先按宿主路径 stat，再按进程命名空间 stat（/proc/<pid>/root/<full_path>）：
            // 二者 (dev,inode) 相同 → 宿主机；不同 → 容器/其它 ns（路径只是容器 root 的后缀）。
            let host_meta = std::fs::metadata(&full_path).ok();
            let ns_path = format!("/proc/{}/root{}", pid, full_path);
            let ns_meta = std::fs::metadata(&ns_path).ok();

            // 选定「真正的那份文件」的来源路径，并标记是否容器（容器条目 mtime=0，不参与失效校验）。
            // 存储路径统一为容器内逻辑路径（如 /bin/ls），不含 /proc/<pid>/root 前缀。
            let (src_path, is_container, store_path) = match (&host_meta, &ns_meta) {
                (Some(h), Some(n)) if (h.dev(), h.ino()) == (n.dev(), n.ino()) => {
                    (full_path.as_str(), false, full_path.clone())
                }
                (_, Some(_)) => {
                    // 容器进程：full_path 已是容器内逻辑路径（readlink 返回 ns 视角）
                    (ns_path.as_str(), true, full_path.clone())
                }
                (Some(_), None) => (full_path.as_str(), false, full_path.clone()),
                _ => continue,
            };

            // 在选定路径上 open 一次，fstat + read 用同一个 fd，避免 stat 与 read 之间竞态。
            let mut f = match std::fs::File::open(src_path) {
                Ok(f) => f,
                Err(_) => continue,
            };
            let meta = match f.metadata() {
                Ok(m) if m.is_file() => m,
                _ => continue,
            };
            let key = (meta.dev(), meta.ino());
            if self.inode_md5_map.read().unwrap().contains_key(&key) {
                continue; // 目录扫描已覆盖
            }
            let mut data = Vec::new();
            if f.read_to_end(&mut data).is_err() {
                continue;
            }
            let hash = hex::encode(md5::compute(&data).0);
            let mtime = if is_container {
                0
            } else {
                meta.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            };
            recs.push((
                key,
                InodeMd5Rec {
                    md5: hash,
                    mtime,
                    path: store_path,
                },
            ));
        }
        let mut added = 0usize;
        let mut trust_recs: Vec<(u64, u64, String)> = Vec::new();
        {
            let mut imap = self.inode_md5_map.write().unwrap();
            for (k, rec) in recs {
                if !imap.contains_key(&k) {
                    trust_recs.push((k.0, k.1, rec.md5.clone()));
                    imap.insert(k, rec);
                    added += 1;
                }
            }
        }
        for (dev, inode, hash) in trust_recs {
            self.apply_pending_trust(dev, inode, &hash);
        }
        info!(
            "[EbpfBackend] 枚举运行进程，预填 inode_md5_map {} 条",
            added
        );
        Ok(added)
    }

    pub fn scan_executables(&self, dirs: &[String], recursive: bool) -> anyhow::Result<usize> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // 先在本地累积，最后一次性批量入表：避免整个扫描期间持有写锁，
        // 阻塞进程事件路径上的 inode_md5_map 查表。
        let mut md5_entries: Vec<(String, Md5Entry)> = Vec::new();
        let mut inode_recs: Vec<((u64, u64), InodeMd5Rec)> = Vec::new();
        let mut overlay_index_recs: Vec<(u64, OverlayInodeRec)> = Vec::new();
        let mut path_cache_entries: Vec<(String, (String, u64))> = Vec::new();
        let mut count = 0usize;
        for dir in dirs {
            let walker = if recursive {
                walkdir::WalkDir::new(dir)
            } else {
                walkdir::WalkDir::new(dir).max_depth(1)
            };
            for entry in walker.into_iter().filter_map(|e| e.ok()) {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let path_str = path.to_string_lossy().to_string();
                let data = match std::fs::read(path) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                let meta = match std::fs::metadata(path) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                // 只保留真正可执行的文件：x 权限 + (ELF 或 shebang 脚本)
                if !common::exec_scan::is_executable_payload(&data, meta.permissions().mode()) {
                    continue;
                }
                let hash = hex::encode(md5::compute(&data).0);
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d: std::time::Duration| d.as_secs())
                    .unwrap_or(0);
                let key = (meta.dev(), meta.ino());
                path_cache_entries.push((path_str.clone(), (hash.clone(), mtime)));
                md5_entries.push((
                    hash.clone(),
                    Md5Entry {
                        inode: key.1,
                        dev: key.0,
                        path: path_str.clone(),
                        mtime,
                    },
                ));
                // 宿主机可执行文件也纳入 overlay inode 索引：
                // runc 1.2.x 的 runc-dmz 会把宿主机二进制通过 overlayfs 重新 exec，
                // 此时事件 dev 变成 overlay 匿名设备号，只有底层 inode 保持不变。
                overlay_index_recs.push((
                    key.1,
                    OverlayInodeRec {
                        md5: hash.clone(),
                        path: path_str.clone(),
                        underlying_dev: key.0,
                        size: data.len() as u64,
                        prefix_hash: types::prefix_hash16(&data),
                        is_container: false,
                    },
                ));
                inode_recs.push((
                    key,
                    InodeMd5Rec {
                        md5: hash,
                        mtime,
                        path: path_str,
                    },
                ));
                count += 1;
            }
        }
        // 批量入表（短临界区）
        {
            let mut map = self.md5_map.write().unwrap();
            for (hash, entry) in &md5_entries {
                map.entry(hash.clone())
                    .or_insert_with(Vec::new)
                    .push(entry.clone());
            }
            let mut imap = self.inode_md5_map.write().unwrap();
            let mut trust_recs: Vec<(u64, u64, String)> = Vec::new();
            for (key, rec) in inode_recs {
                trust_recs.push((key.0, key.1, rec.md5.clone()));
                imap.insert(key, rec);
            }
            let mut path_cache = self.path_hash_cache.write().unwrap();
            for (p, v) in path_cache_entries {
                path_cache.insert(p, v);
            }
            drop(path_cache);
            drop(imap);
            for (dev, inode, hash) in trust_recs {
                self.apply_pending_trust(dev, inode, &hash);
            }
        }
        for (inode, rec) in overlay_index_recs {
            self.overlay_index_insert(inode, rec);
        }
        info!(
            "[EbpfBackend] Scanned {} executables, {} unique MD5s, {} unique inodes",
            count,
            self.md5_map.read().unwrap().len(),
            self.inode_md5_map.read().unwrap().len()
        );
        self.replay_pending_rules();
        Ok(count)
    }

    /// 启动时从 DB 加载历史「非扫描目录」可执行文件，重建 md5_map。
    /// 对每条 hash→path 重新 stat 得到当前 (dev,inode)，并重新校验文件 MD5 仍等于 hash，
    /// 避免文件被升级替换后沿用旧 hash 误放行。加载完调用 replay_pending_rules 补写待下发规则。
    pub fn load_md5_inode_cache(&self) -> anyhow::Result<usize> {
        let entries = local_store::md5_inode_cache::load_if_enabled();
        if entries.is_empty() {
            return Ok(0);
        }

        let mut map = self.md5_map.write().unwrap();
        let mut path_cache = self.path_hash_cache.write().unwrap();
        let mut overlay_index_recs: Vec<(u64, OverlayInodeRec)> = Vec::new();
        let mut count = 0usize;
        for (hash, path) in entries {
            if !path.starts_with('/') {
                continue; // 相对路径无法可靠重建，跳过
            }
            let Ok(data) = std::fs::read(&path) else {
                continue;
            };
            if data.len() < 4 || &data[..4] != b"\x7fELF" {
                continue; // 非 ELF，跳过
            }
            let actual = hex::encode(md5::compute(&data).0);
            if actual != hash {
                continue; // 文件内容已变化，跳过避免误放行
            }
            use std::os::unix::fs::MetadataExt;
            let Ok(md) = std::fs::metadata(&path) else {
                continue;
            };
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d: std::time::Duration| d.as_secs())
                .unwrap_or(0);
            path_cache.insert(path.clone(), (hash.clone(), mtime));
            map.entry(hash.clone())
                .or_insert_with(Vec::new)
                .push(Md5Entry {
                    inode: md.ino(),
                    dev: md.dev(),
                    path: path.clone(),
                    mtime,
                });
            overlay_index_recs.push((
                md.ino(),
                OverlayInodeRec {
                    md5: hash.clone(),
                    path: path.clone(),
                    underlying_dev: md.dev(),
                    size: data.len() as u64,
                    prefix_hash: types::prefix_hash16(&data),
                    is_container: false,
                },
            ));
            self.inode_md5_map.write().unwrap().insert(
                (md.dev(), md.ino()),
                InodeMd5Rec {
                    md5: hash,
                    mtime,
                    path,
                },
            );
            count += 1;
        }
        drop(map); // 释放写锁，让 replay_pending_rules 可以获取读锁
        drop(path_cache);
        for (inode, rec) in overlay_index_recs {
            self.overlay_index_insert(inode, rec);
        }

        if count > 0 {
            info!(
                "[EbpfBackend] 从 DB 加载 {} 条非扫描目录可执行文件到 md5_map",
                count
            );
            self.replay_pending_rules();
        }
        Ok(count)
    }

    /// 容器进程按需补扫：300 秒内不重复扫描，防止高频触发。
    /// 扫描结果回写 md5_map/inode_md5_map，后续同容器进程 exec 直接命中缓存。
    pub fn maybe_rescan_container_overlays(&self) {
        use std::sync::atomic::Ordering;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let last = self.last_overlay_rescan.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 300 {
            return; // 5 分钟内已扫过，跳过
        }
        self.last_overlay_rescan.store(now, Ordering::Relaxed);
        match self.scan_container_overlays() {
            Ok(0) => {}
            Ok(n) => info!("[EbpfBackend] 按需补扫容器 overlay: {} 个文件", n),
            Err(e) => warn!("[EbpfBackend] 按需补扫容器 overlay 失败: {}", e),
        }
    }

    /// 判断路径是否为挂载点（与父目录 dev 不同）。
    /// 用于区分 containerd snapshot 的 fs：active=mount，committed=普通层目录。
    fn path_is_mountpoint(path: &str) -> bool {
        use std::os::unix::fs::MetadataExt;
        let p = std::path::Path::new(path);
        let Ok(meta) = std::fs::metadata(p) else {
            return false;
        };
        let Some(parent) = p.parent() else {
            return false;
        };
        let Ok(pmeta) = std::fs::metadata(parent) else {
            return false;
        };
        meta.dev() != pmeta.dev()
    }

    /// 枚举 Docker/Podman/containerd 的容器层目录：
    /// - diff/fs：底层（停止/创建态也可读），用于 inode 索引
    /// - merged：运行中 overlay 挂载点，用于记录 (overlay_dev, inode)
    /// 返回 (路径, root_fd, 是否为 overlay 挂载点)。
    fn read_json_string_field(path: &str, key: &str) -> Option<String> {
        let s = std::fs::read_to_string(path).ok()?;
        let pat = format!("\"{}\"", key);
        let idx = s.find(&pat)?;
        let rest = &s[idx + pat.len()..];
        let rest = rest.trim_start().strip_prefix(':')?.trim_start();
        let rest = rest.strip_prefix('"')?;
        Some(rest.split('"').next()?.to_string())
    }

    fn read_toml_string_field(path: &str, key: &str) -> Option<String> {
        let s = std::fs::read_to_string(path).ok()?;
        for line in s.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let Some(rest) = line.strip_prefix(key) else {
                continue;
            };
            let rest = rest.trim_start();
            let Some(rest) = rest.strip_prefix('=') else {
                continue;
            };
            let rest = rest.trim_start();
            let Some(quote) = rest.chars().next() else {
                continue;
            };
            if quote != '"' && quote != '\'' {
                continue;
            }
            let rest = &rest[quote.len_utf8()..];
            return rest.split(quote).next().map(|v| v.to_string());
        }
        None
    }

    fn push_containerd_roots(roots: &mut Vec<String>, base: &str) {
        roots.push(format!(
            "{}/io.containerd.snapshot.v1.overlayfs/snapshots",
            base
        ));
        if let Ok(entries) = std::fs::read_dir(base) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.contains("snapshot") && name.ends_with("overlayfs") {
                    roots.push(
                        entry
                            .path()
                            .join("snapshots")
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
    }

    /// 收集 rootless 容器运行时（podman/containerd，uid!=0）的 storage 根目录。
    /// 这类容器的 layer 位于用户 home（~/.local/share/containers/storage/overlay）
    /// 或 /run/user/<uid>/containers/storage/overlay，而 /var/lib/... 只覆盖 rootful。
    /// 漏扫这些路径会导致 rootless 容器的 overlay inode 永远进不了索引，
    /// 保护模式下其 entrypoint 被当未知进程拦死。
    fn push_rootless_container_roots(roots: &mut Vec<String>) {
        let mut homes: Vec<String> = vec!["/root".into()];
        if let Ok(entries) = std::fs::read_dir("/home") {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    homes.push(p.to_string_lossy().into_owned());
                }
            }
        }
        for home in homes {
            roots.push(format!("{}/.local/share/containers/storage/overlay", home));
        }
        if let Ok(entries) = std::fs::read_dir("/run/user") {
            for entry in entries.flatten() {
                roots.push(format!(
                    "{}/containers/storage/overlay",
                    entry.path().to_string_lossy()
                ));
            }
        }
    }

    /// 收集常见容器运行时的层/rootfs 根目录，兼容自定义 data-root/graphroot。
    fn container_scan_roots() -> Vec<String> {
        let mut roots: Vec<String> = vec![
            "/var/lib/docker/overlay2".into(),
            "/var/lib/containers/storage/overlay".into(),
            "/var/lib/containerd/io.containerd.snapshot.v1.overlayfs/snapshots".into(),
            "/var/lib/rancher/k3s/agent/containerd/io.containerd.snapshot.v1.overlayfs/snapshots".into(),
            "/var/lib/rancher/rke2/agent/containerd/io.containerd.snapshot.v1.overlayfs/snapshots".into(),
            "/var/snap/microk8s/common/var/lib/containerd/io.containerd.snapshot.v1.overlayfs/snapshots".into(),
        ];
        Self::push_rootless_container_roots(&mut roots);
        if let Some(dr) = Self::read_json_string_field("/etc/docker/daemon.json", "data-root") {
            roots.push(format!("{}/overlay2", dr));
        }
        let containerd_cfg = [
            "/etc/containerd/config.toml",
            "/var/lib/rancher/k3s/agent/etc/containerd/config.toml",
            "/var/lib/rancher/rke2/agent/etc/containerd/config.toml",
        ];
        for cfg in containerd_cfg {
            if let Some(base) = Self::read_toml_string_field(cfg, "root") {
                Self::push_containerd_roots(&mut roots, &base);
            }
        }
        if let Some(gr) = Self::read_toml_string_field("/etc/containers/storage.conf", "graphroot")
        {
            roots.push(format!("{}/overlay", gr));
        }
        roots.sort();
        roots.dedup();
        roots
    }

    fn discover_container_scan_dirs() -> Vec<(String, Arc<std::os::fd::OwnedFd>, bool)> {
        let mut candidates: Vec<(String, bool)> = Vec::new();
        for root in Self::container_scan_roots() {
            let Ok(entries) = std::fs::read_dir(&root) else {
                continue;
            };
            for entry in entries.flatten() {
                for name in ["diff", "merged", "fs"] {
                    let p = entry.path().join(name);
                    if !p.is_dir() {
                        continue;
                    }
                    let s = p.to_string_lossy().into_owned();
                    // diff 恒为底层；merged 恒为运行中 overlay 挂载；
                    // fs 需区分 containerd committed（层）与 active（挂载）。
                    let is_mount = match name {
                        "merged" => true,
                        "diff" => false,
                        _ => Self::path_is_mountpoint(&s),
                    };
                    candidates.push((s, is_mount));
                }
            }
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        candidates.dedup_by(|a, b| a.0 == b.0);
        let mut out = Vec::new();
        for (s, is_ov) in candidates {
            if let Some(fd) = container_watch::open_dir_fd(&s) {
                out.push((s, fd, is_ov));
            }
        }
        out
    }

    /// 扫描容器 overlay 层/rootfs 中的可执行文件，计算 MD5 填充：
    /// - md5_map / inode_md5_map：常规 (dev,inode) 索引（运行中 merged 用 overlay dev）
    /// - overlay_inode_index：底层 inode 索引（diff/fs，跨挂载稳定，供 proc_rules_ino）
    /// 停止/创建态容器也能通过 diff/fs 扫描到，不依赖 merged 挂载。
    fn scan_container_overlays_impl(&self, include_mounts: bool) -> anyhow::Result<usize> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let scan_dirs: Vec<(String, Arc<std::os::fd::OwnedFd>, bool)> =
            Self::discover_container_scan_dirs()
                .into_iter()
                .filter(|(_, _, is_ov)| include_mounts || !*is_ov)
                .collect();
        if scan_dirs.is_empty() {
            log::debug!("[EbpfBackend] 未发现容器 overlay 目录，跳过容器扫描");
            return Ok(0);
        }
        log::debug!(
            "[EbpfBackend] 发现 {} 个容器 rootfs/层目录，开始扫描",
            scan_dirs.len()
        );
        for (i, (d, _, is_ov)) in scan_dirs.iter().enumerate() {
            log::debug!(
                "[EbpfBackend]   容器[{}]: {} (overlay_mount={})",
                i,
                d,
                is_ov
            );
        }

        let std_subdirs: &[&str] = &[
            "bin",
            "sbin",
            "usr/bin",
            "usr/sbin",
            "usr/local/bin",
            "usr/local/sbin",
        ];

        let mut md5_entries: Vec<(String, Md5Entry)> = Vec::new();
        let mut inode_recs: Vec<((u64, u64), InodeMd5Rec)> = Vec::new();
        let mut overlay_index_recs: Vec<(u64, OverlayInodeRec)> = Vec::new();
        let mut path_cache_entries: Vec<(String, (String, u64))> = Vec::new();
        let mut count = 0usize;
        let mut host_dup_count = 0usize;
        let mut scanned_layer_cache: Vec<(String, i64)> = Vec::new();

        for (root_dir, root_fd, is_overlay_mount) in &scan_dirs {
            // 底层层目录增量：目录 mtime 未变则跳过（merged 运行期会变化，不做缓存）
            let dir_mtime = if *is_overlay_mount {
                0
            } else {
                std::fs::metadata(root_dir)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0)
            };
            if !*is_overlay_mount && dir_mtime != 0 {
                let cache = self.layer_scan_cache.lock().unwrap();
                if cache.get(root_dir) == Some(&dir_mtime) {
                    continue;
                }
            }

            for subdir in std_subdirs {
                let scan_dir = format!("{}/{}", root_dir, subdir);
                match std::fs::symlink_metadata(&scan_dir) {
                    Ok(m) if m.is_dir() => {}
                    _ => continue,
                }
                let walker = walkdir::WalkDir::new(&scan_dir)
                    .follow_links(false)
                    .max_depth(3);
                for entry in walker.into_iter().filter_map(|e| e.ok()) {
                    let ft = entry.file_type();
                    if !(ft.is_file() || ft.is_symlink()) {
                        continue;
                    }
                    let full_path_str = entry.path().to_string_lossy().to_string();
                    let rel = full_path_str
                        .strip_prefix(root_dir.as_str())
                        .unwrap_or(&full_path_str)
                        .trim_start_matches('/');

                    let Some(fd) = container_watch::open_file_in_root(root_fd.as_raw_fd(), rel)
                    else {
                        continue;
                    };
                    let mut file = std::fs::File::from(fd);
                    let Ok(meta) = file.metadata() else {
                        continue;
                    };
                    if !meta.is_file() {
                        continue;
                    }
                    // 先按权限位过滤，避免读取大量非可执行文件的完整内容。
                    let mode = meta.permissions().mode();
                    if mode & 0o111 == 0 || meta.len() > 1024 * 1024 * 1024 {
                        continue;
                    }
                    let mut data = Vec::new();
                    {
                        use std::io::Read as _;
                        if file.read_to_end(&mut data).is_err() {
                            continue;
                        }
                    }
                    if !common::exec_scan::is_executable_payload(&data, mode) {
                        continue;
                    }

                    let hash = hex::encode(md5::compute(&data).0);
                    let key = (meta.dev(), meta.ino());
                    let container_path = format!("/{}", rel);
                    let size = meta.len();
                    let prefix_hash = types::prefix_hash16(&data);

                    let is_host_dup = {
                        let md5_map = self.md5_map.read().unwrap();
                        md5_map.contains_key(&hash)
                    };
                    if is_host_dup {
                        host_dup_count += 1;
                    }

                    let mtime = 0;
                    md5_entries.push((
                        hash.clone(),
                        Md5Entry {
                            inode: key.1,
                            dev: key.0,
                            path: container_path.clone(),
                            mtime,
                        },
                    ));
                    inode_recs.push((
                        key,
                        InodeMd5Rec {
                            md5: hash.clone(),
                            mtime,
                            path: container_path.clone(),
                        },
                    ));
                    if !*is_overlay_mount {
                        overlay_index_recs.push((
                            key.1,
                            OverlayInodeRec {
                                md5: hash.clone(),
                                path: container_path,
                                underlying_dev: key.0,
                                size,
                                prefix_hash,
                                is_container: true,
                            },
                        ));
                    }
                    path_cache_entries.push((full_path_str, (hash, mtime)));
                    count += 1;
                }
            }
            if !*is_overlay_mount && dir_mtime != 0 {
                scanned_layer_cache.push((root_dir.clone(), dir_mtime));
            }
        }

        {
            let mut map = self.md5_map.write().unwrap();
            for (hash, entry) in &md5_entries {
                let list = map.entry(hash.clone()).or_insert_with(Vec::new);
                if !list
                    .iter()
                    .any(|e| e.dev == entry.dev && e.inode == entry.inode)
                {
                    list.push(entry.clone());
                }
            }
            let mut imap = self.inode_md5_map.write().unwrap();
            for (key, rec) in inode_recs {
                imap.insert(key, rec);
            }
            let mut path_cache = self.path_hash_cache.write().unwrap();
            for (p, v) in path_cache_entries {
                path_cache.insert(p, v);
            }
        }
        for (inode, rec) in overlay_index_recs {
            self.overlay_index_insert(inode, rec);
        }
        {
            let mut cache = self.layer_scan_cache.lock().unwrap();
            for (dir, mtime) in scanned_layer_cache {
                cache.insert(dir, mtime);
            }
        }

        if count > 0 {
            info!("[EbpfBackend] 容器 overlay 扫描完成: {} 个文件, {} 个 unique MD5, {} 个与宿主机重复",
                count, self.md5_map.read().unwrap().len(), host_dup_count);
            self.replay_pending_rules();
        }
        Ok(count)
    }

    /// 扫描容器层 + 运行中 merged（完整扫描）
    pub fn scan_container_overlays(&self) -> anyhow::Result<usize> {
        self.scan_container_overlays_impl(true)
    }

    /// 仅扫描底层 diff/fs（不读运行中 merged），供周期增量扫描使用，避免反复读 merged。
    pub fn scan_container_overlays_layers_only(&self) -> anyhow::Result<usize> {
        self.scan_container_overlays_impl(false)
    }

    /// 由进程 MD5 反查其可执行文件全路径（对齐驱动 proc_dir），查不到返回 None。
    fn proc_path_from_md5(&self, md5: Option<&str>) -> Option<String> {
        let entries = self.md5_entries(md5?)?;
        entries
            .iter()
            .find(|e| Self::md5_entry_valid(e))
            .map(|e| e.path.clone())
    }

    /// 自保防杀告警：外部进程试图 kill 受保护进程。
    /// n_type=4710（TypeSelfProtectProcessKill），与驱动模式一致。
    /// BPF 事件里 dev=信号编号、inode=目标 tgid、path=目标进程 comm、comm/pid/uid=发起方。
    fn report_self_protect_kill_event(
        &self,
        target: &str,
        comm: &str,
        pid: u32,
        uid: u32,
        sig: u64,
        target_tgid: u64,
        proc_md5: Option<&str>,
    ) {
        let proc_dir = self.proc_path_from_md5(proc_md5);
        let log = reporter::AuditLogInfo {
            file_path: Some(target.to_string()),
            md5: proc_md5.map(|s| s.to_string()),
            n_type: 4710,
            n_level: 3,
            n_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            rename_dir: None,
            notice_remark: Some(format!(
                "自保防杀: pid={} uid={} comm={} 尝试杀死受保护进程 {} (tgid={}, signal={})",
                pid, uid, comm, target, target_tgid, sig
            )),
            exception_process: proc_dir.or_else(|| Some(comm.to_string())),
            peripheral_name: None,
            peripheral_remark: None,
            peripheral_eid: None,
            p_param: Some(target.to_string()),
        };
        log::warn!(
            "[EbpfBackend] 🛡️ 自保防杀告警: target={} tgid={} signal={} pid={} comm={} proc_md5={:?} proc_dir={:?} n_type=4710",
            target, target_tgid, sig, pid, comm, proc_md5, log.exception_process
        );
        reporter::broadcast_audit_log(&log);
        reporter::send_to_http_upload(&log);
    }

    /// 自保告警类型：与驱动模式 TypeSelfProtect* 保持一致，不能复用防篡改目录的 210x。
    /// 4700=新建文件, 4701=删除文件, 4702=修改文件, 4703=重命名文件, 4704=移动文件。
    fn self_protect_alert_type(op: u8) -> u16 {
        if op & OP_CREATE != 0 {
            4700
        } else if op & OP_DELETE != 0 {
            4701
        } else if op & OP_RENAME != 0 {
            4703
        } else if op & OP_MODIFY != 0 || op & OP_WRITE != 0 {
            4702
        } else {
            4702 // 读类操作不单独告警，按修改处理
        }
    }

    /// 上报自保目录保护告警（/opt/osec 等自保目录被操作）。
    /// 自保事件仅在自保开关开启且命中保护目录时产生，固定 n_level=3（保护）。
    /// 复用现有 AuditLogInfo 上报链路（broadcast + HTTP /v1/alertupload）。
    /// md5 传进程 MD5（对齐驱动 proc_hash），不是被操作文件的 MD5。
    fn report_self_protect_event(
        &self,
        path: &str,
        comm: &str,
        pid: u32,
        uid: u32,
        op_type: u8,
        proc_md5: Option<&str>,
    ) {
        let n_type = Self::self_protect_alert_type(op_type);
        let proc_dir = self.proc_path_from_md5(proc_md5);
        let log = reporter::AuditLogInfo {
            file_path: Some(path.to_string()),
            md5: proc_md5.map(|s| s.to_string()),
            n_type,
            n_level: 3,
            n_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            rename_dir: None,
            notice_remark: Some(format!(
                "自保保护: pid={} uid={} op=0x{:02X}",
                pid, uid, op_type
            )),
            exception_process: proc_dir.or_else(|| Some(comm.to_string())),
            peripheral_name: None,
            peripheral_remark: None,
            peripheral_eid: None,
            p_param: Some(path.to_string()),
        };
        log::warn!(
            "[EbpfBackend] 🛡️ 自保目录命中: path={} comm={} pid={} op_type=0x{:02X} proc_md5={:?} proc_dir={:?} n_type={}",
            path, comm, pid, op_type, proc_md5, log.exception_process, n_type
        );
        reporter::broadcast_audit_log(&log);
        reporter::send_to_http_upload(&log);
    }

    /// 自保专用目录保护（与 DPI dir_policies 完全独立）。
    fn write_self_protect_dirs(&self, enabled: bool) -> Result<(), String> {
        let mut loader = self.loader.lock().map_err(|e| e.to_string())?;
        let bpf = loader
            .file_bpf_mut()
            .ok_or_else(|| "file_agent not loaded".to_string())?;
        let map_data = bpf
            .map_mut("self_protect_dirs")
            .ok_or_else(|| "self_protect_dirs map unavailable".to_string())?;
        let mut map = AyaHashMap::<_, DirKey, SelfProtectRule>::try_from(map_data)
            .map_err(|e| e.to_string())?;

        for (path, whole_dir, prefixes) in SELF_PROTECT_DIRS {
            let key = match dpi_parser::resolve_dir_to_key(path) {
                Some(k) => k,
                None => {
                    warn!("[EbpfBackend] 自保目录不存在，跳过: {}", path);
                    continue;
                }
            };
            if enabled {
                let rule = if *whole_dir {
                    SelfProtectRule::whole_dir()
                } else {
                    SelfProtectRule::with_prefixes(prefixes)
                };
                map.insert(key, rule, 0).map_err(|e| e.to_string())?;
                info!(
                    "[EbpfBackend] 🛡️ 自保目录保护: {} dev={} inode={} whole_dir={}",
                    path, key.dev, key.inode, whole_dir
                );
            } else {
                let _ = map.remove(&key);
                info!("[EbpfBackend] 自保目录保护移除: {}", path);
            }
        }
        Ok(())
    }
}

// ── SecurityBackend impl ──

impl SecurityBackend for EbpfBackend {
    fn is_active(&self) -> bool {
        self.file_loaded || self.proc_loaded || self.net_loaded
    }
    fn name(&self) -> &str {
        "ebpf"
    }

    // 进程
    fn add_md5_rules(&self, data: &str) -> Result<(), String> {
        // data 格式: "{hash}=0\n" (白) / "{hash}=1\n" (黑) / "del 0 {hash}\n" (删白) / "del 1 {hash}\n" (删黑)
        // eBPF 模式下，path 字段实际存的是 MD5 hash，需要查 md5_map 转换为 inode 后写入 BPF map
        // 注意：批处理可能混合「新增 + 删除 + 黑↔白互转」，必须逐行解析 action，不能按整批判断黑白。
        // mode: 1=监控(MONITOR) 2=保护(PROTECT)，由 PROC_PROTECT/FILE_PROTECT 控制
        let mode = if self.proc_protect { 2u8 } else { 1u8 };
        let mut applied = 0;
        let mut pending = 0;

        for raw in data.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }

            // 删除: "del 0 {hash}" / "del 1 {hash}"
            if let Some(stripped) = line.strip_prefix("del ") {
                let mut parts = stripped.split_whitespace();
                let which = parts.next(); // "0"=白, "1"=黑
                let Some(h) = parts.next() else {
                    continue;
                };
                let _ = self.remove_proc_rule_by_hash(h);
                self.pending_rules.lock().unwrap().remove(h);
                self.applied_rules.lock().unwrap().remove(h);
                let mut cache = self.process_cache.lock().unwrap();
                if which == Some("0") {
                    cache.0.retain(|x| x != h);
                } else {
                    cache.1.retain(|x| x != h);
                }
                continue;
            }

            // 新增/覆盖: "{hash}=0" (白) / "{hash}=1" (黑)
            let Some(idx) = line.find('=') else {
                continue;
            };
            let hash = &line[..idx];
            let action = if line[idx + 1..].starts_with('0') {
                0u8
            } else {
                1u8
            };

            // 1) md5_map 已有映射：直接翻译为 (dev,inode) 写 BPF。
            // 2) md5_map 没有：先用持久化的 hash→path 反查文件，校验 MD5 后补全身份再写 BPF，
            //    避免规则已下发却因未扫描而进 pending、等首次 exec 被拦后才补。
            // 3) 仍无法解析：暂存 pending_rules，等扫描/replay 补写。
            let mut entries = self.md5_entries(hash).unwrap_or_default();
            // 过滤过期映射（inode 复用/文件替换）。
            entries.retain(Self::md5_entry_valid);
            if entries.is_empty() {
                if let Some(entry) = self.resolve_identity_from_cache(hash) {
                    log::info!(
                        "[EbpfBackend] 🎯 规则下发前反查命中: hash={} dev={} inode={} path={}",
                        &hash[..8.min(hash.len())],
                        entry.dev,
                        entry.inode,
                        entry.path
                    );
                    entries.push(entry);
                }
            }

            if !entries.is_empty() {
                let mut ino_written = 0;
                for e in &entries {
                    let _ = self.add_proc_rule_by_inode(e.dev as u32, e.inode, action, mode);
                    // overlay 文件额外写 inode-only 规则（仅 allow，跨挂载稳定）。
                    if action == 0 {
                        if let Some(rec) = self.overlay_index_lookup(e.inode) {
                            if rec.md5 == hash
                                && self
                                    .add_proc_rule_ino_by_inode(
                                        e.inode,
                                        action,
                                        mode,
                                        rec.size,
                                        rec.prefix_hash,
                                    )
                                    .is_ok()
                            {
                                ino_written += 1;
                            }
                        }
                    }
                }
                if ino_written > 0 {
                    log::info!(
                        "[EbpfBackend] 🎯 hash={} 同步写入 {} 条 overlay ino allow",
                        &hash[..8.min(hash.len())],
                        ino_written
                    );
                }
                self.applied_rules
                    .lock()
                    .unwrap()
                    .insert(hash.to_string(), action);
                applied += 1;
            } else {
                self.pending_rules
                    .lock()
                    .unwrap()
                    .insert(hash.to_string(), action);
                pending += 1;
            }

            // 同步 process_cache（追加，不整体覆盖；同一 hash 不重复入列）
            let mut cache = self.process_cache.lock().unwrap();
            let list = if action == 0 {
                &mut cache.0
            } else {
                &mut cache.1
            };
            if !list.iter().any(|x| x == hash) {
                list.push(hash.to_string());
            }
            drop(cache);
        }

        log::info!(
            "[EbpfBackend] add_md5_rules: 已下发 {} 条, 待扫描/反查未命中 {} 条",
            applied,
            pending
        );
        // 有规则真正写入 proc_rules（在线 push 且 md5_map 已就绪）→ 首次加载完成，开启进程检测
        if applied > 0 {
            self.enable_proc_detection();
        }
        Ok(())
    }

    fn notify_process_update(&self) -> Result<(), String> {
        // 进程策略「加载/应用」完成信号：此刻若没有任何待补写规则（pending_rules 空），
        // 说明要么是空策略、要么规则已直接写入 proc_rules（在线且 md5_map 就绪），
        // 可立即开启进程检测。非空离线策略此时 pending 非空，等扫描后 replay_pending_rules 再开。
        let pending_empty = self.pending_rules.lock().unwrap().is_empty();
        if pending_empty {
            self.enable_proc_detection();
        }
        Ok(())
    }

    fn get_process_whitelist(&self) -> Vec<String> {
        self.process_cache.lock().unwrap().0.clone()
    }
    fn get_process_blacklist(&self) -> Vec<String> {
        self.process_cache.lock().unwrap().1.clone()
    }

    fn query_process_rule(
        &self,
        path: &str,
        dev: u64,
        inode: u64,
    ) -> Result<common::backend::ProcRuleQueryResult, String> {
        let mut result = common::backend::ProcRuleQueryResult {
            action: -1,
            ..Default::default()
        };

        // 1. 确定 (dev, inode)：显式 dev/inode 优先，否则从 path 解析（相对路径先 canonicalize）
        let key = if dev != 0 || inode != 0 {
            ProcKey {
                dev: dev as u32,
                inode,
            }
        } else {
            let resolved = std::fs::canonicalize(path)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| path.to_string());
            result.resolved_path = resolved.clone();
            match stat_path_to_proc_key(&resolved) {
                Some(k) => k,
                None => {
                    result.message = format!("无法 stat 路径（不存在或非普通文件）: {}", resolved);
                    return Ok(result);
                }
            }
        };
        if result.resolved_path.is_empty() {
            result.resolved_path = path.to_string();
        }
        result.dev = key.dev as u64;
        result.inode = key.inode;

        // 2. 查 proc_rules map（key=(dev,inode)，value.action: 0=allow/白, 1=deny/黑）
        let mut loader = self.loader.lock().map_err(|e| e.to_string())?;
        let bpf = loader
            .proc_bpf_mut()
            .ok_or_else(|| "Proc agent not loaded".to_string())?;
        let map_data = bpf
            .map_mut("proc_rules")
            .ok_or_else(|| "proc_rules map not found".to_string())?;
        let proc_rules =
            AyaHashMap::<_, ProcKey, ProcRuleVal>::try_from(map_data).map_err(|e| e.to_string())?;
        let (k_dev, k_ino) = (key.dev, key.inode);
        match proc_rules.get(&key, 0) {
            Ok(val) => {
                result.found = true;
                result.action = val.action() as i32;
                result.mode = val.mode() as i32;
                let kind = if val.action() == 0 {
                    "白名单(allow)"
                } else {
                    "黑名单(deny)"
                };
                result.message = format!(
                    "命中 {} dev={} inode={} mode={}",
                    kind,
                    k_dev,
                    k_ino,
                    val.mode()
                );
            }
            Err(aya::maps::MapError::KeyNotFound) => {
                result.message = format!("未命中 proc_rules dev={} inode={}", k_dev, k_ino);
            }
            Err(e) => return Err(format!("查询 proc_rules 失败: {}", e)),
        }
        Ok(result)
    }

    fn lookup_hash_paths(&self, hash: &str) -> Vec<String> {
        let md5_map = self.md5_map.read().unwrap();
        md5_map
            .get(hash)
            .map(|entries| entries.iter().map(|e| e.path.clone()).collect())
            .unwrap_or_default()
    }

    fn get_executable_overlay_roots(&self) -> Vec<String> {
        Self::discover_container_scan_dirs()
            .into_iter()
            .map(|(path, _, _)| path)
            .collect()
    }

    fn trigger_overlay_rescan(&self) {
        self.maybe_rescan_container_overlays();
    }

    // 网络
    fn write_tcp_force_ecn(&self, enable: bool) -> Result<(), String> {
        let mut loader = self.loader.lock().unwrap();
        let bpf = loader
            .net_bpf_mut()
            .ok_or_else(|| "Net agent not loaded".to_string())?;
        let mut pkt_mod_rules: AyaHashMap<_, PktModKey, PktModValue> =
            AyaHashMap::try_from(bpf.map_mut("pkt_mod_rules").unwrap())
                .map_err(|e| format!("{}", e))?;

        let key = PktModKey {
            protocol: 6,
            direction: 2,
            padding: [0; 2],
            dst_ip: 0,
            src_port: 0,
            dst_port: 0,
        };
        if enable {
            pkt_mod_rules
                .insert(
                    key,
                    PktModValue {
                        tcp_flags_enable: 1,
                        tcp_set_ecn_echo: 1,
                        ..Default::default()
                    },
                    0,
                )
                .map_err(|e| e.to_string())?;
            info!("[EbpfBackend] ECN-Echo ON");
        } else {
            let _ = pkt_mod_rules.remove(&key);
            info!("[EbpfBackend] ECN-Echo OFF");
        }
        Ok(())
    }

    fn write_ipv4_block_policies(&self, ips: &[String]) -> Result<(), String> {
        // 全量替换语义（对齐驱动 'c' 清空+重写）：本次列表即全部阻断项
        *self.saddr_latest.lock().unwrap() = ips.to_vec();
        self.apply_saddr_blocks()
    }

    fn write_ipv6_block_policies(&self, _ips: &[String]) -> Result<(), String> {
        warn!("[EbpfBackend] IPv6 block not yet supported");
        Ok(())
    }

    /// 网络规则文本下发。
    /// 支持 VIR_OPEN_PORT 行（端口虚开/重定向）与 vir_open_port_switch 总闸，
    /// 语义对齐驱动 net_rules_cmd_parse()；其余行暂不支持，忽略并告警。
    fn write_net_rules(&self, rules: &str) -> Result<(), String> {
        let mut result = Ok(());
        for line in rules.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // 兼容驱动侧 server_ipv4/server_ipv6 规则形式（值为主机序 u32 / 点分或冒分地址）
            if let Some(v) = line.strip_prefix("server_ipv4 ") {
                match v.trim().parse::<u32>() {
                    Ok(n) => {
                        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from(n));
                        if let Err(e) = self.add_server_ip(ip) {
                            result = Err(e);
                        }
                    }
                    Err(e) => warn!("[EbpfBackend] server_ipv4 行解析失败 '{}': {}", line, e),
                }
                continue;
            }
            if let Some(v) = line.strip_prefix("server_ipv6 ") {
                match v.trim().parse::<std::net::IpAddr>() {
                    Ok(ip) => {
                        if let Err(e) = self.add_server_ip(ip) {
                            result = Err(e);
                        }
                    }
                    Err(e) => warn!("[EbpfBackend] server_ipv6 行解析失败 '{}': {}", line, e),
                }
                continue;
            }
            if line.starts_with("VIR_OPEN_PORT ") {
                match parse_vir_open_port_line(line) {
                    Some((index, total, rule)) => {
                        // 攒批：index==0 重置缓冲（对应驱动 INIT_LIST_HEAD）
                        let flush = {
                            let mut st = self.vir_port_state.lock().unwrap();
                            if index == 0 {
                                st.pending.clear();
                            }
                            st.expect_total = total;
                            if let Some(r) = rule {
                                st.pending.push(r);
                            }
                            total > 0 && index + 1 == total
                        };
                        // index+1==total：整批生效（对应驱动 splice 到 gListTcpPolicy）
                        if flush {
                            let mut st = self.vir_port_state.lock().unwrap();
                            st.latest = std::mem::take(&mut st.pending);
                        }
                        if let Err(e) = self.apply_vir_port_rules() {
                            result = Err(e);
                        }
                    }
                    None => warn!("[EbpfBackend] VIR_OPEN_PORT 行解析失败: {}", line),
                }
                continue;
            }
            if let Some(v) = line.strip_prefix("vir_open_port_switch ") {
                let on = v.trim() != "0";
                self.vir_port_state.lock().unwrap().enabled = Some(on);
                info!("[EbpfBackend] vir_open_port_switch={}", on as u8);
                if let Err(e) = self.apply_vir_port_rules() {
                    result = Err(e);
                }
                continue;
            }
            warn!("[EbpfBackend] write_net_rules 忽略不支持的规则行: {}", line);
        }
        result
    }

    /// 动态阻断总开关（对应驱动 net_block_enable）：0=清空阻断表，1=按最近列表恢复
    fn write_netblock_switch(&self, value: &str) -> Result<(), String> {
        let on = value.trim() != "0";
        self.netblock_enabled.store(on, Ordering::SeqCst);
        info!("[EbpfBackend] write_netblock_switch={}", on as u8);
        self.apply_saddr_blocks()
    }
    fn write_defense_switch(&self, rule_type: &str, value: &str) -> Result<(), String> {
        if rule_type.trim() != "defense_switch" {
            return Ok(());
        }
        let v: u32 = value
            .trim()
            .parse()
            .map_err(|e| format!("defense_switch 值非法 '{}': {}", value, e))?;
        // 与驱动保持一致：bit10=对内(syslog_inner_switch), bit11=对外(syslog_outer_switch)
        let inner = ((v >> 10) & 1) as u32;
        let outer = ((v >> 11) & 1) as u32;
        let bits = inner | (outer << 1);
        self.netlog_switch.store(bits, Ordering::SeqCst);
        // bit12=DNS 审计(syslog_dns_switch)：dns_agent 加载由 DNS_AGENT 决定，
        // 这里只控制采集是否真正生效。
        let dns_on = ((v >> 12) & 1) != 0;
        self.dns_audit_switch.store(dns_on, Ordering::SeqCst);
        {
            let mut loader = self.loader.lock().unwrap();
            if let Some(bpf) = loader.net_bpf_mut() {
                Self::write_netlog_switch_map(bpf, bits);
            }
            if let Some(bpf) = loader.dns_bpf_mut() {
                Self::write_dns_switch_map(bpf, dns_on);
            }
        }
        info!(
            "[EbpfBackend] write_defense_switch: inner={} outer={} dns={} (bits={})",
            inner, outer, dns_on as u8, bits
        );
        Ok(())
    }

    // DPI — parse pattern/rule text strings, resolve directories to (dev,inode),
    // and write DirPolicy entries into the file_agent's dir_policies BPF map.
    fn write_dpi_file_patterns(&self, data: &str, clear: bool, build: bool) -> Result<(), String> {
        if clear {
            self.dpi_pat_buffer.lock().unwrap().clear();
            self.dpi_rule_buffer.lock().unwrap().clear();
            self.clear_dir_policies_bpf();
            self.clear_trusted_dirs_bpf();
            self.clear_extort_policy_bpf();
            self.clear_tamper_trust_bpf();
        }
        if !data.is_empty() {
            self.dpi_pat_buffer.lock().unwrap().push_str(data);
        }
        if build {
            self.commit_dpi_to_bpf()?;
        }
        Ok(())
    }

    fn write_dpi_rules(&self, data: &str, clear: bool) -> Result<(), String> {
        if clear {
            self.dpi_rule_buffer.lock().unwrap().clear();
        }
        if !data.is_empty() {
            self.dpi_rule_buffer.lock().unwrap().push_str(data);
        }
        Ok(())
    }

    fn write_process_dpi_patterns(
        &self,
        data: &str,
        clear: bool,
        build: bool,
    ) -> Result<(), String> {
        log_info!(
            "[EbpfBackend] write_process_dpi_patterns: clear={} build={} data_len={}",
            clear,
            build,
            data.len()
        );
        if clear {
            self.proc_pat_buffer.lock().unwrap().clear();
            self.clear_proc_whitelist_bpf();
        }
        if !data.is_empty() {
            self.proc_pat_buffer.lock().unwrap().push_str(data);
        }
        if build {
            self.commit_proc_whitelist_bpf();
        }
        Ok(())
    }

    fn write_process_dpi_rules(&self, _data: &str, _clear: bool) -> Result<(), String> {
        // 进程信任白名单在 eBPF 模式全部是 ACTION_ALLOW，rule 文本（type=0/1）无额外语义，忽略。
        Ok(())
    }

    fn write_dpi_true_process(&self, data: &str, clear: bool) -> Result<(), String> {
        if clear {
            self.dpi_tp_buffer.lock().unwrap().clear();
        }
        if !data.is_empty() {
            self.dpi_tp_buffer.lock().unwrap().push_str(data);
        }
        Ok(())
    }

    // ── 运行时开关同步到 BPF maps ──
    fn sync_switches(
        &self,
        file_switch: bool,
        proc_switch: bool,
        syslog_process_switch: bool,
        file_protect: bool,
        proc_protect: bool,
        extortion_switch: bool,
        extortion_protect: bool,
    ) -> Result<(), String> {
        self.sync_runtime_switches(file_switch, proc_switch, file_protect, proc_protect);
        self.set_proc_start_log_switch(proc_switch, syslog_process_switch);
        self.set_extort_switches(extortion_switch, extortion_protect);
        Ok(())
    }

    fn sync_tamper_dir_guard(&self, enabled: bool) -> Result<(), String> {
        if !self.file_loaded {
            return Ok(());
        }
        let mut loader = self.loader.lock().map_err(|e| e.to_string())?;
        if let Some(bpf) = loader.file_bpf_mut() {
            if let Err(e) = ModularLoader::enable_feature(bpf, 2, enabled) {
                return Err(e.to_string());
            }
        }
        Ok(())
    }

    // 其他
    fn emit_docker_event(&self, _kind: u8, _flag: u8, _pid: i32) -> Result<(), String> {
        Ok(())
    }
    fn clear_docker_rt(&self) -> Result<(), String> {
        Ok(())
    }
    fn write_business_ports(&self, ports: &[u16]) -> Result<(), String> {
        {
            let mut last = self.last_business_ports.lock().unwrap();
            if last.as_slice() == ports {
                return Ok(());
            }
            last.clear();
            last.extend_from_slice(ports);
        }
        {
            let mut loader = self.loader.lock().unwrap();
            if let Some(bpf) = loader.net_bpf_mut() {
                Self::write_business_ports_map(bpf, ports);
            }
        }
        info!(
            "[EbpfBackend] write_business_ports: {} 个业务端口已下发",
            ports.len()
        );
        Ok(())
    }

    fn write_server_ips(&self, ips: &[std::net::IpAddr]) -> Result<(), String> {
        {
            let mut last = self.server_ips.lock().unwrap();
            if last.as_slice() == ips {
                return Ok(());
            }
            last.clear();
            last.extend_from_slice(ips);
        }
        {
            let mut loader = self.loader.lock().unwrap();
            if let Some(bpf) = loader.net_bpf_mut() {
                Self::write_server_ips_map(bpf, ips);
            }
        }
        info!(
            "[EbpfBackend] write_server_ips: {} 个服务器 IP 已下发（对外日志过滤）",
            ips.len()
        );
        Ok(())
    }

    /// 自保开关：防 kill（protected_pids）+ 自保目录保护（self_protect_dirs）。
    /// 自保目录保护走专用 self_protect_dirs map，与 DPI dir_policies 完全独立，
    /// 不依赖 file_switch，也不依赖 token/GLOBAL_PATTERN_MGR。
    fn write_self_protection(&self, num: u32) -> Result<(), String> {
        let enabled = num != 0;
        // 自保依赖 task_kill / 自保目录 LSM 钩子。内核没启用 BPF LSM 时
        // 即使写 map 也不会生效，直接跳过并告警，避免误报"已启用"。
        if !crate::capability::EbpfCapability::check().bpf_lsm_ok {
            warn!("[EbpfBackend] BPF LSM 未启用，自保（防 kill / 自保目录）不会生效，跳过下发");
            return Ok(());
        }
        let agent_pid = std::process::id();
        {
            let mut loader = self.loader.lock().unwrap();
            if let Some(bpf) = loader.proc_bpf_mut() {
                if enabled {
                    ModularLoader::add_protected_pid(bpf, agent_pid)
                        .map_err(|e| format!("protected_pids add failed: {}", e))?;
                    info!(
                        "[EbpfBackend] 🛡️ 自保防 kill 已启用: agent PID {} 已加入保护列表",
                        agent_pid
                    );
                } else {
                    ModularLoader::remove_protected_pid(bpf, agent_pid)
                        .map_err(|e| format!("protected_pids remove failed: {}", e))?;
                    info!(
                        "[EbpfBackend] 自保防 kill 已禁用: agent PID {} 已移出保护列表",
                        agent_pid
                    );
                }
            }
        }

        // MagicArmorAgent 同样纳入自保：目录白名单 + 防 kill。
        self.sync_agent_manager_protection(enabled)?;

        self.write_self_protect_dirs(enabled)
    }

    /// 退出清理：显式卸载 XDP/TC 网络管控 eBPF（TC filter 内核态持有 prog 引用，
    /// 不显式卸载会残留并持续拦截流量），再还原 NET_AGENT 挂载时修改的 sysctl
    /// （accept_local / ip_forward）
    fn shutdown(&self) {
        {
            let mut loader = self.loader.lock().unwrap();
            loader.detach_net_programs();
        }
        let st = self.net_sysctl_state.lock().unwrap();
        if let Some(ref s) = *st {
            restore_net_sysctls(s);
        }
    }
}
