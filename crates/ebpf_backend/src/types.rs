//! eBPF BPF map 键/值类型（与内核 eBPF 程序 struct 布局一致）

// --- 文件管控 ---
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirKey {
    pub dev: u64,
    pub inode: u64,
}

unsafe impl aya::Pod for DirKey {}

/// 具体文件策略的“父目录 + 文件名”键，用于删除后同名重建时仍能命中。
/// 与 file_agent.bpf.c 的 struct file_name_key 保持一致。
pub const FILE_NAME_MAX: usize = 256;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FileNameKey {
    pub dir_dev: u64,
    pub dir_ino: u64,
    pub name: [u8; FILE_NAME_MAX],
}

unsafe impl aya::Pod for FileNameKey {}

const _: () = assert!(std::mem::size_of::<FileNameKey>() == 16 + FILE_NAME_MAX);

impl FileNameKey {
    pub fn new(dir_dev: u64, dir_ino: u64, name: &str) -> Option<Self> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() >= FILE_NAME_MAX {
            return None;
        }
        let mut buf = [0u8; FILE_NAME_MAX];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            dir_dev,
            dir_ino,
            name: buf,
        })
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DirPolicy {
    pub ops_mask: u8,
    pub action: u8,
    pub mode: u8,
    pub recursive: u8,
    pub filter_type: u8,
    pub suffix_count: u8,
    pub trust_rule: u8,
    pub reserved: [u8; 1],
    pub suffixes: [[u8; 8]; 8],
    pub exact_filename: [u8; 32],
}

unsafe impl aya::Pod for DirPolicy {}

impl Default for DirPolicy {
    fn default() -> Self {
        Self {
            ops_mask: 0,
            action: 0,
            mode: 0,
            recursive: 0,
            filter_type: 0,
            suffix_count: 0,
            trust_rule: 0,
            reserved: [0; 1],
            suffixes: [[0u8; 8]; 8],
            exact_filename: [0u8; 32],
        }
    }
}

// --- 自保专用目录保护（独立于 dir_policies，匹配 file_agent.bpf.c self_protect_rule） ---
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SelfProtectRule {
    pub whole_dir: u8,
    pub prefix_count: u8,
    pub prefixes: [[u8; 16]; 2],
}

unsafe impl aya::Pod for SelfProtectRule {}

impl SelfProtectRule {
    pub fn whole_dir() -> Self {
        Self {
            whole_dir: 1,
            prefix_count: 0,
            prefixes: [[0; 16]; 2],
        }
    }
    pub fn with_prefixes(prefixes: &[&str]) -> Self {
        let mut s = Self {
            whole_dir: 0,
            prefix_count: 0,
            prefixes: [[0; 16]; 2],
        };
        for (i, p) in prefixes.iter().take(2).enumerate() {
            let b = p.as_bytes();
            for (j, &c) in b.iter().take(16).enumerate() {
                s.prefixes[i][j] = c;
            }
            s.prefix_count += 1;
        }
        s
    }
}

// --- 进程管控 ---
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct ProcKey {
    pub dev: u32,
    pub inode: u64,
}

unsafe impl aya::Pod for ProcKey {}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProcRuleVal {
    pub action_mode: u8, // bit0=action(0=allow,1=deny), bit1-2=mode(0=inherit,1=monitor,2=protect)
}

impl ProcRuleVal {
    pub fn new(action: u8, mode: u8) -> Self {
        Self {
            action_mode: (action & 0x01) | ((mode & 0x03) << 1),
        }
    }
    pub fn action(&self) -> u8 {
        self.action_mode & 0x01
    }
    pub fn mode(&self) -> u8 {
        (self.action_mode >> 1) & 0x03
    }
}

unsafe impl aya::Pod for ProcRuleVal {}

/// overlay 文件专用规则：key 为底层 inode（overlay i_ino），与挂载无关。
/// 仅用于 allow；size + prefix_hash 用于降低跨 fs inode 碰撞风险。
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProcRuleInoVal {
    pub action_mode: u8,
    pub _pad: [u8; 3],
    pub size: u32,
    pub prefix_hash: u64,
}

impl ProcRuleInoVal {
    pub fn new(action: u8, mode: u8, size: u64, prefix_hash: u64) -> Self {
        Self {
            action_mode: (action & 0x01) | ((mode & 0x03) << 1),
            _pad: [0; 3],
            size: size as u32,
            prefix_hash,
        }
    }
    pub fn action(&self) -> u8 {
        self.action_mode & 0x01
    }
    pub fn mode(&self) -> u8 {
        (self.action_mode >> 1) & 0x03
    }
}

unsafe impl aya::Pod for ProcRuleInoVal {}

const _: () = assert!(std::mem::size_of::<ProcRuleInoVal>() == 16);

/// 计算文件前 16 字节的 FNV-1a（不足补 0），必须与 proc_agent.bpf.c 的
/// bprm_prefix_hash 完全一致（bprm->buf 为 0 补齐）。
pub fn prefix_hash16(data: &[u8]) -> u64 {
    let mut h: u64 = 1469598103934665603;
    for i in 0..16 {
        let c = data.get(i).copied().unwrap_or(0);
        h ^= c as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

// --- 网络管控 ---
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct PktModKey {
    pub protocol: u8,  // 6=TCP, 17=UDP
    pub direction: u8, // 0=any, 1=ingress, 2=egress
    pub padding: [u8; 2],
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
}

unsafe impl aya::Pod for PktModKey {}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct PktModValue {
    pub tcp_flags_enable: u8,
    pub tcp_set_ecn_echo: u8,
    pub tcp_set_cwr: u8,
    pub tcp_set_reserved: u8,
    pub tcp_flags_mask: u8,
    pub tcp_flags_value: u8,
    pub reserved_bits_mask: u8,
    pub reserved_bits_value: u8,
    pub port_mod_enable: u8,
    pub new_src_port: u16,
    pub new_dst_port: u16,
    pub ip_mod_enable: u8,
    pub new_src_ip: u32,
    pub new_dst_ip: u32,
    pub allowed_ip: u32,
    pub allowed_mask: u32,
    pub padding: [u8; 3],
}

unsafe impl aya::Pod for PktModValue {}

// --- 进程事件 ring buffer (匹配 proc_agent.bpf.c unified_event) ---
/// repr(C) 自动在 event_type 后填充 7 字节对齐到 8，与 C union 布局一致。
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UnifiedEvent {
    pub event_type: u8,
    /// 1=可执行文件位于 overlayfs（proc_agent 用 s_magic 判断）
    pub is_overlay: u8,
    pub _pad: [u8; 6],
    pub dev: u64,
    pub inode: u64,
    /// 进程所属 cgroup v2 id（kernfs inode），与 /sys/fs/cgroup 目录 stat 的 inode 一致
    pub cgid: u64,
    pub pid: u32,
    pub uid: u32,
    pub blocked: u8,
    pub comm: [u8; 16],
    pub path: [u8; 128],
    /// 当前进程 exe 的 dev / inode，用于查进程 MD5
    pub exe_dev: u32,
    pub exe_ino: u64,
    /// exec 钩子内抓取的父进程身份，父进程退出后仍可反查路径/MD5
    pub ppid: u32,
    pub pp_dev: u32,
    pub pp_inode: u64,
}

unsafe impl aya::Pod for UnifiedEvent {}

/// Size of proc UnifiedEvent in eBPF = 216 bytes
pub const UNIFIED_EVENT_SIZE: usize = 216;

const _: () = assert!(std::mem::size_of::<UnifiedEvent>() == UNIFIED_EVENT_SIZE);

// --- (dev, inode) → md5 表的 value ---
/// 以文件身份为主键的 MD5 记录：inode 全局唯一，宿主机/容器进程统一按此查表。
/// 命中即直接返回 md5（不做 stat/mtime 比对）；mtime 为入表时文件 mtime（预留/调试用），
/// path 为入表时记录的路径（宿主为宿主机真实路径，容器为容器内路径），用于告警展示。
#[derive(Debug, Clone)]
pub struct InodeMd5Rec {
    pub md5: String,
    pub mtime: u64,
    pub path: String,
}

// --- 网络事件 ring buffer (匹配 net_agent.bpf.c pkt_event, 16字节) ---
/// XDP/TC 网络事件：tcp_flags_set=0x40 表示命中 pkt_mod 规则（虚开端口/重定向），
/// 0x80 表示命中阻断规则。IP 为网络字节序，端口为网络字节序（线上原始值）。
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PktEvent {
    pub event_type: u8,    // EVENT_NET = 3
    pub protocol: u8,      // IPPROTO: 6=TCP, 17=UDP
    pub tcp_flags_set: u8, // 动作标记
    pub _pad: u8,
    pub src_ip: u32,   // 攻击源 IP（网络字节序）
    pub dst_ip: u32,   // 原始目的 IP = 本机虚开地址（网络字节序，改写前）
    pub src_port: u16, // 源端口（网络字节序）
    pub dst_port: u16, // 虚开端口（网络字节序，改写前）
}

unsafe impl aya::Pod for PktEvent {}

/// Size of net PktEvent in eBPF = 16 bytes
pub const PKT_EVENT_SIZE: usize = 16;

// --- 对内/对外通信事件（匹配 net_agent.bpf.c netlog_event, 60字节）---
/// log_type: 2=对外通信（本机主动发起外发 SYN）, 3=对内通信（外部连接本机业务端口）。
/// family: 2=AF_INET, 10=AF_INET6。地址为网络字节序，IPv4 使用前 4 字节，其余补 0。
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NetLogEvent {
    pub event_type: u8, // EVENT_NETLOG = 5
    pub log_type: u8,   // 2=outer, 3=inner
    pub protocol: u8,   // 6=TCP
    pub family: u8,     // 2=AF_INET, 10=AF_INET6
    pub pid: u32,       // outer=发起进程 PID；inner=0
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
    pub sport: u16,
    pub dport: u16,
    pub comm: [u8; 16],
}

unsafe impl aya::Pod for NetLogEvent {}

/// Size of NetLogEvent in eBPF = 60 bytes (4 + 4 + 16*2 + 2*2 + 16)
pub const NETLOG_EVENT_SIZE: usize = 60;

const _: () = assert!(std::mem::size_of::<NetLogEvent>() == NETLOG_EVENT_SIZE);

// --- DNS 审计事件（匹配 dns_agent.bpf.c dns_event, 72 字节）---
/// DNS 响应解析结果：域名 + 解析出的 IPv4 地址（网络序，每个 4 字节）。
/// 进程信息由用户态留空；family=2(AF_INET)。
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DnsEvent {
    pub event_type: u8, // EVENT_DNS = 6
    pub family: u8,     // 2=AF_INET
    pub ip_cnt: u8,     // 0~12
    pub _pad: u8,
    pub domain: [u8; 64],
    pub ips: [u8; 4],
}

unsafe impl aya::Pod for DnsEvent {}

pub const DNS_EVENT_SIZE: usize = 72;
pub const EVENT_DNS: u8 = 6;

const _: () = assert!(std::mem::size_of::<DnsEvent>() == DNS_EVENT_SIZE);

/// IPv6 服务器 IP map 的 key（16 字节网络序地址）
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Key {
    pub addr: [u8; 16],
}

unsafe impl aya::Pod for Ipv6Key {}

pub const EVENT_NETLOG: u8 = 5;

// --- 虚开端口区间规则表 (匹配 net_agent.bpf.c vir_port_rule, 20字节) ---
/// 一条规则一个 [start_port,end_port] 区间，XDP 线性比较命中（对齐驱动链表）
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VirPortBpfRule {
    pub protocol: u8,       // IPPROTO: 6=TCP, 17=UDP；0=空槽位
    pub keep_port: u8,      // 1=保持原端口转发
    pub start_port: u16,    // 主机字节序
    pub end_port: u16,      // 主机字节序
    pub redirect_port: u16, // 主机字节序，0=不改端口
    pub dst_ip: u32,        // 虚开本机地址（网络序），0=任意
    pub new_dst_ip: u32,    // 重定向目标（网络序），0=纯告警不改写
    pub addr_type: u8,      // 告警等级
    pub pad: [u8; 3],
}

unsafe impl aya::Pod for VirPortBpfRule {}

// --- 文件事件 ring buffer (匹配 file_agent.bpf.c unified_event, 304字节) ---
/// File event from eBPF file_agent ringbuf.
/// Layout must match the C struct in file_agent.bpf.c exactly.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FileEvent {
    pub event_type: u8, // __u8 type;  EVENT_FILE(1)
    pub op_type: u8,    // __u8 op_type; OP_READ|OP_WRITE|OP_CREATE|OP_DELETE
    pub blocked: u8,    // __u8 blocked; 1=拦截, 0=监控
    pub _pad: u8,       // alignment to 32bit
    pub pid: u32,
    pub uid: u32,
    pub parent_dev: u32, // 父目录 dev（用户态编码）
    pub _pad2: u32,
    pub parent_ino: u64, // 父目录 inode
    pub exe_dev: u32,    // 当前进程可执行文件 dev
    pub _pad3: u32,
    pub exe_ino: u64,    // 当前进程可执行文件 inode
    pub comm: [u8; 16],
    pub path: [u8; 256],
    pub cmdline: [u8; 256],
    pub cwd: [u8; 256],
}

unsafe impl aya::Pod for FileEvent {}

/// Size of FileEvent in eBPF = 320 bytes
pub const FILE_EVENT_SIZE: usize = 832;

const _: () = assert!(std::mem::size_of::<FileEvent>() == FILE_EVENT_SIZE);

/// 祖先目录的聚合守卫（与 file_agent.bpf.c 的 struct ancestor_guard 布局一致）。
/// 覆盖同一祖先的多条目录策略合并到这里；严格语义：必须对覆盖该祖先的
/// 所有“要求阻断 rename”的策略都受信任，进程才被放行。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct AncestorGuard {
    pub block_always: u8,   // rename+deny+mode=protect
    pub block_inherit: u8,  // rename+deny+mode=follow-global
    pub mon_always: u8,     // rename 只告警（mode=monitor 或 action=allow）
    pub flags: u8,          // AG_UNTRUST_*
    pub pad: u32,
    pub trust_always: u64,  // block_always 类别需要的 TPNC 位集合
    pub trust_inherit: u64, // block_inherit 类别需要的 TPNC 位集合
}

unsafe impl aya::Pod for AncestorGuard {}

pub const AG_UNTRUST_ALWAYS: u8 = 0x01;
pub const AG_UNTRUST_INHERIT: u8 = 0x02;

impl AncestorGuard {
    /// 合并一条目录策略；mode: 0=跟随全局, 1=monitor, 2=protect。
    pub fn merge(&mut self, policy: &DirPolicy) {
        if policy.ops_mask & OP_RENAME == 0 {
            return;
        }
        let deny = policy.action != 0;
        let bit = if (1..=64).contains(&policy.trust_rule) {
            1u64 << (policy.trust_rule - 1)
        } else {
            0
        };
        match (deny, policy.mode) {
            (true, 2) => {
                self.block_always = 1;
                if bit == 0 {
                    self.flags |= AG_UNTRUST_ALWAYS;
                } else {
                    self.trust_always |= bit;
                }
            }
            (true, 0) => {
                self.block_inherit = 1;
                if bit == 0 {
                    self.flags |= AG_UNTRUST_INHERIT;
                } else {
                    self.trust_inherit |= bit;
                }
            }
            _ => self.mon_always = 1,
        }
    }
}

// OP_* bitmask constants (file_agent.bpf.c)
pub const OP_READ: u8 = 1;
pub const OP_WRITE: u8 = 2;
pub const OP_MODIFY: u8 = 4;
pub const OP_CREATE: u8 = 8;
pub const OP_DELETE: u8 = 16;
pub const OP_RENAME: u8 = 32;

// 文件事件 event_type（匹配 file_agent.bpf.c）
pub const EVENT_FILE: u8 = 1;
pub const EVENT_SELF_PROTECT: u8 = 4;
pub const EVENT_EXTORT: u8 = 5;

// 进程事件 event_type（匹配 proc_agent.bpf.c）
pub const EVENT_SELF_PROTECT_KILL: u8 = 4;
pub const EVENT_PROC_START: u8 = 5;  // 白名单/信任进程启动日志（不告警）

impl Default for PktModValue {
    fn default() -> Self {
        Self {
            tcp_flags_enable: 0,
            tcp_set_ecn_echo: 0,
            tcp_set_cwr: 0,
            tcp_set_reserved: 0,
            tcp_flags_mask: 0,
            tcp_flags_value: 0,
            reserved_bits_mask: 0,
            reserved_bits_value: 0,
            port_mod_enable: 0,
            new_src_port: 0,
            new_dst_port: 0,
            ip_mod_enable: 0,
            new_src_ip: 0,
            new_dst_ip: 0,
            allowed_ip: 0,
            allowed_mask: 0,
            padding: [0; 3],
        }
    }
}

#[cfg(test)]
mod prefix_hash_tests {
    use super::prefix_hash16;

    #[test]
    fn matches_fnv1a_reference() {
        assert_eq!(prefix_hash16(b"hello"), 13472657469116519915);
        assert_eq!(prefix_hash16(b"#!/bin/bash\n"), 8819452956040667282);
        let bytes: Vec<u8> = (0..16u8).collect();
        assert_eq!(prefix_hash16(&bytes), 615731795747517251);
    }
}

// --- 勒索防护（exiport/lesuo，与 file_agent.bpf.c 保持一致） ---
pub const MAX_EXTORT_RULES: u32 = 32;
pub const MAX_EXTORT_SUFFIX: usize = 16;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ExtortSuffixKey(pub [u8; MAX_EXTORT_SUFFIX]);

unsafe impl aya::Pod for ExtortSuffixKey {}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct ExtortProcKey {
    pub dev: u32,
    pub inode: u64,
}

unsafe impl aya::Pod for ExtortProcKey {}
// --- 独立 DLP BPF 采集器 (dlp_agent.bpf.c) ---
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DlpBpfConfig {
    pub enabled: u8,
    pub watch_all: u8,
    pub ops_mask: u8,
    pub pad: u8,
    pub agent_tgid: u32,
    pub dedup_ttl_ms: u32,
}

unsafe impl aya::Pod for DlpBpfConfig {}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DlpWatchDirVal {
    pub recursive: u8,
    pub reserved: [u8; 3],
}

unsafe impl aya::Pod for DlpWatchDirVal {}

