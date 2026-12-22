// Network-only BPF agent for modular mode
// Contains XDP + TC programs for packet forwarding and modification

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif
#ifndef ETH_P_IPV6
#define ETH_P_IPV6 0x86DD
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

// TC action codes
#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2
#endif

char LICENSE[] SEC("license") = "GPL";

// Read the first kprobe argument portably across architectures.
// On arm64 libbpf's PT_REGS_PARM1 relies on `struct user_pt_regs`, which is
// missing when vmlinux.h was generated on x86_64. Read the register from the
// arm64 pt_regs layout directly so a single vmlinux.h works on both arches.
static __always_inline void *kprobe_parm1(struct pt_regs *ctx) {
#if defined(__TARGET_ARCH_arm64)
    struct arm64_user_pt_regs {
        __u64 regs[31];
        __u64 sp;
        __u64 pc;
        __u64 pstate;
    };
    return (void *)((struct arm64_user_pt_regs *)ctx)->regs[0];
#else
    return (void *)PT_REGS_PARM1(ctx);
#endif
}

// Checksum replacement helpers
static __always_inline void csum_replace2(__u16 *csum, __u16 old_val, __u16 new_val) {
    __u32 new_csum = *csum;
    new_csum = ~new_csum & 0xFFFF;
    new_csum += ~old_val & 0xFFFF;
    new_csum += new_val;
    new_csum = (new_csum >> 16) + (new_csum & 0xFFFF);
    new_csum += (new_csum >> 16);
    *csum = ~new_csum & 0xFFFF;
}

static __always_inline void csum_replace4(__u16 *csum, __u32 old_val, __u32 new_val) {
    csum_replace2(csum, old_val & 0xFFFF, new_val & 0xFFFF);
    csum_replace2(csum, old_val >> 16, new_val >> 16);
}

// Event types
#define EVENT_NET 3
// 对内/对外通信连接事件（type 与 pkt_event 区分，另用独立的 netlog_events ringbuf）
#define EVENT_NETLOG 5

// Event structure for ring buffer
struct pkt_event {
    __u8 type;
    __u8 protocol;
    __u8 tcp_flags_set;
    __u8 padding1;
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
};

// 对内/对外通信事件。IP/端口统一为网络字节序（用户层 from_be）。
// log_type: 2=对外通信(本机主动发起外发 SYN), 3=对内通信(外部连接本机业务端口)
// family: 2=AF_INET, 10=AF_INET6；IPv4 地址放前 4 字节，其余补 0。
struct netlog_event {
    __u8 type;        // EVENT_NETLOG
    __u8 log_type;    // 2=outer, 3=inner
    __u8 protocol;    // 6=TCP
    __u8 family;      // 2=AF_INET, 10=AF_INET6
    __u32 pid;        // outer=发起进程 PID；inner=0（用户层按业务端口反查）
    __u8 saddr[16];   // 源 IP（网络序）
    __u8 daddr[16];   // 目的 IP（网络序）
    __u16 sport;      // 源端口（网络序）
    __u16 dport;      // 目的端口（网络序）
    __u8 comm[16];    // outer=发起进程 comm；inner=全 0
};

// Block rules map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u16);
    __type(value, __u8);
} block_rules SEC(".maps");

// Packet modification key
struct pkt_mod_key {
    __u8 protocol;    // 6=TCP, 17=UDP, 0=any
    __u8 direction;   // 0=any, 1=ingress, 2=egress
    __u8 padding[2];
    __u32 dst_ip;     // Network byte order, 0 = any
    __u16 src_port;   // Network byte order, 0 = any
    __u16 dst_port;   // Network byte order, 0 = any
} __attribute__((packed));

// Packet modification value
struct pkt_mod_value {
    __u8 tcp_flags_enable;
    __u8 tcp_set_ecn_echo;
    __u8 tcp_set_cwr;
    __u8 tcp_set_reserved;
    __u8 tcp_flags_mask;
    __u8 tcp_flags_value;
    __u8 reserved_bits_mask;
    __u8 reserved_bits_value;
    __u8 port_mod_enable;
    __u16 new_src_port;
    __u16 new_dst_port;
    __u8 ip_mod_enable;
    __u32 new_src_ip;
    __u32 new_dst_ip;
    __u32 allowed_ip;
    __u32 allowed_mask;
    __u8 padding[3];
} __attribute__((packed));

// Packet modification rules map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct pkt_mod_key);
    __type(value, struct pkt_mod_value);
} pkt_mod_rules SEC(".maps");

// 虚开端口区间规则表（对齐驱动 virtual_open_port_list 链表语义：
// 一条规则一个 [start,end] 区间，命中靠线性比较，无需按端口展开）
#define VIR_PORT_MAX 16
struct vir_port_rule {
    __u8  protocol;        // IPPROTO 6/17
    __u8  keep_port;       // 1=保持原端口转发
    __u16 start_port;      // 主机字节序
    __u16 end_port;        // 主机字节序
    __u16 redirect_port;   // 主机字节序，0=不改端口
    __u32 dst_ip;          // 虚开本机地址(网络序)，0=任意；对应策略 source_ip
    __u32 new_dst_ip;      // 重定向目标(网络序)，0=纯告警不改写
    __u8  addr_type;       // 告警等级
    __u8  pad[3];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, VIR_PORT_MAX);
    __type(key, __u32);
    __type(value, struct vir_port_rule);
} vir_port_rules SEC(".maps");

// 生效规则条数（0=未配置虚开端口，热路径一次查找即短路返回）
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} vir_port_meta SEC(".maps");

// 源地址阻断表（对齐驱动 block_saddr_rt：PRE_ROUTING 前只看源IP，协议无关）
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);   // 网络字节序源IP
    __type(value, __u8);  // 1=阻断
} saddr_block_rules SEC(".maps");

// 阻断条数（0=未配置阻断策略，热路径短路跳过查询）
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} saddr_block_meta SEC(".maps");

// Reverse mapping for return traffic
struct reverse_key {
    __u32 target_ip;
    __u32 client_ip;
    __u16 target_port;
    __u16 client_port;
} __attribute__((packed));

struct reverse_value {
    __u32 local_ip;
    __u16 local_port;
    __u32 client_ip;
    __u16 client_port;
    __u16 padding;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10000);
    __type(key, struct reverse_key);
    __type(value, struct reverse_value);
} reverse_rules SEC(".maps");

// Event ring buffer
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} pkt_events SEC(".maps");

// ── 对内/对外通信审计 ──
// 开关位：bit0=对内(syslog_inner_switch), bit1=对外(syslog_outer_switch)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} netlog_switch SEC(".maps");

// 本机业务端口表（来自 NETAPP_STATE: LISTEN + DNAT + docker），key 为主机字节序
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u16);
    __type(value, __u8);
} business_ports SEC(".maps");

// 业务端口条数（0 时热路径短路，避免 HASH 查询）
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} business_ports_meta SEC(".maps");

// 管理服务器 IP（主机字节序 u32）：对外通信日志中过滤，避免 agent 自身心跳刷屏
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, __u32);
    __type(value, __u8);
} server_ips SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} server_ips_meta SEC(".maps");

// 管理服务器 IPv6（16 字节网络序）
struct in6_key {
    __u8 addr[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, struct in6_key);
    __type(value, __u8);
} server_ips6 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} server_ips6_meta SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} netlog_events SEC(".maps");

// 连接去重表：同一连接（原始四元组+协议）只向用户层上报一次。
// LRU 自动淘汰旧连接，客户端端口复用后可再次上报，避免 HASH 表满后永久失效。
struct conn_key {
    __u8  saddr[16];   // IPv4 用前 4 字节，其余补 0
    __u8  daddr[16];
    __u16 src_port;
    __u16 dst_port;
    __u8  protocol;
    __u8  family;      // 2=AF_INET, 10=AF_INET6
    __u8  pad[2];
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct conn_key);
    __type(value, __u8);
} conn_seen SEC(".maps");

// 对内通信连接去重：与 conn_seen 独立，避免与虚开端口告警互相吞并
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct conn_key);
    __type(value, __u8);
} netlog_seen SEC(".maps");


static __always_inline void conn_key_from_v4(struct conn_key *ck, __u8 protocol,
                                             __u32 src_ip, __u32 dst_ip,
                                             __u16 src_port, __u16 dst_port) {
    __builtin_memset(ck, 0, sizeof(*ck));
    __builtin_memcpy(ck->saddr, &src_ip, 4);
    __builtin_memcpy(ck->daddr, &dst_ip, 4);
    ck->src_port = src_port;
    ck->dst_port = dst_port;
    ck->protocol = protocol;
    ck->family = AF_INET;
}

static __always_inline void conn_key_from_addr(struct conn_key *ck, __u8 family,
                                               const __u8 *saddr, const __u8 *daddr,
                                               __u16 src_port, __u16 dst_port) {
    __builtin_memset(ck, 0, sizeof(*ck));
    __builtin_memcpy(ck->saddr, saddr, 16);
    __builtin_memcpy(ck->daddr, daddr, 16);
    ck->src_port = src_port;
    ck->dst_port = dst_port;
    ck->protocol = IPPROTO_TCP;
    ck->family = family;
}

// Debug counter array
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 32);
    __type(key, __u32);
    __type(value, __u64);
} debug_stats SEC(".maps");

// 重定向转发：用 FIB 查下一跳 L2 地址，改写二层头后从入口网卡 XDP_TX 发出。
// 背景：generic XDP 模式下 XDP_PASS 依赖内核 re-route，SNAT 源 IP 为本机地址时
// 改写后的包无法送达重定向目标（目的 MAC 仍是本机），必须显式改写 L2 并 TX。
// 查路由失败时回退 XDP_PASS，交内核兜底，避免比现状更差。
// src_ip/src_port/dst_ip/dst_port 均为改写后的网络字节序值。
static __always_inline int xdp_fib_tx(struct xdp_md *ctx, void *eth,
                                      __u8 protocol,
                                      __u32 src_ip, __u16 src_port,
                                      __u32 dst_ip, __u16 dst_port) {
    struct bpf_fib_lookup fib;
    struct ethhdr *eh = (struct ethhdr *)eth;
    __builtin_memset(&fib, 0, sizeof(fib));
    fib.family      = AF_INET;
    fib.l4_protocol = protocol;
    fib.sport       = src_port;
    fib.dport       = dst_port;
    fib.ifindex     = ctx->ingress_ifindex;  // generic XDP 下显式给设备，避免 -ENODEV
    // 不设 ipv4_src：SNAT 后源 IP 是本机地址，XDP ingress 下内核会因 martian
    // 源地址拒绝常规 FIB 查询。用 DIRECT 标志直接按目的查邻居表。
    fib.ipv4_dst    = dst_ip;

    long ret = bpf_fib_lookup(ctx, &fib, sizeof(fib), BPF_FIB_LOOKUP_DIRECT);
    if (ret != BPF_FIB_LKUP_RET_SUCCESS) {
        // debug_stats[8]: FIB 查路失败（常见于邻居表项缺失，内核不会触发 ARP）
        __u32 k8 = 8;
        __u64 *c8 = bpf_map_lookup_elem(&debug_stats, &k8);
        if (c8) (*c8)++;
        return XDP_PASS;
    }
    // debug_stats[9]: FIB 查路成功（即将 XDP_TX 发出）
    __u32 k9 = 9;
    __u64 *c9 = bpf_map_lookup_elem(&debug_stats, &k9);
    if (c9) (*c9)++;

    __builtin_memcpy(eh->h_source, fib.smac, 6);
    __builtin_memcpy(eh->h_dest, fib.dmac, 6);
    return XDP_TX;
}

// Helper: send network event
static __always_inline void send_network_event(__u8 protocol, __u32 src_ip, __u32 dst_ip, 
                                                __u16 src_port, __u16 dst_port, __u8 flags) {
    struct pkt_event *e = bpf_ringbuf_reserve(&pkt_events, sizeof(*e), 0);
    if (e) {
        e->type = EVENT_NET;
        e->protocol = protocol;
        e->src_ip = src_ip;
        e->dst_ip = dst_ip;
        e->src_port = src_port;
        e->dst_port = dst_port;
        e->tcp_flags_set = flags;
        bpf_ringbuf_submit(e, 0);
    }
}

// Helper: 首次见到该连接返回 1（应上报），已上报过返回 0（跳过）
static __always_inline int mark_conn_first(__u8 protocol, __u32 src_ip, __u32 dst_ip,
                                           __u16 src_port, __u16 dst_port) {
    struct conn_key ck;
    conn_key_from_v4(&ck, protocol, src_ip, dst_ip, src_port, dst_port);

    if (bpf_map_lookup_elem(&conn_seen, &ck))
        return 0;
    __u8 one = 1;
    bpf_map_update_elem(&conn_seen, &ck, &one, BPF_ANY);
    return 1;
}

// Helper: 虚开端口告警按连接去重，同一连接只上报一次
static __always_inline void report_vir_port_once(__u8 protocol, __u32 src_ip, __u32 dst_ip,
                                                 __u16 src_port, __u16 dst_port) {
    if (mark_conn_first(protocol, src_ip, dst_ip, src_port, dst_port))
        send_network_event(protocol, src_ip, dst_ip, src_port, dst_port, 0x40);
}

// Helper: 上报对内/对外通信事件（log_type: 2=outer, 3=inner）
static __always_inline void send_netlog_event(__u8 log_type, __u32 pid, __u8 family,
                                              const __u8 *saddr, const __u8 *daddr,
                                              __u16 sport, __u16 dport, __u8 *comm) {
    struct netlog_event *e = bpf_ringbuf_reserve(&netlog_events, sizeof(*e), 0);
    if (!e) return;
    e->type = EVENT_NETLOG;
    e->log_type = log_type;
    e->protocol = IPPROTO_TCP;
    e->family = family;
    e->pid = pid;
    __builtin_memcpy(e->saddr, saddr, 16);
    __builtin_memcpy(e->daddr, daddr, 16);
    e->sport = sport;
    e->dport = dport;
    __builtin_memset(e->comm, 0, sizeof(e->comm));
    if (comm)
        __builtin_memcpy(e->comm, comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

// Helper: 判断目的 IP 是否为管理服务器（入参为主机字节序）
static __always_inline int is_server_ip_host(__u32 ip_host) {
    __u32 mk = 0;
    __u32 *cnt = bpf_map_lookup_elem(&server_ips_meta, &mk);
    if (!cnt || *cnt == 0)
        return 0;
    __u8 *v = bpf_map_lookup_elem(&server_ips, &ip_host);
    return v && *v;
}

// Helper: 按 family 判断目的地址是否为管理服务器（IPv4/IPv6）
static __always_inline int is_server_ip(__u8 family, const __u8 *addr) {
    if (family == AF_INET) {
        __u32 ip;
        __builtin_memcpy(&ip, addr, 4);
        return is_server_ip_host(bpf_ntohl(ip));
    }
    if (family == AF_INET6) {
        __u32 mk = 0;
        __u32 *cnt = bpf_map_lookup_elem(&server_ips6_meta, &mk);
        if (!cnt || *cnt == 0)
            return 0;
        struct in6_key k;
        __builtin_memcpy(k.addr, addr, 16);
        __u8 *v = bpf_map_lookup_elem(&server_ips6, &k);
        return v && *v;
    }
    return 0;
}

// Helper: 对内通信按连接去重（只取首个 SYN）
static __always_inline int mark_netlog_first(__u8 family, const __u8 *saddr,
                                             const __u8 *daddr,
                                             __u16 src_port, __u16 dst_port) {
    struct conn_key ck;
    conn_key_from_addr(&ck, family, saddr, daddr, src_port, dst_port);

    if (bpf_map_lookup_elem(&netlog_seen, &ck))
        return 0;
    __u8 one = 1;
    bpf_map_update_elem(&netlog_seen, &ck, &one, BPF_ANY);
    return 1;
}

// Helper: find rule with wildcards (for XDP ingress)
static __always_inline struct pkt_mod_value *find_net_rule(__u8 protocol, __u8 direction,
                                                            __u32 dst_ip, __u16 src_port, __u16 dst_port) {
    struct pkt_mod_key key;
    __builtin_memset(&key, 0, sizeof(key));
    key.protocol = protocol;
    key.direction = direction;
    key.dst_ip = dst_ip;
    key.src_port = src_port;
    key.dst_port = dst_port;

    // 1. Exact match (all fields)
    struct pkt_mod_value *rule = bpf_map_lookup_elem(&pkt_mod_rules, &key);
    if (rule) return rule;

    // 2. Wildcard src_port
    key.src_port = 0;
    rule = bpf_map_lookup_elem(&pkt_mod_rules, &key);
    if (rule) return rule;

    // 3. Wildcard dst_port
    key.src_port = src_port;
    key.dst_port = 0;
    rule = bpf_map_lookup_elem(&pkt_mod_rules, &key);
    if (rule) return rule;

    // 4. Wildcard src_port + dst_port
    key.src_port = 0;
    rule = bpf_map_lookup_elem(&pkt_mod_rules, &key);
    if (rule) return rule;

    // 5. Wildcard dst_ip (restore ports)
    key.src_port = src_port;
    key.dst_port = dst_port;
    key.dst_ip = 0;
    rule = bpf_map_lookup_elem(&pkt_mod_rules, &key);
    if (rule) return rule;

    // 6. Wildcard dst_ip + src_port
    key.src_port = 0;
    rule = bpf_map_lookup_elem(&pkt_mod_rules, &key);
    if (rule) return rule;

    // 7. Wildcard dst_ip + dst_port
    key.src_port = src_port;
    key.dst_port = 0;
    rule = bpf_map_lookup_elem(&pkt_mod_rules, &key);
    if (rule) return rule;

    // 8. Wildcard dst_ip + src_port + dst_port (match any packet with same protocol+direction)
    key.src_port = 0;
    rule = bpf_map_lookup_elem(&pkt_mod_rules, &key);
    if (rule) return rule;

    // 9. Any direction + wildcard everything
    key.direction = 0;
    rule = bpf_map_lookup_elem(&pkt_mod_rules, &key);
    if (rule) return rule;

    return NULL;
}

// Helper: 虚开端口区间匹配（对齐驱动链表线性比较）
// 命中则把规则折算成等价的 pkt_mod_value 填入 out，走与精确规则相同的改写路径
static __always_inline int find_vir_port_rule(__u8 protocol, __u32 dst_ip,
                                              __u16 dst_port_be, struct pkt_mod_value *out)
{
    // 性能门控：未配置虚开端口时只花一次数组查找（ARRAY 是最廉价的 map 类型）
    __u32 mk = 0;
    __u32 *cnt = bpf_map_lookup_elem(&vir_port_meta, &mk);
    if (!cnt || *cnt == 0) return 0;
    __u32 n = *cnt;
    if (n > VIR_PORT_MAX) n = VIR_PORT_MAX;

    __u16 dport_h = bpf_ntohs(dst_port_be);
    for (__u32 i = 0; i < VIR_PORT_MAX; i++) {
        if (i >= n) return 0;
        __u32 k = i;
        struct vir_port_rule *r = bpf_map_lookup_elem(&vir_port_rules, &k);
        if (!r || r->protocol == 0) continue;
        if (r->protocol != protocol) continue;
        if (r->dst_ip != 0 && r->dst_ip != dst_ip) continue;
        if (dport_h < r->start_port || dport_h > r->end_port) continue;

        __builtin_memset(out, 0, sizeof(*out));
        out->ip_mod_enable   = (r->new_dst_ip != 0);
        out->new_dst_ip      = r->new_dst_ip;
        out->port_mod_enable = (!r->keep_port && r->redirect_port != 0);
        out->new_dst_port    = bpf_htons(r->redirect_port);
        return 1;
    }
    return 0;
}

// XDP program for ingress packet processing
SEC("xdp")
int xdp_packet_filter(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Debug: count packets reaching XDP
    __u32 k0 = 0;
    __u64 *c0 = bpf_map_lookup_elem(&debug_stats, &k0);
    if (c0) (*c0)++;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    // IPv6 对内通信审计：只读识别 TCP SYN 到业务端口；不改变现有 IPv6 透传行为。
    // 说明：仅处理无扩展头或 nexthdr 直接为 TCP 的报文（覆盖绝大多数 TCP/IPv6 流量）。
    if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > data_end) return XDP_PASS;
        if (ip6->nexthdr == IPPROTO_TCP) {
            struct tcphdr *tcp6 = (void *)(ip6 + 1);
            if ((void *)(tcp6 + 1) > data_end) return XDP_PASS;
            __u8 flags6 = *((__u8 *)tcp6 + 13);
            if ((flags6 & 0x12) == 0x02) {
                __u32 lk = 0;
                __u32 *sw = bpf_map_lookup_elem(&netlog_switch, &lk);
                if (sw && (*sw & 1)) {
                    __u32 mk = 0;
                    __u32 *cnt = bpf_map_lookup_elem(&business_ports_meta, &mk);
                    if (cnt && *cnt > 0) {
                        __u16 hp = bpf_ntohs(tcp6->dest);
                        __u8 *hit = bpf_map_lookup_elem(&business_ports, &hp);
                        if (hit) {
                            __u8 s[16], d[16], empty[16];
                            __builtin_memcpy(s, &ip6->saddr, 16);
                            __builtin_memcpy(d, &ip6->daddr, 16);
                            if (mark_netlog_first(AF_INET6, s, d, tcp6->source, tcp6->dest)) {
                                __builtin_memset(empty, 0, sizeof(empty));
                                send_netlog_event(3, 0, AF_INET6, s, d,
                                                  tcp6->source, tcp6->dest, empty);
                            }
                        }
                    }
                }
            }
        }
        return XDP_PASS;
    }

    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = (void *)eth + sizeof(*eth);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;

    __u8 protocol = ip->protocol;
    __u32 src_ip = ip->saddr;
    __u32 dst_ip = ip->daddr;

    // 0. 源地址阻断（对齐驱动 PRE_ROUTING block_saddr，协议无关）
    //    计数门控：未配置阻断策略时只花一次 ARRAY 读，不做 HASH 查询
    {
        __u32 mk = 0;
        __u32 *scnt = bpf_map_lookup_elem(&saddr_block_meta, &mk);
        if (scnt && *scnt > 0) {
            __u8 *sb = bpf_map_lookup_elem(&saddr_block_rules, &src_ip);
            if (sb && *sb) {
                __u32 k12 = 12;
                __u64 *c12 = bpf_map_lookup_elem(&debug_stats, &k12);
                if (c12) (*c12)++;
                send_network_event(protocol, src_ip, dst_ip, 0, 0, 0x80);
                return XDP_DROP;
            }
        }
    }

    // Debug: count IP packets
    __u32 k1 = 1;
    __u64 *c1 = bpf_map_lookup_elem(&debug_stats, &k1);
    if (c1) (*c1)++;

    if (protocol != 6 && protocol != 17) return XDP_PASS;

    // Debug: count TCP/UDP
    __u32 k2 = 2;
    __u64 *c2 = bpf_map_lookup_elem(&debug_stats, &k2);
    if (c2) (*c2)++;

    __u16 src_port = 0, dst_port = 0;
    __u8 tcp_is_syn = 0;
    void *l4_hdr = (void *)ip + (ip->ihl * 4);

    if (protocol == 6) {
        struct tcphdr *tcp = l4_hdr;
        if ((void *)(tcp + 1) > data_end) return XDP_PASS;
        src_port = tcp->source;
        dst_port = tcp->dest;

        // 记录是否 SYN（无 ACK），供对内通信用；不改动任何转发逻辑
        __u8 flags_byte = *((__u8 *)tcp + 13);
        tcp_is_syn = ((flags_byte & 0x12) == 0x02);

        // Debug: count TCP SYN to dst_port 30002 (12917)
        if (dst_port == 12917) {
            __u32 k11 = 11;
            __u64 *c11 = bpf_map_lookup_elem(&debug_stats, &k11);
            if (c11) (*c11)++;
        }
    } else {
        struct udphdr *udp = l4_hdr;
        if ((void *)(udp + 1) > data_end) return XDP_PASS;
        src_port = udp->source;
        dst_port = udp->dest;
    }

    // 1. Check block rules
    __u16 block_key = bpf_ntohs(dst_port);
    __u8 *blocked = bpf_map_lookup_elem(&block_rules, &block_key);
    if (blocked && *blocked) {
        // Debug: count blocked
        __u32 k3 = 3;
        __u64 *c3 = bpf_map_lookup_elem(&debug_stats, &k3);
        if (c3) (*c3)++;
        // [removed bpf_printk]
        // [removed bpf_printk]
        send_network_event(protocol, src_ip, dst_ip, src_port, dst_port, 0x80);
        return XDP_DROP;
    }

    // 1a. 对内通信审计：外部 SYN 打向本机业务端口（LISTEN/DNAT/docker）时上报。
    //     只读检查，成功与否都不改变后续转发/改写/拦截逻辑。
    if (protocol == 6 && tcp_is_syn) {
        __u32 lk = 0;
        __u32 *sw = bpf_map_lookup_elem(&netlog_switch, &lk);
        if (sw && (*sw & 1)) {
            __u32 mk = 0;
            __u32 *cnt = bpf_map_lookup_elem(&business_ports_meta, &mk);
            if (cnt && *cnt > 0) {
                __u16 hp = bpf_ntohs(dst_port);
                __u8 *hit = bpf_map_lookup_elem(&business_ports, &hp);
                if (hit) {
                    __u8 s[16], d[16], empty[16];
                    __builtin_memset(s, 0, sizeof(s));
                    __builtin_memset(d, 0, sizeof(d));
                    __builtin_memcpy(s, &src_ip, 4);
                    __builtin_memcpy(d, &dst_ip, 4);
                    if (mark_netlog_first(AF_INET, s, d, src_port, dst_port)) {
                        __builtin_memset(empty, 0, sizeof(empty));
                        send_netlog_event(3, 0, AF_INET, s, d, src_port, dst_port, empty);
                    }
                }
            }
        }
    }

    // 2. Try find mod rule (Ingress = 1)，miss 时回退虚开端口区间表
    struct pkt_mod_value vr_val;
    __u8 is_vir_port = 0;
    struct pkt_mod_value *rule = find_net_rule(protocol, 1, dst_ip, src_port, dst_port);
    if (!rule) {
        if (find_vir_port_rule(protocol, dst_ip, dst_port, &vr_val)) {
            rule = &vr_val;
            is_vir_port = 1;
        }
    }
    if (!rule) {
        // Debug: count no rule found
        __u32 k4 = 4;
        __u64 *c4 = bpf_map_lookup_elem(&debug_stats, &k4);
        if (c4) (*c4)++;
        // Try handle reverse traffic
        struct reverse_key r_key;
        __builtin_memset(&r_key, 0, sizeof(r_key));
        r_key.target_ip = src_ip;
        r_key.target_port = src_port;
        r_key.client_ip = dst_ip;
        r_key.client_port = dst_port;

        struct reverse_value *r_val = bpf_map_lookup_elem(&reverse_rules, &r_key);
        if (r_val) {
            // [removed bpf_printk]
            // [removed bpf_printk]
            // [removed bpf_printk]
            // Reverse mapping found - translate and pass
            if (protocol == 6) {
                struct tcphdr *tcp = l4_hdr;
                if ((void *)(tcp + 1) > data_end) return XDP_PASS;
                // Translate Source: target -> local
                csum_replace4(&tcp->check, src_ip, r_val->local_ip);
                csum_replace2(&tcp->check, src_port, r_val->local_port);
                tcp->source = r_val->local_port;
                // Translate Destination: agent -> client
                csum_replace4(&tcp->check, dst_ip, r_val->client_ip);
            } else {
                struct udphdr *udp = l4_hdr;
                if ((void *)(udp + 1) > data_end) return XDP_PASS;
                if (udp->check) {
                    csum_replace4(&udp->check, src_ip, r_val->local_ip);
                    csum_replace2(&udp->check, src_port, r_val->local_port);
                    csum_replace4(&udp->check, dst_ip, r_val->client_ip);
                }
                udp->source = r_val->local_port;
            }
            csum_replace4(&ip->check, src_ip, r_val->local_ip);
            ip->saddr = r_val->local_ip;
            csum_replace4(&ip->check, dst_ip, r_val->client_ip);
            ip->daddr = r_val->client_ip;
            // 反向回包同样需要改写 L2 并 TX，否则目的 MAC 仍是本机，回包发不出去
            return xdp_fib_tx(ctx, eth, protocol,
                              r_val->local_ip, r_val->local_port,
                              r_val->client_ip, r_val->client_port);
        }
        return XDP_PASS;
    }

    // Debug: count mod rule found
    __u32 k5 = 5;
    __u64 *c5 = bpf_map_lookup_elem(&debug_stats, &k5);
    if (c5) (*c5)++;

    // 2a. 纯虚开端口（无改写，蜜罐）：仅 TCP 回 SYN-ACK，让探测方以为端口开放。
    //     重定向/端口改写规则走下方正常转发，由真实后端响应，此处不处理。
    if (is_vir_port && !rule->ip_mod_enable && !rule->port_mod_enable && protocol == 6) {
        struct tcphdr *tcp = l4_hdr;
        if ((void *)(tcp + 1) > data_end) return XDP_PASS;
        __u8 tcp_flags = *((__u8 *)tcp + 13);
        if ((tcp_flags & 0x12) == 0x02) {
            // SYN：交换 L2/L3/L4 方向后回 SYN-ACK
            unsigned char mac_tmp[6];
            __builtin_memcpy(mac_tmp, eth->h_source, 6);
            __builtin_memcpy(eth->h_source, eth->h_dest, 6);
            __builtin_memcpy(eth->h_dest, mac_tmp, 6);

            // 交换 IP 源/目的（IP 头与 TCP 伪头校验和均不变）
            __u32 ip_tmp = ip->saddr;
            ip->saddr = ip->daddr;
            ip->daddr = ip_tmp;

            // 交换 TCP 源/目的端口（校验和不变）
            __u16 port_tmp = tcp->source;
            tcp->source = tcp->dest;
            tcp->dest = port_tmp;

            // flags: SYN -> SYN|ACK（按 16bit 字增量更新校验和）
            __u8 new_flags = 0x12;
            csum_replace2(&tcp->check, (__u16)tcp_flags << 8, (__u16)new_flags << 8);
            *((__u8 *)tcp + 13) = new_flags;

            // seq: 服务端 ISN；ack: client_seq + 1
            __u32 client_seq = tcp->seq;
            __u32 server_isn = dst_ip ^ src_ip ^ ((__u32)bpf_ntohs(dst_port) << 16) ^ (__u32)bpf_ntohs(src_port);
            csum_replace4(&tcp->check, client_seq, server_isn);
            tcp->seq = server_isn;

            __u32 ack_val = bpf_htonl(bpf_ntohl(client_seq) + 1);
            csum_replace4(&tcp->check, tcp->ack_seq, ack_val);
            tcp->ack_seq = ack_val;

            report_vir_port_once(protocol, src_ip, dst_ip, src_port, dst_port);
            return XDP_TX;
        }
        // 非 SYN 的 TCP 包：丢弃避免内核回 RST；按连接去重后仅首个包上报，
        // 兼容纯 ACK/FIN 扫描（无 SYN）也能被发现，同一连接不重复告警。
        report_vir_port_once(protocol, src_ip, dst_ip, src_port, dst_port);
        return XDP_DROP;
    }

    // [removed bpf_printk]
    // [removed bpf_printk]
    // [removed bpf_printk]

    // 3. Mod rule hit: Forward + SNAT
    __u32 target_ip = dst_ip;
    if (rule->ip_mod_enable && rule->new_dst_ip != 0) {
        target_ip = rule->new_dst_ip;
        // Debug: count IP modified (remote forward)
        __u32 k7 = 7;
        __u64 *c7 = bpf_map_lookup_elem(&debug_stats, &k7);
        if (c7) (*c7)++;
    }
    __u16 target_port = rule->port_mod_enable ? rule->new_dst_port : dst_port;

    // Determine SNAT IP
    __u32 new_src_ip = src_ip;
    if (rule->ip_mod_enable && rule->new_dst_ip != 0) {
        new_src_ip = dst_ip; // SNAT to local IP
    }

    /* Debug: 命中虚开/重定向策略后的改写明细 */
    if (rule->ip_mod_enable || rule->port_mod_enable) {
        // [removed bpf_printk]
        // [removed bpf_printk]
        if (rule->ip_mod_enable && rule->new_dst_ip != 0) {
            // [removed bpf_printk]
        }
    }

    // Store reverse mapping
    struct reverse_key rev_k;
    __builtin_memset(&rev_k, 0, sizeof(rev_k));
    rev_k.target_ip = target_ip;
    rev_k.target_port = target_port;
    rev_k.client_ip = new_src_ip;
    rev_k.client_port = src_port;

    struct reverse_value rev_v;
    __builtin_memset(&rev_v, 0, sizeof(rev_v));
    rev_v.local_ip = dst_ip;
    rev_v.local_port = dst_port;
    rev_v.client_ip = src_ip;
    rev_v.client_port = src_port;

    bpf_map_update_elem(&reverse_rules, &rev_k, &rev_v, BPF_ANY);

    // Apply modifications
    if (protocol == 6) {
        struct tcphdr *tcp = l4_hdr;
        if ((void *)(tcp + 1) > data_end) return XDP_PASS;
        
        // === TCP flags modification ===
        if (rule->tcp_flags_enable) {
            __u8 *flags_byte = (__u8 *)tcp + 13;
            __u8 old_flags = *flags_byte;
            __u8 new_flags = old_flags;
            
            // Set ECE flag if enabled
            if (rule->tcp_set_ecn_echo) {
                new_flags |= (1 << 6); // ECE bit (0x40)
            }
            // Set CWR flag if enabled
            if (rule->tcp_set_cwr) {
                new_flags |= (1 << 7); // CWR bit (0x80)
            }

            // Apply mask/value for flags if provided
            if (rule->tcp_flags_mask) {
                new_flags = (new_flags & ~rule->tcp_flags_mask) |
                            (rule->tcp_flags_value & rule->tcp_flags_mask);
            }

            // Update flags and checksum if changed
            if (old_flags != new_flags) {
                // [removed bpf_printk]
                // [removed bpf_printk]
                // [removed bpf_printk]
                csum_replace2(&tcp->check, old_flags, new_flags);
                *flags_byte = new_flags;
            }

            // Handle reserved bits (byte 12)
            if (rule->tcp_set_reserved) {
                __u8 *reserved_byte = (__u8 *)tcp + 12;
                *reserved_byte = (*reserved_byte & 0xF0) | 0x0F;
            } else if (rule->reserved_bits_mask) {
                __u8 *reserved_byte = (__u8 *)tcp + 12;
                __u8 old_res = *reserved_byte;
                __u8 new_res = (old_res & (~rule->reserved_bits_mask | 0xF0)) |
                              (rule->reserved_bits_value & rule->reserved_bits_mask & 0x0F);
                if (old_res != new_res) {
                    *reserved_byte = new_res;
                }
            }
        }

        // DNAT
        if (target_ip != dst_ip) {
            csum_replace4(&tcp->check, dst_ip, target_ip);
        }
        if (target_port != dst_port) {
            csum_replace2(&tcp->check, dst_port, target_port);
            tcp->dest = target_port;
        }
        // SNAT
        if (new_src_ip != src_ip) {
            csum_replace4(&tcp->check, src_ip, new_src_ip);
        }
    } else {
        struct udphdr *udp = l4_hdr;
        if ((void *)(udp + 1) > data_end) return XDP_PASS;
        if (udp->check) {
            if (target_ip != dst_ip) csum_replace4(&udp->check, dst_ip, target_ip);
            if (target_port != dst_port) csum_replace2(&udp->check, dst_port, target_port);
            if (new_src_ip != src_ip) csum_replace4(&udp->check, src_ip, new_src_ip);
        }
        udp->dest = target_port;
    }

    // Update IP header
    if (target_ip != dst_ip) {
        csum_replace4(&ip->check, dst_ip, target_ip);
        ip->daddr = target_ip;
    }
    if (new_src_ip != src_ip) {
        csum_replace4(&ip->check, src_ip, new_src_ip);
        ip->saddr = new_src_ip;
    }

    // Debug: count forwarded
    __u32 k6 = 6;
    __u64 *c6 = bpf_map_lookup_elem(&debug_stats, &k6);
    if (c6) (*c6)++;

    // 同一连接只上报一次（首个包），避免数据包/重传导致重复告警
    report_vir_port_once(protocol, src_ip, dst_ip, src_port, dst_port);
    // 显式改写 L2 并从入口网卡 TX 发出：generic XDP 下不能靠 XDP_PASS 交内核转发
    return xdp_fib_tx(ctx, eth, protocol,
                      new_src_ip, src_port, target_ip, target_port);
}

// TC classifier for egress (return traffic)
SEC("classifier")
int tc_packet_filter(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return TC_ACT_OK;

    __u8 protocol = ip->protocol;
    __u32 src_ip = ip->saddr;
    __u32 dst_ip = ip->daddr;
    __u16 src_port = 0, dst_port = 0;
    void *l4 = (void *)ip + (ip->ihl * 4);

    if (protocol == 6) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;
        src_port = tcp->source;
        dst_port = tcp->dest;
    } else if (protocol == 17) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end) return TC_ACT_OK;
        src_port = udp->source;
        dst_port = udp->dest;
    } else {
        return TC_ACT_OK;
    }

    // Check reverse mapping for return traffic
    struct reverse_key r_key;
    __builtin_memset(&r_key, 0, sizeof(r_key));
    r_key.target_ip = src_ip;
    r_key.target_port = src_port;
    r_key.client_ip = dst_ip;
    r_key.client_port = dst_port;

    struct reverse_value *r_val = bpf_map_lookup_elem(&reverse_rules, &r_key);
    if (r_val) {
        // [removed bpf_printk]
        // [removed bpf_printk]
        // [removed bpf_printk]
        // Translate source: target -> local
        // Translate destination: agent -> client
        if (protocol == 6) {
            struct tcphdr *tcp = l4;
            if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;
            // DNAT: change destination from agent IP to client IP
            csum_replace4(&tcp->check, dst_ip, r_val->client_ip);
            csum_replace2(&tcp->check, dst_port, r_val->client_port);
            tcp->dest = r_val->client_port;
            // SNAT: change source from target IP to local IP
            csum_replace4(&tcp->check, src_ip, r_val->local_ip);
            csum_replace2(&tcp->check, src_port, r_val->local_port);
            tcp->source = r_val->local_port;
        } else {
            struct udphdr *udp = l4;
            if ((void *)(udp + 1) > data_end) return TC_ACT_OK;
            if (udp->check) {
                csum_replace4(&udp->check, dst_ip, r_val->client_ip);
                csum_replace2(&udp->check, dst_port, r_val->client_port);
                csum_replace4(&udp->check, src_ip, r_val->local_ip);
                csum_replace2(&udp->check, src_port, r_val->local_port);
            }
            udp->dest = r_val->client_port;
            udp->source = r_val->local_port;
        }
        // Update IP header
        csum_replace4(&ip->check, dst_ip, r_val->client_ip);
        ip->daddr = r_val->client_ip;
        csum_replace4(&ip->check, src_ip, r_val->local_ip);
        ip->saddr = r_val->local_ip;
    }

    // === Apply packet modification rules for egress traffic ===
    // Find rule for egress direction (direction=2)
    struct pkt_mod_value *rule = find_net_rule(protocol, 2, dst_ip, src_port, dst_port);
    if (!rule) {
        // Try direction=0 (any)
        rule = find_net_rule(protocol, 0, dst_ip, src_port, dst_port);
    }

    if (rule && protocol == 6) {
        // [removed bpf_printk]
        // [removed bpf_printk]
        // [removed bpf_printk]
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;

        // === TCP flags modification ===
        if (rule->tcp_flags_enable) {
            __u8 *flags_byte = (__u8 *)tcp + 13;
            __u8 old_flags = *flags_byte;
            __u8 new_flags = old_flags;
            
            // Set ECE flag if enabled
            if (rule->tcp_set_ecn_echo) {
                new_flags |= (1 << 6); // ECE bit (0x40)
            }
            // Set CWR flag if enabled
            if (rule->tcp_set_cwr) {
                new_flags |= (1 << 7); // CWR bit (0x80)
            }
            
            // Apply mask/value for flags if provided
            if (rule->tcp_flags_mask) {
                new_flags = (new_flags & ~rule->tcp_flags_mask) |
                            (rule->tcp_flags_value & rule->tcp_flags_mask);
            }
            
            // Update flags and checksum if changed
            if (old_flags != new_flags) {
                // [removed bpf_printk]
                // [removed bpf_printk]
                // [removed bpf_printk]
                csum_replace2(&tcp->check, old_flags, new_flags);
                *flags_byte = new_flags;
            }

            // Handle reserved bits (byte 12)
            if (rule->tcp_set_reserved) {
                __u8 *reserved_byte = (__u8 *)tcp + 12;
                *reserved_byte = (*reserved_byte & 0xF0) | 0x0F;
            } else if (rule->reserved_bits_mask) {
                __u8 *reserved_byte = (__u8 *)tcp + 12;
                __u8 old_res = *reserved_byte;
                __u8 new_res = (old_res & (~rule->reserved_bits_mask | 0xF0)) |
                              (rule->reserved_bits_value & rule->reserved_bits_mask & 0x0F);
                if (old_res != new_res) {
                    *reserved_byte = new_res;
                }
            }
        }
    }

    return TC_ACT_OK;
}

// Cgroup hook for local connect() interception
SEC("cgroup/connect4")
int enforce_connect4(struct bpf_sock_addr *ctx) {
    if (ctx->family != 2) return 1; // AF_INET

    __u32 dst_ip = ctx->user_ip4;
    __u16 dst_port = ctx->user_port;
    __u8 protocol = (ctx->type == 1) ? 6 : 17; // SOCK_STREAM -> TCP

    // Match rules (direction=0 any, or direction=2 egress, or direction=1 ingress)
    struct pkt_mod_value *rule = find_net_rule(protocol, 0, dst_ip, 0, dst_port);
    if (!rule) {
        rule = find_net_rule(protocol, 2, dst_ip, 0, dst_port);
    }
    if (!rule) {
        rule = find_net_rule(protocol, 1, dst_ip, 0, dst_port);
    }

    if (rule) {
        // [removed bpf_printk]
        // [removed bpf_printk]
        if (rule->port_mod_enable && rule->new_dst_port) {
            ctx->user_port = rule->new_dst_port;
        }
        if (rule->ip_mod_enable && rule->new_dst_ip) {
            ctx->user_ip4 = rule->new_dst_ip;
        }
    }

    return 1;
}

// ── 对外通信审计（kprobe，不挂 cgroup、不改连接）──
// tcp_connect: 本机发起 connect、已选好源端口，外发 SYN 即上报（对齐驱动 netdos_tcp_out）。

static __always_inline int conn_key_from_sk(struct sock *sk, struct conn_key *ck) {
    __builtin_memset(ck, 0, sizeof(*ck));
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET && family != AF_INET6)
        return 0;
    ck->family = family;

    if (family == AF_INET) {
        __u32 s = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        __u32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __builtin_memcpy(ck->saddr, &s, 4);
        __builtin_memcpy(ck->daddr, &d, 4);
    } else {
        struct in6_addr v6;
        BPF_CORE_READ_INTO(&v6, sk, __sk_common.skc_v6_rcv_saddr);
        __builtin_memcpy(ck->saddr, &v6, 16);
        BPF_CORE_READ_INTO(&v6, sk, __sk_common.skc_v6_daddr);
        __builtin_memcpy(ck->daddr, &v6, 16);
    }

    __u16 lport = BPF_CORE_READ(sk, __sk_common.skc_num);
    ck->src_port = bpf_htons(lport);
    ck->dst_port = BPF_CORE_READ(sk, __sk_common.skc_dport);
    ck->protocol = IPPROTO_TCP;
    return 1;
}

// 只统计“对外”，跳过本机回环（IPv4 127/8、IPv6 ::1）
static __always_inline int is_loopback_be(__u32 ip_be) {
    return (bpf_ntohl(ip_be) >> 24) == 127;
}

static __always_inline int is_loopback_v6(const __u8 *a) {
#pragma unroll
    for (int i = 0; i < 15; i++) {
        if (a[i] != 0)
            return 0;
    }
    return a[15] == 1;
}

static __always_inline int is_loopback_addr(__u8 family, const __u8 *a) {
    if (family == AF_INET) {
        __u32 ip;
        __builtin_memcpy(&ip, a, 4);
        return is_loopback_be(ip);
    }
    if (family == AF_INET6)
        return is_loopback_v6(a);
    return 0;
}

SEC("kprobe/tcp_connect")
int netlog_tcp_connect(struct pt_regs *ctx) {
    __u32 zero = 0;
    __u32 *sw = bpf_map_lookup_elem(&netlog_switch, &zero);
    if (!sw || !(*sw & 2))
        return 0;

    struct sock *sk = (struct sock *)kprobe_parm1(ctx);
    if (!sk)
        return 0;

    struct conn_key ck;
    if (!conn_key_from_sk(sk, &ck))
        return 0;
    if (is_loopback_addr(ck.family, ck.saddr) || is_loopback_addr(ck.family, ck.daddr))
        return 0;
    if (is_server_ip(ck.family, ck.daddr))
        return 0;

    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u8 comm[16];
    __builtin_memset(comm, 0, sizeof(comm));
    bpf_get_current_comm(comm, sizeof(comm));

    // 与驱动 netdos_tcp_out 一致：外发 SYN 即上报，不等待 SYN-ACK
    send_netlog_event(2, pid, ck.family, ck.saddr, ck.daddr,
                      ck.src_port, ck.dst_port, comm);
    return 0;
}
