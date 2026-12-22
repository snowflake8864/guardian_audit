#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

// ===== Maps (independent for file_agent) =====

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u8);
} feature_switches SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u8);
} global_modes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} event_ringbuf SEC(".maps");

struct event_meta {
    __u32 parent_dev;
    __u8 has_full;
    __u8 _pad[3];
    __u64 parent_ino;
};

#define FILE_NAME_MAX 256
struct file_name_key {
    __u64 dir_dev;
    __u64 dir_ino;
    char name[FILE_NAME_MAX];
};

struct path_buffer {
    char buf[256];
    char full[256];
    struct event_meta meta;
    struct file_name_key name_key;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct path_buffer);
} path_scratch SEC(".maps");

struct dir_key {
    __u64 dev;
    __u64 inode;
};

struct dir_policy {
    __u8 ops_mask;
    __u8 action;
    __u8 mode;
    __u8 recursive;
    __u8 filter_type;
    __u8 suffix_count;
    __u8 trust_rule;    // 0=无；否则为 TPNC 规则号(1..64)
    __u8 reserved[1];
    __u8 suffixes[8][8];
    __u8 exact_filename[32];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct dir_key);
    __type(value, struct dir_policy);
} dir_policies SEC(".maps");

// 动态继承表：vfs_mkdir kprobe/kretprobe 在受保护目录下新建子目录时写入，
// 让新建目录的直接父目录查找也能命中策略。策略刷新时由用户态清空。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, struct dir_key);
    __type(value, struct dir_policy);
} dir_policies_dynamic SEC(".maps");

// vfs_mkdir 入口参数暂存：kprobe 在入口读 dir/dentry，kretprobe 在返回时取用。
// kretprobe 的 pt_regs 中参数寄存器已被函数体改写，不能直接 PT_REGS_PARM*。
struct vfs_mkdir_args {
    __u64 dentry;
    __u64 dev;
    __u64 inode;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u64);
    __type(value, struct vfs_mkdir_args);
} vfs_mkdir_args SEC(".maps");

// 祖先目录的聚合守卫：覆盖该祖先的所有目录策略合并后的结果。
// 严格语义：只有对每条“要求阻断 rename”的覆盖策略都受信任，进程才被放行。
// block_inherit 表示该策略 mode=0（跟随全局模式），运行时再结合 global_modes 求值。
#define AG_UNTRUST_ALWAYS  0x01
#define AG_UNTRUST_INHERIT 0x02
struct ancestor_guard {
    __u8 block_always;    // 存在 rename+deny+mode=protect 的覆盖策略
    __u8 block_inherit;   // 存在 rename+deny+mode=follow-global 的覆盖策略
    __u8 mon_always;      // 存在 rename 只告警的覆盖策略（mode=monitor 或 action=allow）
    __u8 flags;           // AG_UNTRUST_*：对应类别存在 trust_rule=0（不可豁免）
    __u32 pad;
    __u64 trust_always;   // block_always 类别需要的 TPNC 位集合
    __u64 trust_inherit;  // block_inherit 类别需要的 TPNC 位集合
};

// 防篡改目录策略路径的祖先目录 inode → 聚合守卫。
// 由用户态下发时按路径向上 stat 播种；仅 rename 目标为目录时查，
// 避免 mv 祖先目录把整棵受保护子树带走而漏判。
// 注意不能直接复用 dir_policies：那张表在 file_open/create/unlink 里按父目录查，
// 把祖先塞进去会连累这些目录下的普通文件操作。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct dir_key);
    __type(value, struct ancestor_guard);
} dir_policy_ancestors SEC(".maps");

// 全局信任目录（TDir_rule/type=0）：key 为目录 (dev,inode)，
// value=1 表示信任整个子树，value=0 只信任直接位于该目录的对象。
// 命中时优先于防篡改/勒索/自保规则直接放行（不告警、不拦截）。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, struct dir_key);
    __type(value, __u8);
} trusted_dirs SEC(".maps");

// 信任目录条目数：为 0 时跳过整条检查链，避免热路径上的 hash miss 开销。
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} trusted_dir_count SEC(".maps");

// 具体文件防篡改策略：key 为文件自身 (dev,inode)，value 与 dir_policy 相同。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct dir_key);
    __type(value, struct dir_policy);
} file_policies SEC(".maps");

// 具体文件策略的“父目录 + 文件名”兜底：文件删除后同名重建时 inode 会变，
// 通过该表仍能命中。key 以父目录 (dev,inode) + 完整文件名定位。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct file_name_key);
    __type(value, struct dir_policy);
} file_name_policies SEC(".maps");

// file_name_policies 是否有有效条目，避免没有具体文件策略时做无意义的
// 文件名读取和 hash 查询。
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} file_name_policy_count SEC(".maps");

// 防篡改信任进程：key 为进程 exe (dev,inode)，value 为 TPNC 规则号位图。
struct tamper_proc_key {
    __u32 dev;
    __u64 inode;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct tamper_proc_key);
    __type(value, __u64);
} tamper_trusted SEC(".maps");

// Agent PID allowlist: when self_protect_switch is on, agent's own
// file operations (e.g. writing config/net_info.ini) should not be
// blocked by the self-protection dir_policy entries.
// [0] = MagicArmor_0 itself
// [1] = MagicArmorAgent (agent manager, writes /opt/osec/log/agent.log)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u32);
} agent_pids SEC(".maps");

// 自保专用目录保护规则值：与 DPI dir_policies（防篡改/勒索）完全独立。
// whole_dir=1 表示保护整个目录子树；否则按 prefixes[] 匹配叶子文件名前缀。
struct self_protect_rule {
    __u8 whole_dir;
    __u8 prefix_count;
    char prefixes[2][16];   // 如 "osec." / "agent_manager."
};

// 自保专用目录保护表：write_self_protection 在自保开启时填充、关闭时清空。
// 不依赖 file_switch，也不与 dir_policies 混用。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16);
    __type(key, struct dir_key);
    __type(value, struct self_protect_rule);
} self_protect_dirs SEC(".maps");

// ===== 勒索防护（exiport / lesuo） =====
// 与 dir_policies 的目录 inode 策略不同，勒索防护是“全局文件后缀”规则，
// 对应驱动 dpi 的 type=1（lesuo）+ action=3（include file）。
#define MAX_EXTORT_RULES 32
#define MAX_EXTORT_SUFFIX 16

// 全局后缀表：key 为“最后一个 '.' 之后、右侧补 0 到 16 字节”的后缀，
// value 为规则索引（信任位图位号）。BPF 里只做一次 hash 查找，避免遍历规则表。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, char[MAX_EXTORT_SUFFIX]);
    __type(value, __u32);
} extort_suffixes SEC(".maps");

// 目录型勒索规则：规则目录及其子目录（用户态预展开）的 inode → 规则索引。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct dir_key);
    __type(value, __u32);
} extort_dirs SEC(".maps");

// 目录型勒索的动态继承表（与 dir_policies_dynamic 同理）。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct dir_key);
    __type(value, __u32);
} extort_dirs_dynamic SEC(".maps");

// 目录型规则路径的祖先目录 inode → 覆盖该祖先的规则位图（1u32 << 规则位号）。
// 由用户态下发策略时按路径向上 stat 播种，仅 rename 目标为目录时查，
// 避免 mv 祖先目录把受保护子树整体带走而漏判。
// 严格语义：进程必须对位图中的每条规则都受信任，才允许移动该祖先。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct dir_key);
    __type(value, __u32);
} extort_dir_ancestors SEC(".maps");

// [0]=启用(EXTORTION_SWITCH), [1]=拦截模式(EXTORTION_PROTECT)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u8);
} extort_switches SEC(".maps");

// 勒索信任进程：key 为进程可执行文件 (dev,inode)，value 为允许的规则索引位图。
// 由用户态把 TPNC 中的 MD5 翻译成 inode 后写入；驱动侧是 find_true_process(md5, tpnc, 99)。
struct extort_proc_key {
    __u32 dev;
    __u64 inode;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct extort_proc_key);
    __type(value, __u32);
} extort_trusted SEC(".maps");

// ===== Constants =====
#define EVENT_FILE 1
#define EVENT_SELF_PROTECT 4
#define EVENT_EXTORT 5
// Mode constants (match Rust: mode.as_u8() + 1)
// Rust: Monitor=0, Protect=1 -> +1 -> Monitor=1, Protect=2
#define MODE_MONITOR 1
#define MODE_PROTECT 2
#define ACTION_ALLOW 0
#define ACTION_DENY 1
#define FEATURE_FILE 0
#define FEATURE_DIR_GUARD 2  // feature_switches[2]：0=目录不受防篡改约束（默认），1=按策略操作位管控
#define FILTER_NONE 0
#define FILTER_SUFFIX 1
#define FILTER_EXCLUDE_SUFFIX 2
#define FILTER_EXACT_MATCH 3

#ifndef O_CREAT
#define O_CREAT       0x40
#define O_RDONLY      0x00
#define O_WRONLY      0x01
#define O_RDWR        0x02
#define O_ACCMODE     0x03
#define O_TRUNC       0x200
#endif

#ifndef S_IFMT
#define S_IFMT        0xF000
#define S_IFDIR       0x4000
#endif

#ifndef EPERM
#define EPERM 1
#endif

#define OP_READ    1
#define OP_WRITE   2
#define OP_MODIFY  4
#define OP_CREATE  8
#define OP_DELETE  16
#define OP_RENAME  32

// include/linux/fs.h: set on file->f_mode by lookup_open() when this open
// actually created the file. Stable across kernels (4.19-6.12: 1 << 20).
#ifndef FMODE_CREATED
#define FMODE_CREATED 0x100000
#endif

// ===== Helper Structures =====
struct unified_event {
    __u8 type;      // EVENT_FILE(1)
    __u8 op_type;   // OP_READ|OP_WRITE|OP_CREATE|OP_DELETE bitmask
    __u8 blocked;   // 1=拦截, 0=监控
    __u8 _pad;      // 对齐到 32bit
    __u32 pid;
    __u32 uid;
    __u32 parent_dev;   // 父目录 dev（用户态编码），用于 userspace 补全路径
    __u32 _pad2;
    __u64 parent_ino;   // 父目录 inode
    __u32 exe_dev;      // 当前进程可执行文件 dev
    __u32 _pad3;
    __u64 exe_ino;      // 当前进程可执行文件 inode（用于上报进程 MD5）
    char comm[16];
    char path[256];
    char cmdline[256];  // 当前进程 argv（NUL 分隔），事件发生时由 BPF 拷贝
    char cwd[256];      // 当前进程 cwd 全路径，事件发生时由 BPF 拷贝
};

// ===== Helper Functions =====

static __noinline void send_monitor_event_impl(__u8 type, const char *path, __u8 blocked,
                                              __u8 op_type, const struct event_meta *meta);

static __always_inline void send_monitor_event(struct path_buffer *scratch, __u8 type,
                                               const char *path, __u8 blocked, __u8 op_type,
                                               __u32 parent_dev, __u64 parent_ino) {
    scratch->meta.parent_dev = parent_dev;
    scratch->meta.parent_ino = parent_ino;
    send_monitor_event_impl(type, path, blocked, op_type, &scratch->meta);
}

static __always_inline __u64 kernel_dev_to_user(dev_t kdev);

static __noinline void send_monitor_event_impl(__u8 type, const char *path, __u8 blocked,
                                              __u8 op_type, const struct event_meta *meta) {
    struct unified_event *e = bpf_ringbuf_reserve(&event_ringbuf, sizeof(*e), 0);
    if (!e) return;

    e->type = type;
    e->op_type = op_type;
    e->blocked = blocked;
    e->_pad = 0;
    e->_pad2 = 0;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid();
    e->parent_dev = meta ? meta->parent_dev : 0;
    e->parent_ino = meta ? meta->parent_ino : 0;
    e->exe_dev = 0;
    e->exe_ino = 0;
    e->_pad3 = 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        struct file *exe = BPF_CORE_READ(task, mm, exe_file);
        if (exe) {
            struct inode *exe_inode = BPF_CORE_READ(exe, f_inode);
            if (exe_inode) {
                dev_t exe_kdev = BPF_CORE_READ(exe_inode, i_sb, s_dev);
                e->exe_dev = (__u32)kernel_dev_to_user(exe_kdev);
                e->exe_ino = BPF_CORE_READ(exe_inode, i_ino);
            }
        }
    }

    __builtin_memset(e->cmdline, 0, sizeof(e->cmdline));
    // e->cwd 保持清零：内核 6.4+ 的 bpf_d_path 要求 trusted 指针，而
    // bpf_get_current_task_btf()->fs 在 verifier 中是 untrusted_ptr_fs_struct，
    // 直接传入会被拒绝（aarch64 + 6.8 内核即此情况）。cwd 由用户态回退到
    // /proc/<pid>/cwd 解析，见 ebpf_backend::resolve_path_via_cmdline。
    __builtin_memset(e->cwd, 0, sizeof(e->cwd));
    if (task) {
        unsigned long arg_start = BPF_CORE_READ(task, mm, arg_start);
        unsigned long arg_end = BPF_CORE_READ(task, mm, arg_end);
        if (arg_start && arg_end > arg_start) {
            unsigned long avail = arg_end - arg_start;
            __u32 len = (__u32)sizeof(e->cmdline) - 1;
            if (avail < (unsigned long)(sizeof(e->cmdline) - 1)) {
                len = (__u32)avail;
            }
            bpf_probe_read_user(e->cmdline, len, (void *)arg_start);
        }
    }

    if (path) {
        // 单次 helper copy，避免 256B memcpy 在每个调用点展开导致 verifier 膨胀。
        bpf_probe_read_kernel_str(e->path, sizeof(e->path), path);
    }

    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

static __noinline void send_monitor_event_impl_nocwd(__u8 type, const char *path, __u8 blocked,
                                                     __u8 op_type, const struct event_meta *meta) {
    struct unified_event *e = bpf_ringbuf_reserve(&event_ringbuf, sizeof(*e), 0);
    if (!e) return;

    e->type = type;
    e->op_type = op_type;
    e->blocked = blocked;
    e->_pad = 0;
    e->_pad2 = 0;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid();
    e->parent_dev = meta ? meta->parent_dev : 0;
    e->parent_ino = meta ? meta->parent_ino : 0;
    e->exe_dev = 0;
    e->exe_ino = 0;
    e->_pad3 = 0;
    __builtin_memset(e->cwd, 0, sizeof(e->cwd));
    __builtin_memset(e->cmdline, 0, sizeof(e->cmdline));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        struct file *exe = BPF_CORE_READ(task, mm, exe_file);
        if (exe) {
            struct inode *exe_inode = BPF_CORE_READ(exe, f_inode);
            if (exe_inode) {
                dev_t exe_kdev = BPF_CORE_READ(exe_inode, i_sb, s_dev);
                e->exe_dev = (__u32)kernel_dev_to_user(exe_kdev);
                e->exe_ino = BPF_CORE_READ(exe_inode, i_ino);
            }
        }
        unsigned long arg_start = BPF_CORE_READ(task, mm, arg_start);
        unsigned long arg_end = BPF_CORE_READ(task, mm, arg_end);
        if (arg_start && arg_end > arg_start) {
            unsigned long avail = arg_end - arg_start;
            __u32 len = (__u32)sizeof(e->cmdline) - 1;
            if (avail < (unsigned long)(sizeof(e->cmdline) - 1)) {
                len = (__u32)avail;
            }
            bpf_probe_read_user(e->cmdline, len, (void *)arg_start);
        }
    }

    if (path) {
        bpf_probe_read_kernel_str(e->path, sizeof(e->path), path);
    }
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

static __always_inline void send_monitor_event_nocwd(struct path_buffer *scratch, __u8 type,
                                                     const char *path, __u8 blocked, __u8 op_type,
                                                     __u32 parent_dev, __u64 parent_ino) {
    scratch->meta.parent_dev = parent_dev;
    scratch->meta.parent_ino = parent_ino;
    send_monitor_event_impl_nocwd(type, path, blocked, op_type, &scratch->meta);
}

static __always_inline __u64 kernel_dev_to_user(dev_t kdev) {
    unsigned int major = (kdev >> 20) & 0xFFF;
    unsigned int minor = kdev & 0xFFFFF;
    if (minor < 256) {
        return ((__u64)major << 8) | minor;
    } else {
        return ((__u64)major << 20) | minor;
    }
}

static __always_inline int feature_enabled(__u32 feature_idx) {
    __u8 *enabled = bpf_map_lookup_elem(&feature_switches, &feature_idx);
    return enabled && *enabled;
}

// Returns 1 if current process TGID matches the agent PID stored in
// agent_pids[0]. This allows the agent to bypass self-protection
// dir_policy rules when accessing its own files.
static __always_inline int is_agent_process() {
    __u32 my_tgid = bpf_get_current_pid_tgid() >> 32;
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        __u32 key = i;
        __u32 *trusted_pid = bpf_map_lookup_elem(&agent_pids, &key);
        if (trusted_pid && *trusted_pid != 0 && my_tgid == *trusted_pid) {
            return 1;
        }
    }
    return 0;
}

// 自保专用检查：从叶子 dentry 向上遍历父目录，命中 self_protect_dirs 则返回 1。
// 与 DPI dir_policies 完全独立，不依赖 file_switch。
static __always_inline int is_self_protect_violation(struct dentry *dentry, const char *leaf) {
    struct dentry *cur = BPF_CORE_READ(dentry, d_parent);
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        if (!cur) break;
        struct inode *inode = BPF_CORE_READ(cur, d_inode);
        if (inode) {
            struct dir_key key;
            dev_t kdev = BPF_CORE_READ(inode, i_sb, s_dev);
            key.dev = kernel_dev_to_user(kdev);
            key.inode = BPF_CORE_READ(inode, i_ino);

            struct self_protect_rule *rule = bpf_map_lookup_elem(&self_protect_dirs, &key);
            if (rule) {
                if (rule->whole_dir) {
                    return 1;
                }
                if (i == 0) {
                    #pragma unroll
                    for (int p = 0; p < 2; p++) {
                        if (p >= rule->prefix_count) break;
                        int match = 1;
                        #pragma unroll
                        for (int j = 0; j < 16; j++) {
                            char pc = rule->prefixes[p][j];
                            char lc = leaf[j];
                            if (pc == '\0') break;               // 前缀完全匹配
                            if (lc == '\0' || lc != pc) { match = 0; break; }
                        }
                        if (match) return 1;
                    }
                }
            }
        }
        cur = BPF_CORE_READ(cur, d_parent);
    }
    return 0;
}

// 全局信任目录判定：从 dentry 的父目录向上有界遍历（最多 8 层）。
// i==0 为直接父目录，命中即信任；更上层目录只有 value=whole_dir 时才信任。
static __noinline int is_trusted_path(struct dentry *dentry) {
    if (!dentry) return 0;
    __u32 zero = 0;
    __u32 *count = bpf_map_lookup_elem(&trusted_dir_count, &zero);
    if (!count || *count == 0) return 0;
    struct dentry *cur = BPF_CORE_READ(dentry, d_parent);
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        if (!cur) break;
        struct inode *inode = BPF_CORE_READ(cur, d_inode);
        if (inode) {
            struct dir_key key;
            dev_t kdev = BPF_CORE_READ(inode, i_sb, s_dev);
            key.dev = kernel_dev_to_user(kdev);
            key.inode = BPF_CORE_READ(inode, i_ino);
            __u8 *whole_dir = bpf_map_lookup_elem(&trusted_dirs, &key);
            if (whole_dir && (*whole_dir || i == 0)) return 1;
        }
        cur = BPF_CORE_READ(cur, d_parent);
    }
    return 0;
}

// 当前进程的可执行文件是否位于信任目录下（用于进程维度的信任）。
static __always_inline int is_current_exe_trusted(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task) return 0;
    struct file *exe = BPF_CORE_READ(task, mm, exe_file);
    if (!exe) return 0;
    struct dentry *dentry = BPF_CORE_READ(exe, f_path.dentry);
    return is_trusted_path(dentry);
}

static __always_inline __u8 resolve_mode(__u8 rule_mode, __u32 feature_idx) {
    // rule_mode: 0=use global, 1=monitor, 2=protect
    // Returns: MODE_MONITOR (1) or MODE_PROTECT (2)
    if (rule_mode == 2) {
        return MODE_PROTECT;  // 2
    }
    if (rule_mode == 1) {
        return MODE_MONITOR;  // 1
    }
    // rule_mode == 0, use global mode
    __u8 *global = bpf_map_lookup_elem(&global_modes, &feature_idx);
    if (global && *global == MODE_PROTECT) {
        return MODE_PROTECT;
    }
    return MODE_MONITOR;
}

// Optimized suffix check - inline simple version
static __noinline int check_suffix(const char *filename, const struct dir_policy *policy) {
    if (policy->filter_type == FILTER_NONE || policy->suffix_count == 0) {
        return 1;
    }
    
    // Find extension (last '.')
    int dot_pos = -1;
    #pragma unroll
    for (int i = 0; i < 32; i++) {
        if (filename[i] == '\0') break;
        if (filename[i] == '.') dot_pos = i;
    }
    
    if (dot_pos < 0) {
        return policy->filter_type == FILTER_EXCLUDE_SUFFIX ? 1 : 0;
    }
    
    // 后缀比较：与策略结构一致，最多 8 个后缀、每个 8 字节。
    char *ext = (char *)filename + dot_pos + 1;
    
    #pragma unroll
    for (int j = 0; j < 8; j++) {
        if (j >= policy->suffix_count) break;
        int match = 1;
        #pragma unroll
        for (int k = 0; k < 8; k++) {
            char e = ext[k];
            char s = policy->suffixes[j][k];
            if (e != s) { match = 0; break; }
            if (e == '\0' || s == '\0') break;
        }
        if (match) {
            return policy->filter_type == FILTER_SUFFIX ? 1 : 0;
        }
    }
    
    return policy->filter_type == FILTER_SUFFIX ? 0 : 1;
}

// Exact filename match check
static __always_inline int check_exact_match(const char *filename, const struct dir_policy *policy) {
    if (policy->filter_type != FILTER_EXACT_MATCH) {
        return 1;
    }
    
    int match = 1;
    #pragma unroll
    for (int i = 0; i < 32; i++) {
        char p = policy->exact_filename[i];
        char f = filename[i];
        // If both end at the same position, it's a match
        if (p == '\0' && f == '\0') {
            match = 1;
            break;
        }
        // If one ends but the other doesn't, no match
        if (p == '\0' || f == '\0') {
            match = 0;
            break;
        }
        // If characters differ, no match
        if (p != f) {
            match = 0;
            break;
        }
    }
    return match;
}

// 具体文件策略的“父目录 + 文件名”兜底查询：
// 文件被删除后同名重建时 inode 变化，inode 表会漏掉，这里按路径名重新命中。
static __always_inline int file_name_policies_enabled(void) {
    __u32 key = 0;
    __u32 *v = bpf_map_lookup_elem(&file_name_policy_count, &key);
    return v && *v;
}

static __noinline struct dir_policy *lookup_file_name_policy(
    struct path_buffer *scratch, struct dentry *dentry,
    __u32 parent_dev, __u64 parent_ino) {
    if (!file_name_policies_enabled()) return 0;

    struct file_name_key *key = &scratch->name_key;
    key->dir_dev = (__u64)parent_dev;
    key->dir_ino = parent_ino;
    __builtin_memset(key->name, 0, sizeof(key->name));
    const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);
    bpf_probe_read_kernel_str(key->name, sizeof(key->name), name_ptr);

    return bpf_map_lookup_elem(&file_name_policies, key);
}

// ===== 勒索防护 helpers =====

static __always_inline int extort_enabled(void) {
    __u32 key = 0;
    __u8 *v = bpf_map_lookup_elem(&extort_switches, &key);
    return v && *v;
}

static __always_inline int extort_protect_mode(void) {
    __u32 key = 1;
    __u8 *v = bpf_map_lookup_elem(&extort_switches, &key);
    return v && *v;
}

// 当前进程 exe 在 extort_trusted 中的规则位图；不在表中返回 NULL。
static __always_inline __u32 *extort_proc_mask(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task) return 0;
    struct file *exe = BPF_CORE_READ(task, mm, exe_file);
    if (!exe) return 0;
    struct inode *inode = BPF_CORE_READ(exe, f_inode);
    if (!inode) return 0;

    struct extort_proc_key key;
    dev_t kdev = BPF_CORE_READ(inode, i_sb, s_dev);
    key.dev = (__u32)kernel_dev_to_user(kdev);
    key.inode = BPF_CORE_READ(inode, i_ino);

    return bpf_map_lookup_elem(&extort_trusted, &key);
}

// 当前进程可执行文件是否在勒索信任进程表中，且允许 rule_idx 这个后缀规则。
static __always_inline int is_extort_trusted(__u32 rule_idx) {
    if (rule_idx >= MAX_EXTORT_RULES) return 0;
    // 信任目录下的进程：对所有勒索规则都视为信任进程。
    if (is_current_exe_trusted()) return 1;
    __u32 *mask = extort_proc_mask();
    if (!mask) return 0;
    return (*mask & (1u << rule_idx)) != 0;
}

// 祖先目录覆盖位图的严格信任判断：必须对覆盖该祖先的所有规则都受信任。
static __always_inline int extort_covering_trusted(__u32 covering) {
    if (is_current_exe_trusted()) return 1;
    __u32 *mask = extort_proc_mask();
    if (!mask) return 0;
    return (covering & ~(*mask)) == 0;
}

// 当前进程 exe 在 tamper_trusted 中的 TPNC 位图；不在表中返回 NULL。
static __always_inline __u64 *tamper_proc_mask(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task) return 0;
    struct file *exe = BPF_CORE_READ(task, mm, exe_file);
    if (!exe) return 0;
    struct inode *inode = BPF_CORE_READ(exe, f_inode);
    if (!inode) return 0;

    struct tamper_proc_key key;
    dev_t kdev = BPF_CORE_READ(inode, i_sb, s_dev);
    key.dev = (__u32)kernel_dev_to_user(kdev);
    key.inode = BPF_CORE_READ(inode, i_ino);

    return bpf_map_lookup_elem(&tamper_trusted, &key);
}

// 防篡改信任进程：当前 exe 的 TPNC 位图是否包含该策略的 trust_rule。
static __always_inline int is_tamper_trusted(const struct dir_policy *policy) {
    if (!policy) return 0;
    // 信任目录下的进程：对任何防篡改策略都视为信任进程（优先于 TPNC 位图）。
    if (is_current_exe_trusted()) return 1;
    if (policy->trust_rule == 0 || policy->trust_rule > 64) return 0;
    __u64 *mask = tamper_proc_mask();
    if (!mask) return 0;
    return (*mask & (1ULL << (policy->trust_rule - 1))) != 0;
}

// 叶子文件名后缀匹配：与 check_suffix 相同的正向扫描方式（verifier 友好）。
static __always_inline int extort_suffix_match(const char *filename, __u32 *matched_idx) {
    int dot_pos = -1;
    #pragma unroll
    for (int i = 0; i < 64; i++) {
        if (filename[i] == '\0') break;
        if (filename[i] == '.') dot_pos = i;
    }
    if (dot_pos < 0) return 0;

    char *ext = (char *)filename + dot_pos + 1;
    int ext_len = 0;
    #pragma unroll
    for (int j = 0; j < MAX_EXTORT_SUFFIX; j++) {
        if (ext[j] == '\0') break;
        ext_len++;
    }
    if (ext_len <= 0 || ext_len > MAX_EXTORT_SUFFIX) return 0;
    if (ext_len == MAX_EXTORT_SUFFIX && ext[MAX_EXTORT_SUFFIX] != '\0') return 0;

    char key[MAX_EXTORT_SUFFIX];
    #pragma unroll
    for (int j = 0; j < MAX_EXTORT_SUFFIX; j++) {
        key[j] = j < ext_len ? ext[j] : 0;
    }

    __u32 *idx = bpf_map_lookup_elem(&extort_suffixes, key);
    if (!idx) return 0;
    *matched_idx = *idx;
    return 1;
}

// 统一 LSM 返回值：显式分支返回常量，避免 clang 把 `cond ? -EPERM : 0`
// 优化成 `r6 = -r6`。后者在部分内核/clang 组合下会让 verifier 认为 R0
// 是 unknown scalar，从而报 "At program exit the register R0 has unknown
// scalar value should have been in [-4095, 0]"。
static __noinline int deny_ret(int block) {
    if (block) return -EPERM;
    return 0;
}

// 自保事件专用：从 dentry 向上收集父链，再自上而下拼出全路径。
// LSM inode_* 钩子只有 inode/dentry，没有 struct file，无法用 bpf_d_path；
// 且事件到用户态时进程可能已退出，/proc/<pid> 补全也会失败，必须在内核态生成。
// 只在自保命中时调用，不在文件热路径上。
static __noinline int self_protect_full_path(struct dentry *dentry, char *buf, __u32 buflen) {
    if (!dentry || buflen < 4) return 0;
    struct dentry *chain[8] = {};
    __u32 n = 0;
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        chain[i] = dentry;
        n++;
        struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
        if (!parent || parent == dentry) break;
        dentry = parent;
    }

    // 每段最多拷贝 63 字节；len 为 u32，所有写操作前都做常量上界检查，
    // 让 verifier 能证明 buf[pos] 落在缓冲区内。
    const __u32 limit = buflen > 254 ? 254 : buflen;
    __u32 pos = 0;
    buf[0] = '/';
    pos = 1;
    #pragma unroll
    for (int i = 7; i >= 0; i--) {
        if ((__u32)i >= n) continue;
        struct dentry *cur = chain[i];
        // 根 dentry 的名字是 "/"，跳过，否则会出现 "//"。
        if (cur == BPF_CORE_READ(cur, d_sb, s_root)) continue;
        const unsigned char *name = BPF_CORE_READ(cur, d_name.name);
        if (!name) continue;
        if (pos >= limit - 2) break;
        int ret = bpf_probe_read_kernel_str(buf + pos, 64, name);
        if (ret <= 1) continue;
        __u32 add = (__u32)ret - 1;
        if (add > 63) add = 63;
        if (pos + add >= limit - 1) break;
        pos += add;
        buf[pos] = '/';
        pos++;
    }
    if (pos > 1 && buf[pos - 1] == '/') pos--;
    buf[pos] = '\0';
    return pos;
}

// 仅在确认命中规则、需要上报时才生成全路径，避免每次 file_open 都走 bpf_d_path。
static __noinline int fill_full_path(struct path_buffer *scratch, struct file *file) {
    if (!file) return 0;
    if (scratch->meta.has_full) return 1;
    long plen = bpf_d_path(&file->f_path, scratch->full, sizeof(scratch->full));
    if (plen <= 0) return 0;
    scratch->meta.has_full = 1;
    return 1;
}

// 勒索防护检查：命中受保护后缀且当前进程不受信任时，
// protect 模式返回 -EPERM，monitor 模式只上报。目录本身不参与后缀匹配。
static __noinline int extort_check_impl(struct path_buffer *scratch, struct dentry *dentry,
                                       struct file *file, __u8 op_type) {
    // 全局信任目录优先：勒索检查完全跳过。
    if (is_trusted_path(dentry)) return 0;

    const char *filename = scratch->buf;
    __u32 parent_dev = scratch->meta.parent_dev;
    __u64 parent_ino = scratch->meta.parent_ino;

    if (!extort_enabled()) return 0;

    struct inode *inode = BPF_CORE_READ(dentry, d_inode);

    __u32 idx = 0;
    int matched = 0;

    if (inode) {
        umode_t mode = BPF_CORE_READ(inode, i_mode);
        if ((mode & S_IFMT) != S_IFDIR) {
            matched = extort_suffix_match(filename, &idx);
        }
    } else if (op_type == OP_CREATE) {
        // inode_create 阶段 dentry 还是 negative（尚无 inode），
        // 按待创建文件名做后缀匹配，才能在真正落盘前拦截。
        matched = extort_suffix_match(filename, &idx);
    }

    if (!matched && parent_ino != 0) {
        struct dir_key pk;
        pk.dev = parent_dev;
        pk.inode = parent_ino;
        __u32 *v = bpf_map_lookup_elem(&extort_dirs, &pk);
        if (!v) v = bpf_map_lookup_elem(&extort_dirs_dynamic, &pk);
        if (v) { idx = *v; matched = 1; }
    }
    if (!matched && inode) {
        struct dir_key tk;
        dev_t tkdev = BPF_CORE_READ(inode, i_sb, s_dev);
        tk.dev = kernel_dev_to_user(tkdev);
        tk.inode = BPF_CORE_READ(inode, i_ino);
        __u32 *v = bpf_map_lookup_elem(&extort_dirs, &tk);
        if (!v) v = bpf_map_lookup_elem(&extort_dirs_dynamic, &tk);
        if (v) { idx = *v; matched = 1; }
    }
    if (!matched && inode && op_type == OP_RENAME) {
        // 移动目录：若该目录是若干目录型规则的祖先（子树里含受保护内容），
        // 整棵子树会被一起带走。value 是覆盖该祖先的规则位图；
        // 严格模式：必须对所有覆盖规则都受信任才放行。
        umode_t dmode = BPF_CORE_READ(inode, i_mode);
        if ((dmode & S_IFMT) == S_IFDIR) {
            struct dir_key ak;
            dev_t adev = BPF_CORE_READ(inode, i_sb, s_dev);
            ak.dev = kernel_dev_to_user(adev);
            ak.inode = BPF_CORE_READ(inode, i_ino);
            __u32 *av = bpf_map_lookup_elem(&extort_dir_ancestors, &ak);
            if (av) {
                if (extort_covering_trusted(*av)) return 0;
                fill_full_path(scratch, file);
                const char *apath = scratch->meta.has_full ? scratch->full : 0;
                __u8 eprotect = extort_protect_mode();
                send_monitor_event(scratch, EVENT_EXTORT, apath ? apath : filename,
                                   eprotect ? 1 : 0, op_type, parent_dev, parent_ino);
                return deny_ret(eprotect);
            }
        }
    }

    if (!matched) return 0;
    if (is_extort_trusted(idx)) return 0;

    fill_full_path(scratch, file);
    const char *fullpath = scratch->meta.has_full ? scratch->full : 0;
    __u8 protect = extort_protect_mode();
    send_monitor_event(scratch, EVENT_EXTORT, fullpath ? fullpath : filename,
                       protect ? 1 : 0, op_type, parent_dev, parent_ino);
    return deny_ret(protect);
}

static __always_inline int extort_check(struct path_buffer *scratch, struct dentry *dentry,
                                       struct file *file, __u8 op_type,
                                       __u32 parent_dev, __u64 parent_ino) {
    scratch->meta.parent_dev = parent_dev;
    scratch->meta.parent_ino = parent_ino;
    scratch->meta.has_full = 0;
    return extort_check_impl(scratch, dentry, file, op_type);
}

// Look up the dir policy for a rename source/destination and return it
// only when the rule protects rename. 目录不看文件后缀/精确文件名过滤，
// 否则目录名不带 .txt 时改名/移出保护目录会被放行。
static __always_inline struct dir_policy *rename_lookup_policy(
    struct inode *dir, const char *filename, int is_dir) {
    if (!dir) return 0;
    struct dir_key key;
    dev_t kdev = BPF_CORE_READ(dir, i_sb, s_dev);
    key.dev = kernel_dev_to_user(kdev);
    key.inode = BPF_CORE_READ(dir, i_ino);
    struct dir_policy *policy = bpf_map_lookup_elem(&dir_policies, &key);
    if (!policy) policy = bpf_map_lookup_elem(&dir_policies_dynamic, &key);
    if (!policy) return 0;
    if (!(policy->ops_mask & OP_RENAME)) return 0;
    if (!is_dir) {
        if (!check_exact_match(filename, policy)) return 0;
        if (!check_suffix(filename, policy)) return 0;
    }
    return policy;
}

// ===== vfs_mkdir：新目录继承父目录的受保护状态 =====
// kretprobe 返回时 pt_regs 的参数寄存器已被函数体改写，不能直接用
// PT_REGS_PARM* 取 dir/dentry；入口 kprobe 先按 tid 暂存，返回 kretprobe 再取用。
static __always_inline void *vfs_mkdir_parm2(struct pt_regs *ctx) {
#if defined(__TARGET_ARCH_arm64)
    struct arm64_user_pt_regs {
        __u64 regs[31];
        __u64 sp;
        __u64 pc;
        __u64 pstate;
    };
    return (void *)((struct arm64_user_pt_regs *)ctx)->regs[1];
#else
    return (void *)PT_REGS_PARM2(ctx);
#endif
}

static __always_inline void *vfs_mkdir_parm3(struct pt_regs *ctx) {
#if defined(__TARGET_ARCH_arm64)
    struct arm64_user_pt_regs {
        __u64 regs[31];
        __u64 sp;
        __u64 pc;
        __u64 pstate;
    };
    return (void *)((struct arm64_user_pt_regs *)ctx)->regs[2];
#else
    return (void *)PT_REGS_PARM3(ctx);
#endif
}

SEC("kprobe/vfs_mkdir")
int trace_vfs_mkdir_entry(struct pt_regs *ctx) {
    struct inode *dir = (struct inode *)vfs_mkdir_parm2(ctx);
    struct dentry *dentry = (struct dentry *)vfs_mkdir_parm3(ctx);
    if (!dir || !dentry) return 0;

    struct vfs_mkdir_args args = {};
    args.dentry = (__u64)dentry;
    args.dev = kernel_dev_to_user(BPF_CORE_READ(dir, i_sb, s_dev));
    args.inode = BPF_CORE_READ(dir, i_ino);
    __u64 tid = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&vfs_mkdir_args, &tid, &args, BPF_ANY);
    return 0;
}

// vfs_mkdir 的返回值语义随内核版本变化：
//   <= 6.x : int，0=成功，-errno=失败
//   >= 7.x : struct dentry *，非空指针=成功，ERR_PTR(-errno)=失败
// 两种语义都要识别为"成功"，否则下面读取子目录 inode 的继承逻辑永远不执行。
static __always_inline int vfs_mkdir_succeeded(long ret) {
    if (ret == 0) return 1;        // 旧内核：int 0
    if (ret > 0) return 1;         // 指针型返回值（低地址，理论上不会出现）
    if (ret >= -4095L) return 0;   // -errno / ERR_PTR(-errno)
    return 1;                      // 内核态指针（>= 0xffff...）
}

SEC("kretprobe/vfs_mkdir")
int enforce_vfs_mkdir(struct pt_regs *ctx) {
#if defined(__TARGET_ARCH_arm64)
    struct arm64_user_pt_regs {
        __u64 regs[31];
        __u64 sp;
        __u64 pc;
        __u64 pstate;
    };
    long ret = (long)((struct arm64_user_pt_regs *)ctx)->regs[0];
#else
    long ret = (long)PT_REGS_RC(ctx);
#endif
    if (!vfs_mkdir_succeeded(ret)) return 0;

    __u64 tid = bpf_get_current_pid_tgid();
    struct vfs_mkdir_args *found = bpf_map_lookup_elem(&vfs_mkdir_args, &tid);
    if (!found) return 0;
    struct dentry *dentry = (struct dentry *)found->dentry;
    if (!dentry) return 0;
    // mkdir 成功后文件系统已实例化子目录 inode。
    struct inode *child = BPF_CORE_READ(dentry, d_inode);
    if (!child) return 0;
    if (is_agent_process()) return 0;
    if (is_trusted_path(dentry)) return 0;

    struct dir_key parent_key = { .dev = found->dev, .inode = found->inode };
    struct dir_key child_key = {
        .dev = kernel_dev_to_user(BPF_CORE_READ(child, i_sb, s_dev)),
        .inode = BPF_CORE_READ(child, i_ino),
    };
    if (child_key.inode == 0) return 0;

    // 防篡改：只有继承策略（recursive）才向子目录传播；静态表优先，其次动态表。
    // 直接把 map value 作为 update 的源，避免 100+ 字节的栈拷贝。
    struct dir_policy *policy = bpf_map_lookup_elem(&dir_policies, &parent_key);
    if (!policy) policy = bpf_map_lookup_elem(&dir_policies_dynamic, &parent_key);
    if (policy && policy->recursive) {
        bpf_map_update_elem(&dir_policies_dynamic, &child_key, policy, BPF_ANY);
    }

    // 目录型勒索：继承规则索引。
    __u32 *idx = bpf_map_lookup_elem(&extort_dirs, &parent_key);
    if (!idx) idx = bpf_map_lookup_elem(&extort_dirs_dynamic, &parent_key);
    if (idx) {
        __u32 rule = *idx;
        bpf_map_update_elem(&extort_dirs_dynamic, &child_key, &rule, BPF_ANY);
    }
    bpf_map_delete_elem(&vfs_mkdir_args, &tid);
    return 0;
}

// ===== LSM Hooks =====

SEC("lsm.s/file_open")
int BPF_PROG(enforce_file_open, struct file *file) {
    if (is_agent_process()) {
        return 0;
    }

    __u32 flags = BPF_CORE_READ(file, f_flags);
    __u32 acc_mode = flags & O_ACCMODE;
    __u8 op_type = 0;
    
    if (acc_mode == O_RDONLY) op_type = OP_READ;
    else if (acc_mode == O_WRONLY) op_type = OP_WRITE;
    else if (acc_mode == O_RDWR) op_type = OP_READ | OP_WRITE;
    
    if (op_type == 0) return 0;

    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    if (!dentry) return 0;

    // 全局信任目录优先：不告警、不拦截。
    if (is_trusted_path(dentry)) return 0;

    struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
    if (!parent) return 0;
    struct inode *parent_inode = BPF_CORE_READ(parent, d_inode);
    if (!parent_inode) return 0;

    struct dir_key key;
    dev_t kdev = BPF_CORE_READ(parent_inode, i_sb, s_dev);
    key.dev = kernel_dev_to_user(kdev);
    key.inode = BPF_CORE_READ(parent_inode, i_ino);
    __u32 parent_dev = (__u32)key.dev;
    __u64 parent_ino = key.inode;

    __u32 zero = 0;
    struct path_buffer *scratch = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!scratch) return 0;
    
    char *filename = scratch->buf;
    __builtin_memset(filename, 0, 64);
    const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);
    bpf_probe_read_kernel_str(filename, 64, name_ptr);

    // ★ 自保专用检查：写操作命中自保目录则拦截（独立于 file_switch）
    if (op_type & OP_WRITE) {
        if (is_self_protect_violation(dentry, filename)) {
            // bpf_printk("file_open: SELF_PROTECT BLOCK filename=%s", filename);
            self_protect_full_path(dentry, scratch->full, sizeof(scratch->full));
            send_monitor_event(scratch, EVENT_SELF_PROTECT, scratch->full, 1, op_type,
                               parent_dev, parent_ino);
            return -EPERM;
        }
    }

    // 勒索防护独立于 file_switch，由 EXTORTION_SWITCH / EXTORTION_PROTECT 控制。
    {
        int er = extort_check(scratch, dentry, file, op_type, parent_dev, parent_ino);
        if (er) return er;
    }

    if (!feature_enabled(FEATURE_FILE)) {
        return 0;
    }

    // Mirror the driver's file_audit_kernel() for touch/create: a real create
    // (FMODE_CREATED) is FILE_CREATE and is matched against protect_rw bit4.
    if (BPF_CORE_READ(file, f_mode) & FMODE_CREATED)
        op_type = OP_CREATE;

    // 具体文件策略：key 为文件自身 inode。
    struct inode *file_inode = BPF_CORE_READ(file, f_path.dentry, d_inode);
    if (file_inode) {
        struct dir_key fk;
        dev_t fkdev = BPF_CORE_READ(file_inode, i_sb, s_dev);
        fk.dev = kernel_dev_to_user(fkdev);
        fk.inode = BPF_CORE_READ(file_inode, i_ino);
        struct dir_policy *fp = bpf_map_lookup_elem(&file_policies, &fk);
        if (!fp && (BPF_CORE_READ(file_inode, i_mode) & S_IFMT) != S_IFDIR) {
            fp = lookup_file_name_policy(scratch, dentry, parent_dev, parent_ino);
        }
        if (fp && (fp->ops_mask & op_type)) {
            if (is_tamper_trusted(fp)) {
                // 具体文件策略的可信进程：跳过该策略，继续看父目录策略。
            } else {
                __u8 fmode = resolve_mode(fp->mode, FEATURE_FILE);
                int fblock = (fmode == MODE_PROTECT && fp->action == ACTION_DENY);
                fill_full_path(scratch, file);
                const char *event_path = scratch->meta.has_full ? scratch->full : filename;
                send_monitor_event(scratch, EVENT_FILE, event_path,
                                   fblock, op_type, parent_dev, parent_ino);
                return deny_ret(fblock);
            }
        }
    }

    struct dir_policy *policy = bpf_map_lookup_elem(&dir_policies, &key);
    if (!policy) policy = bpf_map_lookup_elem(&dir_policies_dynamic, &key);
    if (!policy) return 0;
    if (!(policy->ops_mask & op_type)) return 0;
    if (is_tamper_trusted(policy)) return 0;
    
    if (!check_exact_match(filename, policy)) return 0;
    
    if (!check_suffix(filename, policy)) return 0;
    
    __u8 effective_mode = resolve_mode(policy->mode, FEATURE_FILE);
    // bpf_printk("file_open: effective_mode=%u action=%u op_type=%u", effective_mode, policy->action, op_type);

    fill_full_path(scratch, file);
    const char *event_path = scratch->meta.has_full ? scratch->full : filename;

    if (effective_mode == MODE_PROTECT && policy->action == ACTION_DENY) {
        // bpf_printk("file_open: BLOCK filename=%s op_type=%u", filename, op_type);
        send_monitor_event(scratch, EVENT_FILE, event_path, 1, op_type, parent_dev, parent_ino);
        return -EPERM;
    }

    // bpf_printk("file_open: MONITOR filename=%s op_type=%u", filename, op_type);
    send_monitor_event(scratch, EVENT_FILE, event_path, 0, op_type, parent_dev, parent_ino);
    return 0;
}

SEC("lsm.s/inode_create")
int BPF_PROG(enforce_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode) {
    if (is_agent_process()) {
        return 0;
    }
    if (is_trusted_path(dentry)) return 0;

    __u32 zero = 0;
    struct path_buffer *scratch = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!scratch) {
        // bpf_printk("inode_create: no scratch buffer");
        return 0;
    }

    char *filename = scratch->buf;
    __builtin_memset(filename, 0, 64);
    const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);
    bpf_probe_read_kernel_str(filename, 64, name_ptr);

    __u32 parent_dev = (__u32)kernel_dev_to_user(BPF_CORE_READ(dir, i_sb, s_dev));
    __u64 parent_ino = BPF_CORE_READ(dir, i_ino);

    // ★ 自保专用检查（独立于 file_switch）
    if (is_self_protect_violation(dentry, filename)) {
        // bpf_printk("inode_create: SELF_PROTECT BLOCK filename=%s", filename);
        self_protect_full_path(dentry, scratch->full, sizeof(scratch->full));
        send_monitor_event(scratch, EVENT_SELF_PROTECT, scratch->full, 1, OP_CREATE,
                           parent_dev, parent_ino);
        return -EPERM;
    }

    // 勒索防护：在 inode 真正创建前按文件名后缀拦截，避免只在 file_open
    // 阶段返回 -EPERM 而留下 0 字节空文件。monitor 模式仍由 file_open 上报，
    // 这里只在 protect 模式提前拦截，避免 CREATE 事件重复。
    if (extort_enabled() && extort_protect_mode()) {
        int er = extort_check(scratch, dentry, 0, OP_CREATE, parent_dev, parent_ino);
        if (er) return er;
    }

    if (!feature_enabled(FEATURE_FILE)) {
        return 0;
    }

    // 具体文件策略：删除后同名重建时 inode 已变化，按父目录 + 文件名兜底。
    // monitor 模式不在 create 重复发事件，交给后续 file_open 上报。
    if ((mode & S_IFMT) != S_IFDIR) {
        struct dir_policy *file_policy =
            lookup_file_name_policy(scratch, dentry, parent_dev, parent_ino);
        if (file_policy && (file_policy->ops_mask & OP_CREATE) &&
            !is_tamper_trusted(file_policy)) {
            __u8 file_mode = resolve_mode(file_policy->mode, FEATURE_FILE);
            if (file_mode == MODE_PROTECT && file_policy->action == ACTION_DENY) {
                send_monitor_event_nocwd(scratch, EVENT_FILE, filename, 1, OP_CREATE,
                                         parent_dev, parent_ino);
                return -EPERM;
            }
        }
    }

    struct dir_key parent_key;
    dev_t kdev = BPF_CORE_READ(dir, i_sb, s_dev);
    parent_key.dev = kernel_dev_to_user(kdev);
    parent_key.inode = BPF_CORE_READ(dir, i_ino);

    struct dir_policy *policy = bpf_map_lookup_elem(&dir_policies, &parent_key);
    if (!policy) policy = bpf_map_lookup_elem(&dir_policies_dynamic, &parent_key);
    if (!policy) {
        return 0;
    }
    
    // bpf_printk("inode_create: found policy, ops_mask=%u OP_CREATE=%u", policy->ops_mask, OP_CREATE);
    
    if (!(policy->ops_mask & OP_CREATE)) {
        // bpf_printk("inode_create: OP_CREATE not in ops_mask");
        return 0;
    }
    
    if (!check_exact_match(filename, policy)) {
        // bpf_printk("inode_create: exact match check failed");
        return 0;
    }
    
    if (!check_suffix(filename, policy)) {
        // bpf_printk("inode_create: suffix check failed");
        return 0;
    }
    
    __u8 effective_mode = resolve_mode(policy->mode, FEATURE_FILE);
    
    if (effective_mode == MODE_PROTECT && policy->action == ACTION_DENY) {
        // bpf_printk("inode_create: BLOCK filename=%s", filename);
        send_monitor_event_nocwd(scratch, EVENT_FILE, filename, 1, OP_CREATE, parent_dev, parent_ino);
        return -EPERM;
    }

    // A successful create via open() is always followed by
    // security_file_open(), which reports it as CREATE via FMODE_CREATED.
    // Avoid a duplicate CREATE here; only blocking is reported above.
    // mkdir/mknod have no file_open follow-up and keep their own hooks.
    // bpf_printk("inode_create: MONITOR filename=%s (reported by file_open)", filename);
    return 0;
}

SEC("lsm.s/inode_unlink")
int BPF_PROG(enforce_inode_unlink, struct inode *dir, struct dentry *dentry) {
    if (is_agent_process()) return 0;
    if (is_trusted_path(dentry)) return 0;

    __u32 zero = 0;
    struct path_buffer *scratch = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!scratch) return 0;

    char *filename = scratch->buf;
    __builtin_memset(filename, 0, 64);
    const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);
    bpf_probe_read_kernel_str(filename, 64, name_ptr);

    __u32 parent_dev = (__u32)kernel_dev_to_user(BPF_CORE_READ(dir, i_sb, s_dev));
    __u64 parent_ino = BPF_CORE_READ(dir, i_ino);

    // ★ 自保专用检查（独立于 file_switch）
    if (is_self_protect_violation(dentry, filename)) {
        // bpf_printk("inode_unlink: SELF_PROTECT BLOCK filename=%s", filename);
        self_protect_full_path(dentry, scratch->full, sizeof(scratch->full));
        send_monitor_event(scratch, EVENT_SELF_PROTECT, scratch->full, 1, OP_DELETE,
                           parent_dev, parent_ino);
        return -EPERM;
    }

    {
        int er = extort_check(scratch, dentry, 0, OP_DELETE, parent_dev, parent_ino);
        if (er) return er;
    }

    if (!feature_enabled(FEATURE_FILE)) return 0;

    // 具体文件策略（文件自身 inode）
    struct inode *target = BPF_CORE_READ(dentry, d_inode);
    if (target) {
        struct dir_key fk;
        dev_t fkdev = BPF_CORE_READ(target, i_sb, s_dev);
        fk.dev = kernel_dev_to_user(fkdev);
        fk.inode = BPF_CORE_READ(target, i_ino);
        struct dir_policy *fp = bpf_map_lookup_elem(&file_policies, &fk);
        if (!fp && (BPF_CORE_READ(target, i_mode) & S_IFMT) != S_IFDIR) {
            fp = lookup_file_name_policy(scratch, dentry, parent_dev, parent_ino);
        }
        if (fp && (fp->ops_mask & OP_DELETE)) {
            if (is_tamper_trusted(fp)) return 0;
            __u8 fmode = resolve_mode(fp->mode, FEATURE_FILE);
            int fblock = (fmode == MODE_PROTECT && fp->action == ACTION_DENY);
            send_monitor_event(scratch, EVENT_FILE, filename, fblock, OP_DELETE, parent_dev, parent_ino);
            return deny_ret(fblock);
        }
    }

    struct dir_key key;
    dev_t kdev = BPF_CORE_READ(dir, i_sb, s_dev);
    key.dev = kernel_dev_to_user(kdev);
    key.inode = BPF_CORE_READ(dir, i_ino);

    struct dir_policy *policy = bpf_map_lookup_elem(&dir_policies, &key);
    if (!policy) policy = bpf_map_lookup_elem(&dir_policies_dynamic, &key);
    if (!policy) return 0;
    
    if (!(policy->ops_mask & OP_DELETE)) return 0;
    if (is_tamper_trusted(policy)) return 0;
    
    if (!check_exact_match(filename, policy)) return 0;
    
    if (!check_suffix(filename, policy)) return 0;
    
    __u8 effective_mode = resolve_mode(policy->mode, FEATURE_FILE);
    // bpf_printk("inode_create: effective_mode=%u action=%u", effective_mode, policy->action);
    
    if (effective_mode == MODE_PROTECT && policy->action == ACTION_DENY) {
        send_monitor_event(scratch, EVENT_FILE, filename, 1, OP_DELETE, parent_dev, parent_ino);
        return -EPERM;
    }

    send_monitor_event(scratch, EVENT_FILE, filename, 0, OP_DELETE, parent_dev, parent_ino);
    return 0;
}

SEC("lsm.s/inode_rename")
int BPF_PROG(enforce_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry) {
    if (is_agent_process()) return 0;
    // 源或目标任一在信任目录下都放行。
    if (is_trusted_path(old_dentry) || is_trusted_path(new_dentry)) return 0;

    __u32 zero = 0;
    struct path_buffer *scratch = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!scratch) return 0;

    char *filename = scratch->buf;

    __u32 old_pdev = (__u32)kernel_dev_to_user(BPF_CORE_READ(old_dir, i_sb, s_dev));
    __u64 old_pino = BPF_CORE_READ(old_dir, i_ino);
    __u32 new_pdev = (__u32)kernel_dev_to_user(BPF_CORE_READ(new_dir, i_sb, s_dev));
    __u64 new_pino = BPF_CORE_READ(new_dir, i_ino);

    // Source: moving a protected file out of a protected dir / subtree.
    __builtin_memset(filename, 0, 64);
    bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(old_dentry, d_name.name));
    if (is_self_protect_violation(old_dentry, filename)) {
        // bpf_printk("inode_rename: SELF_PROTECT BLOCK src=%s", filename);
        self_protect_full_path(old_dentry, scratch->full, sizeof(scratch->full));
        send_monitor_event(scratch, EVENT_SELF_PROTECT, scratch->full, 1, OP_RENAME,
                           old_pdev, old_pino);
        return -EPERM;
    }

    // Destination: moving a file into a protected dir / subtree.
    __builtin_memset(filename, 0, 64);
    bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(new_dentry, d_name.name));
    if (is_self_protect_violation(new_dentry, filename)) {
        // bpf_printk("inode_rename: SELF_PROTECT BLOCK dst=%s", filename);
        self_protect_full_path(new_dentry, scratch->full, sizeof(scratch->full));
        send_monitor_event(scratch, EVENT_SELF_PROTECT, scratch->full, 1, OP_RENAME,
                           new_pdev, new_pino);
        return -EPERM;
    }

    if (!feature_enabled(FEATURE_FILE)) return 0;

    // 具体文件策略：源文件 inode
    struct inode *old_target = BPF_CORE_READ(old_dentry, d_inode);
    int old_is_dir = 0;
    if (old_target) {
        old_is_dir = ((BPF_CORE_READ(old_target, i_mode) & S_IFMT) == S_IFDIR);
    }
    // 祖先目录：被移动目录若是若干受保护目录的祖先，整棵子树会被带走。
    // 聚合守卫覆盖该祖先的所有策略；严格语义：必须对所有要求阻断的覆盖策略
    // 都受信任才放行，monitor 策略不能把 protect 策略降级。
    if (old_target && old_is_dir && !is_current_exe_trusted()) {
        struct dir_key ak;
        dev_t akdev = BPF_CORE_READ(old_target, i_sb, s_dev);
        ak.dev = kernel_dev_to_user(akdev);
        ak.inode = BPF_CORE_READ(old_target, i_ino);
        struct ancestor_guard *ag = bpf_map_lookup_elem(&dir_policy_ancestors, &ak);
        if (ag) {
            __u8 gmode = resolve_mode(0, FEATURE_FILE);
            int block_inherit = ag->block_inherit && gmode == MODE_PROTECT;
            int blocking = ag->block_always || block_inherit;
            int trusted = 0;
            if (blocking) {
                int untrustable = 0;
                __u64 need = 0;
                if (ag->block_always) {
                    need |= ag->trust_always;
                    untrustable |= (ag->flags & AG_UNTRUST_ALWAYS) != 0;
                }
                if (block_inherit) {
                    need |= ag->trust_inherit;
                    untrustable |= (ag->flags & AG_UNTRUST_INHERIT) != 0;
                }
                if (!untrustable) {
                    __u64 *pm = tamper_proc_mask();
                    trusted = pm && ((need & ~(*pm)) == 0);
                }
            }
            if (blocking && !trusted) {
                __builtin_memset(filename, 0, 64);
                bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(old_dentry, d_name.name));
                send_monitor_event(scratch, EVENT_FILE, filename, 1, OP_RENAME,
                                   old_pdev, old_pino);
                return deny_ret(1);
            }
            if (!blocking && (ag->mon_always || ag->block_inherit)) {
                __builtin_memset(filename, 0, 64);
                bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(old_dentry, d_name.name));
                send_monitor_event(scratch, EVENT_FILE, filename, 0, OP_RENAME,
                                   old_pdev, old_pino);
            }
        }
    }
    if (old_target) {
        struct dir_key fk;
        dev_t fkdev = BPF_CORE_READ(old_target, i_sb, s_dev);
        fk.dev = kernel_dev_to_user(fkdev);
        fk.inode = BPF_CORE_READ(old_target, i_ino);
        struct dir_policy *fp = bpf_map_lookup_elem(&file_policies, &fk);
        if (!fp && (BPF_CORE_READ(old_target, i_mode) & S_IFMT) != S_IFDIR) {
            fp = lookup_file_name_policy(scratch, old_dentry, old_pdev, old_pino);
        }
        if (fp && (fp->ops_mask & OP_RENAME) && !is_tamper_trusted(fp)) {
            __u8 fmode = resolve_mode(fp->mode, FEATURE_FILE);
            int fblock = (fmode == MODE_PROTECT && fp->action == ACTION_DENY);
            __builtin_memset(filename, 0, 64);
            bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(old_dentry, d_name.name));
            send_monitor_event(scratch, EVENT_FILE, filename, fblock, OP_RENAME, old_pdev, old_pino);
            return deny_ret(fblock);
        }
    }
    // 具体文件策略：目标文件 inode（覆盖已有文件时）
    struct inode *new_target = BPF_CORE_READ(new_dentry, d_inode);
    struct dir_policy *new_fp = 0;
    if (new_target) {
        struct dir_key fk;
        dev_t fkdev = BPF_CORE_READ(new_target, i_sb, s_dev);
        fk.dev = kernel_dev_to_user(fkdev);
        fk.inode = BPF_CORE_READ(new_target, i_ino);
        new_fp = bpf_map_lookup_elem(&file_policies, &fk);
    }
    // 目标路径不存在时也要覆盖：如 mv a.txt /protected/name.txt。
    if (!new_fp && old_target && (BPF_CORE_READ(old_target, i_mode) & S_IFMT) != S_IFDIR) {
        new_fp = lookup_file_name_policy(scratch, new_dentry, new_pdev, new_pino);
    }
    if (new_fp && (new_fp->ops_mask & OP_RENAME) && !is_tamper_trusted(new_fp)) {
        __u8 fmode = resolve_mode(new_fp->mode, FEATURE_FILE);
        int fblock = (fmode == MODE_PROTECT && new_fp->action == ACTION_DENY);
        __builtin_memset(filename, 0, 64);
        bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(new_dentry, d_name.name));
        send_monitor_event(scratch, EVENT_FILE, filename, fblock, OP_RENAME, new_pdev, new_pino);
        return deny_ret(fblock);
    }

    int old_match = 0;
    int new_match = 0;

    // Source parent policy: deny here blocks moving the file away.
    __builtin_memset(filename, 0, 64);
    bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(old_dentry, d_name.name));
    struct dir_policy *policy = rename_lookup_policy(old_dir, filename, old_is_dir);
    if (policy && !is_tamper_trusted(policy)) {
        __u8 effective_mode = resolve_mode(policy->mode, FEATURE_FILE);
        if (effective_mode == MODE_PROTECT && policy->action == ACTION_DENY) {
            // bpf_printk("inode_rename: BLOCK src=%s", filename);
            send_monitor_event(scratch, EVENT_FILE, filename, 1, OP_RENAME, old_pdev, old_pino);
            return -EPERM;
        }
        old_match = 1;
    }

    // Destination parent policy: deny here blocks moving the file in.
    __builtin_memset(filename, 0, 64);
    bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(new_dentry, d_name.name));
    policy = rename_lookup_policy(new_dir, filename, old_is_dir);
    if (policy && !is_tamper_trusted(policy)) {
        __u8 effective_mode = resolve_mode(policy->mode, FEATURE_FILE);
        if (effective_mode == MODE_PROTECT && policy->action == ACTION_DENY) {
            // bpf_printk("inode_rename: BLOCK dst=%s", filename);
            send_monitor_event(scratch, EVENT_FILE, filename, 1, OP_RENAME, new_pdev, new_pino);
            return -EPERM;
        }
        new_match = 1;
    }

    if (old_match) {
        __builtin_memset(filename, 0, 64);
        bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(old_dentry, d_name.name));
        // bpf_printk("inode_rename: MONITOR src=%s", filename);
        send_monitor_event(scratch, EVENT_FILE, filename, 0, OP_RENAME, old_pdev, old_pino);
    } else if (new_match) {
        // bpf_printk("inode_rename: MONITOR dst=%s", filename);
        send_monitor_event(scratch, EVENT_FILE, filename, 0, OP_RENAME, new_pdev, new_pino);
    }

    return 0;
}

SEC("lsm/inode_mkdir")
int BPF_PROG(enforce_inode_mkdir, struct inode *dir, struct dentry *dentry, umode_t mode) {
    if (is_agent_process()) {
        return 0;
    }
    if (is_trusted_path(dentry)) return 0;

    __u32 zero = 0;
    struct path_buffer *scratch = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!scratch) return 0;

    char *filename = scratch->buf;
    __builtin_memset(filename, 0, 64);
    const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);
    bpf_probe_read_kernel_str(filename, 64, name_ptr);

    __u32 parent_dev = (__u32)kernel_dev_to_user(BPF_CORE_READ(dir, i_sb, s_dev));
    __u64 parent_ino = BPF_CORE_READ(dir, i_ino);

    // ★ 自保专用检查（独立于 file_switch）
    if (is_self_protect_violation(dentry, filename)) {
        // bpf_printk("inode_mkdir: SELF_PROTECT BLOCK filename=%s", filename);
        self_protect_full_path(dentry, scratch->full, sizeof(scratch->full));
        send_monitor_event_nocwd(scratch, EVENT_SELF_PROTECT, scratch->full, 1, OP_CREATE,
                                 parent_dev, parent_ino);
        return -EPERM;
    }

    // 目录型勒索：规则目录下 mkdir 也要命中（本钩子非 sleepable，用 nocwd 发送）。
    if (extort_enabled()) {
        struct dir_key ek;
        ek.dev = parent_dev;
        ek.inode = parent_ino;
        __u32 *ev = bpf_map_lookup_elem(&extort_dirs, &ek);
        if (!ev) ev = bpf_map_lookup_elem(&extort_dirs_dynamic, &ek);
        if (ev && !is_extort_trusted(*ev)) {
            __u8 eprotect = extort_protect_mode();
            send_monitor_event_nocwd(scratch, EVENT_EXTORT, filename, eprotect ? 1 : 0,
                                     OP_CREATE, parent_dev, parent_ino);
            if (eprotect) return -EPERM;
        }
    }

    // 默认（FEATURE_DIR_GUARD=0）：防篡改不管理目录，空目录创建只保留自保与勒索检查。
    // 开启后：按策略 OP_CREATE 位判断，保护模式阻断、监控模式只告警。
    if (!feature_enabled(FEATURE_DIR_GUARD) || !feature_enabled(FEATURE_FILE)) {
        return 0;
    }

    struct dir_key parent_key;
    dev_t kdev = BPF_CORE_READ(dir, i_sb, s_dev);
    parent_key.dev = kernel_dev_to_user(kdev);
    parent_key.inode = BPF_CORE_READ(dir, i_ino);

    struct dir_policy *policy = bpf_map_lookup_elem(&dir_policies, &parent_key);
    if (!policy) policy = bpf_map_lookup_elem(&dir_policies_dynamic, &parent_key);
    if (!policy) return 0;
    if (!(policy->ops_mask & OP_CREATE)) return 0;
    if (is_tamper_trusted(policy)) return 0;

    __u8 effective_mode = resolve_mode(policy->mode, FEATURE_FILE);
    int block = (effective_mode == MODE_PROTECT && policy->action == ACTION_DENY);
    send_monitor_event_nocwd(scratch, EVENT_FILE, filename, block ? 1 : 0,
                             OP_CREATE, parent_dev, parent_ino);
    return deny_ret(block);
}

// 目录型勒索：rename 单独一个轻量程序，避免主 rename verifier 超限。
SEC("lsm.s/extort_inode_rename")
int BPF_PROG(enforce_extort_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry) {
    if (is_agent_process()) return 0;
    // 源或目标任一在信任目录下都放行。
    if (is_trusted_path(old_dentry) || is_trusted_path(new_dentry)) return 0;

    __u32 zero = 0;
    struct path_buffer *scratch = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!scratch) return 0;

    char *filename = scratch->buf;
    __u32 old_pdev = (__u32)kernel_dev_to_user(BPF_CORE_READ(old_dir, i_sb, s_dev));
    __u64 old_pino = BPF_CORE_READ(old_dir, i_ino);
    __u32 new_pdev = (__u32)kernel_dev_to_user(BPF_CORE_READ(new_dir, i_sb, s_dev));
    __u64 new_pino = BPF_CORE_READ(new_dir, i_ino);

    __builtin_memset(filename, 0, 64);
    bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(old_dentry, d_name.name));
    int er = extort_check(scratch, old_dentry, 0, OP_RENAME, old_pdev, old_pino);
    if (er) return er;

    __builtin_memset(filename, 0, 64);
    bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(new_dentry, d_name.name));
    er = extort_check(scratch, new_dentry, 0, OP_RENAME, new_pdev, new_pino);
    if (er) return er;
    return 0;
}

// rmdir：目录型勒索 + 自保；防篡改不管理目录的创建/删除。
SEC("lsm.s/inode_rmdir")
int BPF_PROG(enforce_inode_rmdir, struct inode *dir, struct dentry *dentry) {
    if (is_agent_process()) return 0;
    if (is_trusted_path(dentry)) return 0;

    __u32 zero = 0;
    struct path_buffer *scratch = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!scratch) return 0;

    char *filename = scratch->buf;
    __builtin_memset(filename, 0, 64);
    bpf_probe_read_kernel_str(filename, 64, BPF_CORE_READ(dentry, d_name.name));

    __u32 parent_dev = (__u32)kernel_dev_to_user(BPF_CORE_READ(dir, i_sb, s_dev));
    __u64 parent_ino = BPF_CORE_READ(dir, i_ino);

    if (is_self_protect_violation(dentry, filename)) {
        self_protect_full_path(dentry, scratch->full, sizeof(scratch->full));
        send_monitor_event(scratch, EVENT_SELF_PROTECT, scratch->full, 1, OP_DELETE,
                           parent_dev, parent_ino);
        return -EPERM;
    }

    int er = extort_check(scratch, dentry, 0, OP_DELETE, parent_dev, parent_ino);
    if (er) return er;

    // 默认（FEATURE_DIR_GUARD=0）：防篡改不管理目录，空目录删除只保留自保与勒索检查。
    // 开启后：按策略 OP_DELETE 位判断，保护模式阻断、监控模式只告警。
    // 目录只按操作位判断，不套用 include_file/protect_file 的文件后缀过滤。
    if (!feature_enabled(FEATURE_DIR_GUARD) || !feature_enabled(FEATURE_FILE)) {
        return 0;
    }

    struct dir_key key;
    dev_t kdev = BPF_CORE_READ(dir, i_sb, s_dev);
    key.dev = kernel_dev_to_user(kdev);
    key.inode = BPF_CORE_READ(dir, i_ino);

    struct dir_policy *policy = bpf_map_lookup_elem(&dir_policies, &key);
    if (!policy) policy = bpf_map_lookup_elem(&dir_policies_dynamic, &key);
    if (!policy) return 0;
    if (!(policy->ops_mask & OP_DELETE)) return 0;
    if (is_tamper_trusted(policy)) return 0;

    __u8 effective_mode = resolve_mode(policy->mode, FEATURE_FILE);
    int block = (effective_mode == MODE_PROTECT && policy->action == ACTION_DENY);
    send_monitor_event(scratch, EVENT_FILE, filename, block ? 1 : 0,
                       OP_DELETE, parent_dev, parent_ino);
    return deny_ret(block);
}
