#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

// ===== Maps (independent for proc_agent) =====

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

// 白名单进程的启动系统日志开关：仅 syslog_process_switch 打开时置 1。
// 只控制在 exec 钩子补发 EVENT_PROC_START；管控告警事件仍按原逻辑发送。
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} proc_start_log_switch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} event_ringbuf SEC(".maps");

struct path_buffer {
    char buf[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct path_buffer);
} path_scratch SEC(".maps");

struct proc_key {
    __u32 dev;
    __u64 inode;
} __attribute__((packed));

struct proc_rule {
    __u8 action_mode;  // bit0=action(0=allow,1=deny), bit1-2=mode(0=inherit,1=monitor,2=protect)
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct proc_key);
    __type(value, struct proc_rule);
} proc_rules SEC(".maps");

// overlay 文件专用：key 为底层 inode（overlay i_ino），与挂载无关。
// 仅用于 allow（白名单）；value 带 size + 前缀指纹，降低跨 fs inode 碰撞风险。
struct proc_rule_ino {
    __u8 action_mode;   // bit0=action(0=allow,1=deny), bit1-2=mode
    __u8 pad[3];
    __u32 size;         // i_size 低 32 位
    __u64 prefix_hash;  // bprm->buf 前 16 字节 FNV-1a
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct proc_rule_ino);
} proc_rules_ino SEC(".maps");

// 全局信任目录（与 file_agent 中各定义一份，用户态写两遍）：
// key 为目录 (dev,inode)，value=1 表示信任整个子树。
// executable 位于这些目录下时 exec 直接放行，不产生进程告警。
struct dir_key {
    __u64 dev;
    __u64 inode;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, struct dir_key);
    __type(value, __u8);
} trusted_dirs SEC(".maps");

// 为 0 时跳过信任目录遍历，避免 exec 热路径无谓开销。
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} trusted_dir_count SEC(".maps");

struct pattern_key {
    char pattern[32];
};

struct pattern_rule {
    __u8 action;
    __u8 mode;
    __u8 reserved[6];
};

// 已停用查询：eBPF 后端从不写该表（PROCESS_PATTERNS 统一在用户态解析成
// (dev,inode) 写入 proc_rules），exec 路径查它恒 miss，属纯开销。
// 定义暂时保留以兼容历史 map 布局，后续如确认无外部依赖可整体删除。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct pattern_key);
    __type(value, struct pattern_rule);
} proc_patterns SEC(".maps");

// Agent PID: used by task_kill hook to allow the agent itself to send
// signals (e.g. to its own children) while blocking external kill signals.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} agent_pids SEC(".maps");

// Extensible protected PIDs: TGIDs that cannot be killed by external processes.
// Populated by userspace when self_protect_switch is on.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} protected_pids SEC(".maps");

// ===== Constants =====
#define EVENT_PROC 2
#define EVENT_PROC_UNKNOWN 3  // 不明进程
#define EVENT_SELF_PROTECT_KILL 4  // 自保：外部进程试图杀死受保护进程
#define EVENT_PROC_START 5  // 进程启动日志（白名单/信任进程放行时补发）
// Mode constants (match Rust: mode.as_u8() + 1)
// Rust: Monitor=0, Protect=1 -> +1 -> Monitor=1, Protect=2
#define MODE_MONITOR 1
#define MODE_PROTECT 2
#define ACTION_ALLOW 0
#define ACTION_DENY 1
#define FEATURE_PROC 1
#define OVERLAYFS_SUPER_MAGIC 0x794c7630

#ifndef EPERM
#define EPERM 1
#endif

// ===== Helper Structures =====
// 内存布局必须与 Rust 侧 types.rs 的 UnifiedEvent 完全一致：
// 在 exec 钩子内抓取父进程 ppid 与父 exe 的 (dev,inode)，这样父进程短命退出后
// 用户态仍可凭 inode 反查路径/MD5，不必再依赖 /proc/<ppid>。总大小 = 216 字节。
struct unified_event {
    __u8 type;
    __u8 is_overlay;     // 1=可执行文件位于 overlayfs
    __u8 _pad[6];
    __u64 dev;
    __u64 inode;
    __u64 cgid;          // 进程所属 cgroup v2 id（kernfs inode），用于容器归属判定
    __u32 pid;
    __u32 uid;
    __u8 blocked;
    char comm[16];
    char path[128];
    // 当前进程可执行文件的 (dev,inode)，用户态据此查进程 MD5（对齐驱动 proc_hash）。
    __u32 exe_dev;
    __u64 exe_ino;
    // 父进程信息：在 bprm_check_security 内抓取，父进程退出后仍可用于反查
    __u32 ppid;
    __u32 pp_dev;
    __u64 pp_inode;
};

// ===== Helper Functions =====

// bprm->buf 前 16 字节 FNV-1a；不足 16 字节按 0 补齐（与用户态一致）。
static __always_inline __u64 bprm_prefix_hash(struct linux_binprm *bprm) {
    __u64 h = 1469598103934665603ULL;
    #pragma unroll
    for (int i = 0; i < 16; i++) {
        __u8 c = 0;
        bpf_probe_read_kernel(&c, sizeof(c), &bprm->buf[i]);
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

static __always_inline __u64 kernel_dev_to_user(dev_t kdev);

static __always_inline void send_monitor_event(__u8 type, __u8 is_overlay, const char *path,
                                               __u8 blocked, __u64 dev, __u64 inode) {
    struct unified_event *e = bpf_ringbuf_reserve(&event_ringbuf, sizeof(*e), 0);
    if (!e) return;

    e->type = type;
    e->is_overlay = is_overlay;
    e->dev = dev;
    e->inode = inode;
    e->cgid = bpf_get_current_cgroup_id();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid();
    e->blocked = blocked;

    // 与 file_agent 一致：带出当前进程 exe 的 (dev,inode)，供用户态查进程 MD5。
    e->ppid = 0;
    e->pp_dev = 0;
    e->pp_inode = 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        struct file *exe = BPF_CORE_READ(task, mm, exe_file);
        if (exe) {
            struct inode *inode = BPF_CORE_READ(exe, f_inode);
            if (inode) {
                dev_t kdev = BPF_CORE_READ(inode, i_sb, s_dev);
                e->exe_dev = (__u32)kernel_dev_to_user(kdev);
                e->exe_ino = BPF_CORE_READ(inode, i_ino);
            }
        }
        // 父进程 exe 身份只在启动系统日志开启时才抓：这条路径每次事件要多读
        // real_parent/mm/exe_file/inode 等字段，syslog_process_switch=0 时
        // 用户态根本不用它，避免给 exec 热路径增加无谓开销。
        __u32 sk = 0;
        __u8 *start_log = bpf_map_lookup_elem(&proc_start_log_switch, &sk);
        if (start_log && *start_log) {
            struct task_struct *parent = BPF_CORE_READ(task, real_parent);
            if (parent) {
                e->ppid = (__u32)BPF_CORE_READ(parent, tgid);
                struct file *pexe = BPF_CORE_READ(parent, mm, exe_file);
                if (pexe) {
                    struct inode *pinode = BPF_CORE_READ(pexe, f_inode);
                    if (pinode) {
                        dev_t pkdev = BPF_CORE_READ(pinode, i_sb, s_dev);
                        e->pp_dev = (__u32)kernel_dev_to_user(pkdev);
                        e->pp_inode = BPF_CORE_READ(pinode, i_ino);
                    }
                }
            }
        }
    }

    if (path) {
        bpf_probe_read_kernel_str(e->path, sizeof(e->path), path);
    }

    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

// 放行类进程（信任目录/白名单）的启动日志：只在开关打开时补一条事件，
// 且与管控告警互斥，保证每次 exec 最多向用户态发一条事件。
static __always_inline void emit_proc_start_allowed(const char *path, __u8 is_overlay,
                                                    __u64 dev, __u64 inode) {
    __u32 key = 0;
    __u8 *enabled = bpf_map_lookup_elem(&proc_start_log_switch, &key);
    if (!enabled || !*enabled) return;
    send_monitor_event(EVENT_PROC_START, is_overlay, path, 0, dev, inode);
}

// 进程管控启用时发管控告警；仅启动日志启用时改发启动日志事件。
// 保证一次 exec 最多一条事件，且 syslog-only 模式不会误拦截/误告警。
static __always_inline void send_proc_or_start(__u8 type, __u8 proc_on, __u8 is_overlay,
                                               const char *path, __u8 blocked,
                                               __u64 dev, __u64 inode) {
    if (proc_on) {
        send_monitor_event(type, is_overlay, path, blocked, dev, inode);
    } else {
        emit_proc_start_allowed(path, is_overlay, dev, inode);
    }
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

// 可执行文件是否位于信任目录（含子树）下：沿 dentry 父链有界遍历。
static __always_inline int is_trusted_exe_file(struct file *file) {
    if (!file) return 0;
    __u32 zero = 0;
    __u32 *count = bpf_map_lookup_elem(&trusted_dir_count, &zero);
    if (!count || *count == 0) return 0;
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    if (!dentry) return 0;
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

static __always_inline int feature_enabled(__u32 feature_idx) {
    __u8 *enabled = bpf_map_lookup_elem(&feature_switches, &feature_idx);
    return enabled && *enabled;
}

static __always_inline __u8 resolve_mode(__u8 rule_mode, __u32 feature_idx) {
    if (rule_mode != 0) {
        return rule_mode;
    }
    __u8 *global = bpf_map_lookup_elem(&global_modes, &feature_idx);
    if (global && *global == MODE_PROTECT) {
        return MODE_PROTECT;
    }
    return MODE_MONITOR;
}

// Returns 1 if current process TGID matches the agent PID stored in
// agent_pids[0]. Used by task_kill to let the agent manage its own
// children while blocking external kill attempts.
static __always_inline int is_agent_process() {
    __u32 key = 0;
    __u32 *agent_pid = bpf_map_lookup_elem(&agent_pids, &key);
    if (!agent_pid || *agent_pid == 0) {
        return 0;
    }
    __u32 my_tgid = bpf_get_current_pid_tgid() >> 32;
    return my_tgid == *agent_pid ? 1 : 0;
}

// Returns 1 if the given TGID is in the protected_pids set.
// Self-protection is governed solely by the protected_pids map, populated by
// userspace when self_protect_switch is on and cleared when it is turned off.
// This makes the agent killable again once the server disables self-protect.
static __always_inline int is_protected_pid(__u32 tgid) {
    __u8 *entry = bpf_map_lookup_elem(&protected_pids, &tgid);
    return entry != NULL ? 1 : 0;
}

// ===== LSM Hooks =====

// 受保护 PID 只放行"默认动作无害"的信号，其余一律拦截。
//
// 只拦 9/15/19 是可绕过的：kill -HUP(1)/-INT(2)/-QUIT(3)/-ABRT(6)/-SEGV(11)/
// -USR1(10)/-USR2(12)/-ALRM(14) 以及实时信号(34~64) 的默认动作都是终止进程，
// -TSTP(20)/-TTIN(21)/-TTOU(22) 则会把进程停住，效果同样等于自保失效。
// 终端 Ctrl+C 必须始终能退出，所以先按"信号来源"过滤：
// tty 驱动投递的 SIGINT 带 SI_KERNEL(128)，si_code > 0 即内核产生；
// 用户态 kill(2)/tgkill(2)/pidfd_send_signal 产生的 si_code <= 0。
// 主流内核（4.19+）在 check_kill_permission() 里对 !si_fromuser(info) 直接
// return 0，内核信号根本不会调用 security_task_kill —— 但部分发行版/老内核
// 仍会调用，这里显式放行，避免把 Ctrl+C 一起拦掉。
//
// 白名单只留"任何情况下都不可能让进程终止或停止"的信号：
// 不依赖用户态的 signal disposition（例如 SIGPIPE 虽然被 SIG_IGN，也照样拦），
// 这样即使以后有人改了 handler 配置，自保也不会被意外打穿。
// 内核产生的信号：si_code > 0（SI_KERNEL/SI_TIMER/各种 fault code）。
// 用户态用 rt_sigqueueinfo 伪造 si_code >= 0 会被内核直接 -EPERM，无法冒用。
// info == NULL 是 SEND_SIG_NOINFO（kill 系统调用路径），按用户信号处理。
static __always_inline int siginfo_from_kernel(struct kernel_siginfo *info) {
    if (!info) return 0;
    int si_code = 0;
    BPF_CORE_READ_INTO(&si_code, info, si_code);
    return si_code > 0;
}

static __always_inline int signal_allowed(int sig) {
    switch (sig) {
        case 0:  return 1;  // kill -0：只做存在性/权限检查，不投递
        case 17: return 1;  // SIGCHLD
        case 18: return 1;  // SIGCONT
        case 23: return 1;  // SIGURG
        case 28: return 1;  // SIGWINCH
        case 29: return 1;  // SIGIO
        default: return 0;
    }
}

// Protect agent and designated processes from being killed by external processes.
SEC("lsm/task_kill")
int BPF_PROG(enforce_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred) {
    // 内核产生的信号放行：Ctrl+C（SI_KERNEL）、SIGCHLD、OOM 强制信号等
    if (siginfo_from_kernel(info)) {
        return 0;
    }
    // 无害的用户信号放行（含 kill -0 探测）
    if (signal_allowed(sig)) {
        return 0;
    }

    // Agent process can send any signal (needed to manage child processes)
    if (is_agent_process()) {
        return 0;
    }

    // Read target TGID
    __u32 target_tgid = BPF_CORE_READ(p, tgid);

    if (is_protected_pid(target_tgid)) {
        //bpf_printk("[PROC] task_kill BLOCKED: sig=%d target_tgid=%u", sig, target_tgid);
        // 上报自保告警：path=被保护进程 comm，dev=信号编号，inode=目标 tgid。
        char target_comm[16] = {};
        BPF_CORE_READ_INTO(&target_comm, p, comm);
        target_comm[15] = '\0';
        send_monitor_event(EVENT_SELF_PROTECT_KILL, 0, target_comm, 1,
                           (__u64)sig, (__u64)target_tgid);
        return -EPERM;
    }

    return 0;
}

SEC("lsm.s/bprm_check_security")
int BPF_PROG(enforce_bprm_check_security, struct linux_binprm *bprm) {
    // 进程启动日志可由 syslog_process_switch 单独打开，此时即使进程管控
    // feature 未启用也应记录启动事件。
    __u8 proc_on = feature_enabled(FEATURE_PROC);
    {
        __u32 sk = 0;
        __u8 *start_log = bpf_map_lookup_elem(&proc_start_log_switch, &sk);
        if (!proc_on && !(start_log && *start_log)) {
            return 0;
        }
    }

    __u32 zero = 0;
    struct path_buffer *scratch = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!scratch) return 0;

    char *buf = scratch->buf;
    __builtin_memset(buf, 0, 256);

    if (bpf_probe_read_kernel_str(buf, 256, bprm->filename) < 0) return 0;

    // Get the exec file. 注意：这里必须用直接字段访问 bprm->file，而不是
    // BPF_CORE_READ(bprm, file) —— 后者得到的是标量(scalar)，无法作为
    // bpf_d_path 的 ARG_PTR_TO_BTF_ID 入参，会触发 verifier 报错。
    struct file *file = bprm->file;
    if (!file) return 0;

    // ★ 只有相对路径（./、../、sub/...）才补偿：bprm->filename 是用户传的原始串，
    //   绝对路径时它已是全路径；相对路径用已解析的 dentry 反推全路径。
    //   bpf_d_path 一次 helper 调用走完 d_parent 链，不产生 BPF 侧循环，
    //   因此不会像手写多级遍历那样触发 verifier back-edge/复杂度错误。
    //   失败时(buf 超长等) helper 不写 buf，仍保留原始相对路径，退化为
    //   原有的 inode 规则匹配，不会因此绕过进程管控。
    if (buf[0] != '/') {
        bpf_d_path(&file->f_path, buf, 256);
    }

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return 0;

    struct proc_key key;
    dev_t kdev = BPF_CORE_READ(inode, i_sb, s_dev);
    key.dev = kernel_dev_to_user(kdev);
    key.inode = BPF_CORE_READ(inode, i_ino);

    __u64 udev = key.dev;
    __u64 uinode = key.inode;

    __u32 sb_magic = BPF_CORE_READ(inode, i_sb, s_magic);
    __u8 is_overlay = (sb_magic == OVERLAYFS_SUPER_MAGIC);

    // 全局信任目录优先：放行但按需补一条启动日志（不产生管控告警）。
    if (is_trusted_exe_file(file)) {
        emit_proc_start_allowed(buf, is_overlay, udev, uinode);
        return 0;
    }

    // Try inode-based rule first
    struct proc_rule *rule = bpf_map_lookup_elem(&proc_rules, &key);

    // overlay 文件：按底层 inode + size/prefix 指纹匹配（跨挂载稳定）
    if (!rule && is_overlay) {
        struct proc_rule_ino *irule = bpf_map_lookup_elem(&proc_rules_ino, &uinode);
        if (irule) {
            __u64 isize = BPF_CORE_READ(inode, i_size);
            __u64 phash = bprm_prefix_hash(bprm);
            if ((__u32)isize == irule->size && phash == irule->prefix_hash) {
                if ((irule->action_mode & 0x01) == ACTION_ALLOW) {
                    emit_proc_start_allowed(buf, is_overlay, udev, uinode);
                    return 0;
                }
                __u8 effective_mode = resolve_mode((irule->action_mode >> 1) & 0x03, FEATURE_PROC);
                if (proc_on && effective_mode == MODE_PROTECT) {
                    send_monitor_event(EVENT_PROC_UNKNOWN, is_overlay, buf, 1, udev, uinode);
                    return -EPERM;
                }
                send_proc_or_start(EVENT_PROC_UNKNOWN, proc_on, is_overlay, buf, 0, udev, uinode);
                return 0;
            }
        }
    }

    // proc_patterns 已停用：该表在 eBPF 后端从未被写入，两次查询恒 miss。
    // 命中 proc_rules / proc_rules_ino 之外的都直接进入未知进程判定。
#if 0
    // Fallback to pattern-based rules
    if (!rule) {
        struct pattern_key pkey = {};
        __builtin_memcpy(pkey.pattern, buf, sizeof(pkey.pattern));
        struct pattern_rule *prule = bpf_map_lookup_elem(&proc_patterns, &pkey);
        if (prule) {
            __u8 effective_mode = resolve_mode(prule->mode, FEATURE_PROC);
            if (effective_mode == MODE_PROTECT && prule->action == ACTION_DENY) {
                //bpf_printk("[PROC] BLOCKED (pattern): %s", buf);
                send_monitor_event(EVENT_PROC, is_overlay, buf, 1, udev, uinode);
                return -EPERM;
            }
            send_monitor_event(EVENT_PROC, is_overlay, buf, 0, udev, uinode);
            return 0;
        }
    }

    // Check basename pattern
    if (!rule) {
        const char *last_slash = NULL;
        #pragma unroll
        for (int i = 0; i < 64; i++) {
            if (buf[i] == '/') last_slash = &buf[i];
            if (buf[i] == '\0') break;
        }
        if (last_slash) {
            struct pattern_key pkey = {};
            __builtin_memcpy(pkey.pattern, last_slash + 1, sizeof(pkey.pattern));
            struct pattern_rule *prule = bpf_map_lookup_elem(&proc_patterns, &pkey);
            if (prule) {
                __u8 effective_mode = resolve_mode(prule->mode, FEATURE_PROC);
                if (effective_mode == MODE_PROTECT && prule->action == ACTION_DENY) {
                    //bpf_printk("[PROC] BLOCKED (basename): %s", buf);
                    send_monitor_event(EVENT_PROC, is_overlay, buf, 1, udev, uinode);
                    return -EPERM;
                }
                send_monitor_event(EVENT_PROC, is_overlay, buf, 0, udev, uinode);
                return 0;
            }
        }
    }
#endif

    if (rule) {
        // 命中规则：从 action_mode 解包
        __u8 rule_action = rule->action_mode & 0x01;
        __u8 rule_mode   = (rule->action_mode >> 1) & 0x03;

        if (rule_action == ACTION_ALLOW) {
            emit_proc_start_allowed(buf, is_overlay, udev, uinode);
            return 0;
        }
        // blacklist (ACTION_DENY)
        __u8 effective_mode = resolve_mode(rule_mode, FEATURE_PROC);
        if (proc_on && effective_mode == MODE_PROTECT) {
            //bpf_printk("[PROC] BLOCKED(black): dev=%llu ino=%llu %s", udev, uinode, buf);
            send_monitor_event(EVENT_PROC, is_overlay, buf, 1, udev, uinode);
            return -EPERM;
        }
        //bpf_printk("[PROC] MONITOR(black): dev=%llu ino=%llu %s", udev, uinode, buf);
        send_proc_or_start(EVENT_PROC, proc_on, is_overlay, buf, 0, udev, uinode);
        return 0;
    }

    // unknown process - use global_modes
    {
        __u8 effective_mode = resolve_mode(0, FEATURE_PROC);
        if (proc_on && effective_mode == MODE_PROTECT) {
            //bpf_printk("[PROC] BLOCKED(unknown): dev=%llu ino=%llu %s", udev, uinode, buf);
            send_monitor_event(EVENT_PROC_UNKNOWN, is_overlay, buf, 1, udev, uinode);
            return -EPERM;
        }
        //bpf_printk("[PROC] MONITOR(unknown): dev=%llu ino=%llu %s", udev, uinode, buf);
        send_proc_or_start(EVENT_PROC_UNKNOWN, proc_on, is_overlay, buf, 0, udev, uinode);
    }

    return 0;
}
