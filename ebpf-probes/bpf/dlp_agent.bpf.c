#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#ifndef O_ACCMODE
#define O_ACCMODE 3
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#endif

#ifndef FMODE_CREATED
#define FMODE_CREATED 0x100000
#endif

#ifndef S_IFMT
#define S_IFMT 0xF000
#define S_IFREG 0x8000
#endif

#define DLP_OP_READ   1
#define DLP_OP_WRITE  2
#define DLP_OP_CREATE 4
#define DLP_OP_DELETE 8
#define DLP_OP_RENAME 16

#define DLP_PATH_MAX 256
#define DLP_DEPTH 8

struct dlp_config {
    __u8 enabled;
    __u8 watch_all;
    __u8 ops_mask;
    __u8 _pad;
    __u32 agent_tgid;
    __u32 dedup_ttl_ms;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct dlp_config);
} dlp_config SEC(".maps");

struct dlp_dir_key {
    __u64 dev;
    __u64 inode;
};

struct dlp_watch_val {
    __u8 recursive;
    __u8 reserved[3];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct dlp_dir_key);
    __type(value, struct dlp_watch_val);
} dlp_watch_dirs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct dlp_dir_key);
    __type(value, __u8);
} dlp_exclude_dirs SEC(".maps");

struct dlp_dedup_key {
    __u64 dev;
    __u64 inode;
    __u32 tgid;
    __u32 op;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct dlp_dedup_key);
    __type(value, __u64);
} dlp_dedup SEC(".maps");

struct dlp_file_event {
    __u64 ts_ns;
    __u64 dev;
    __u64 inode;
    __u64 parent_dev;
    __u64 parent_inode;
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    __u32 _pad;
    __u8 op;
    __u8 flags;
    __u16 path_len;
    char comm[16];
    char path[DLP_PATH_MAX];
    char old_path[DLP_PATH_MAX];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} dlp_events SEC(".maps");

struct dlp_path_scratch {
    char path[DLP_PATH_MAX];
    char old_path[DLP_PATH_MAX];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct dlp_path_scratch);
} dlp_scratch SEC(".maps");

static __always_inline __u64 dlp_kernel_dev_to_user(dev_t kdev) {
    unsigned int major = (kdev >> 20) & 0xFFF;
    unsigned int minor = kdev & 0xFFFFF;
    if (minor < 256) {
        return ((__u64)major << 8) | minor;
    }
    return ((__u64)major << 20) | minor;
}

static __always_inline struct dlp_config *dlp_cfg(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&dlp_config, &zero);
}

/* Build a bounded full path from a dentry chain directly into the scratch map. */
static __noinline int dlp_build_path(__u64 dentry_addr, char *buf, __u32 buflen) {
    struct dentry *dentry = (struct dentry *)dentry_addr;
    if (!dentry || !buf || buflen < 4) {
        return 0;
    }
    struct dentry *chain[DLP_DEPTH] = {};
    __u32 n = 0;
    #pragma unroll
    for (int i = 0; i < DLP_DEPTH; i++) {
        chain[i] = dentry;
        n++;
        struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
        if (!parent || parent == dentry) {
            break;
        }
        dentry = parent;
    }

    __u32 pos = 1;
    buf[0] = '/';
    #pragma unroll
    for (int i = DLP_DEPTH - 1; i >= 0; i--) {
        if ((__u32)i >= n) {
            continue;
        }
        struct dentry *cur = chain[i];
        if (cur == BPF_CORE_READ(cur, d_sb, s_root)) {
            continue;
        }
        const unsigned char *name = BPF_CORE_READ(cur, d_name.name);
        if (!name || pos >= 190) {
            continue;
        }
        int ret = bpf_probe_read_kernel_str(buf + pos, 32, name);
        if (ret <= 1) {
            continue;
        }
        __u32 add = (__u32)ret - 1;
        if (add > 31) {
            add = 31;
        }
        if (pos + add > 190) {
            break;
        }
        pos += add;
        if (pos >= 190) {
            break;
        }
        buf[pos] = '/';
        pos++;
    }
    if (pos > 191) {
        pos = 191;
    }
    if (pos > 1 && buf[pos - 1] == '/') {
        pos--;
    }
    buf[pos] = '\0';
    return (int)pos;
}

static __always_inline struct inode *dlp_file_inode(struct dentry *dentry) {
    if (!dentry) {
        return 0;
    }
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    if (!inode) {
        return 0;
    }
    umode_t mode = BPF_CORE_READ(inode, i_mode);
    if ((mode & S_IFMT) != S_IFREG) {
        return 0;
    }
    return inode;
}

static __always_inline __u64 dlp_inode_dev(struct inode *inode) {
    dev_t kdev = BPF_CORE_READ(inode, i_sb, s_dev);
    return dlp_kernel_dev_to_user(kdev);
}

static __always_inline int dlp_is_excluded(struct dentry *dentry) {
    struct dentry *cur = BPF_CORE_READ(dentry, d_parent);
    #pragma unroll
    for (int i = 0; i < DLP_DEPTH; i++) {
        if (!cur) {
            break;
        }
        struct inode *inode = BPF_CORE_READ(cur, d_inode);
        if (inode) {
            struct dlp_dir_key key;
            key.dev = dlp_inode_dev(inode);
            key.inode = BPF_CORE_READ(inode, i_ino);
            if (bpf_map_lookup_elem(&dlp_exclude_dirs, &key)) {
                return 1;
            }
        }
        struct dentry *parent = BPF_CORE_READ(cur, d_parent);
        if (!parent || parent == cur) {
            break;
        }
        cur = parent;
    }
    return 0;
}

static __always_inline int dlp_is_watched(struct dlp_config *cfg, struct dentry *dentry) {
    if (cfg->watch_all) {
        return 1;
    }
    struct dentry *cur = BPF_CORE_READ(dentry, d_parent);
    #pragma unroll
    for (int i = 0; i < DLP_DEPTH; i++) {
        if (!cur) {
            break;
        }
        struct inode *inode = BPF_CORE_READ(cur, d_inode);
        if (inode) {
            struct dlp_dir_key key;
            key.dev = dlp_inode_dev(inode);
            key.inode = BPF_CORE_READ(inode, i_ino);
            struct dlp_watch_val *val = bpf_map_lookup_elem(&dlp_watch_dirs, &key);
            if (val && (i == 0 || val->recursive)) {
                return 1;
            }
        }
        struct dentry *parent = BPF_CORE_READ(cur, d_parent);
        if (!parent || parent == cur) {
            break;
        }
        cur = parent;
    }
    return 0;
}

static __always_inline int dlp_precheck(struct dlp_config *cfg, struct dentry *dentry, __u8 op) {
    if (!cfg || !cfg->enabled) {
        return 0;
    }
    if (!(cfg->ops_mask & op)) {
        return 0;
    }
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (cfg->agent_tgid && cfg->agent_tgid == tgid) {
        return 0;
    }
    if (dlp_is_excluded(dentry)) {
        return 0;
    }
    if (!dlp_is_watched(cfg, dentry)) {
        return 0;
    }
    return 1;
}

static __always_inline int dlp_is_duplicate(struct dlp_config *cfg, __u64 dev, __u64 inode, __u8 op, __u32 tgid) {
    if (!cfg->dedup_ttl_ms) {
        return 0;
    }
    struct dlp_dedup_key key;
    key.dev = dev;
    key.inode = inode;
    key.tgid = tgid;
    key.op = op;
    __u64 now = bpf_ktime_get_ns();
    __u64 *last = bpf_map_lookup_elem(&dlp_dedup, &key);
    if (last) {
        __u64 ttl_ns = (__u64)cfg->dedup_ttl_ms * 1000000ULL;
        if (now - *last < ttl_ns) {
            return 1;
        }
    }
    bpf_map_update_elem(&dlp_dedup, &key, &now, BPF_ANY);
    return 0;
}

static __always_inline void dlp_parent(struct dentry *dentry, __u64 *dev, __u64 *inode) {
    *dev = 0;
    *inode = 0;
    struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
    if (!parent) {
        return;
    }
    struct inode *pinode = BPF_CORE_READ(parent, d_inode);
    if (!pinode) {
        return;
    }
    *dev = dlp_inode_dev(pinode);
    *inode = BPF_CORE_READ(pinode, i_ino);
}

static __noinline void dlp_submit(__u64 dentry_addr, __u64 old_dentry_addr,
                                  __u32 op_flags) {
    struct dentry *dentry = (struct dentry *)dentry_addr;
    struct dentry *old_dentry = (struct dentry *)old_dentry_addr;
    __u32 zero = 0;
    struct dlp_path_scratch *sc = bpf_map_lookup_elem(&dlp_scratch, &zero);
    if (!sc) {
        return;
    }
    sc->path[0] = '\0';
    sc->old_path[0] = '\0';
    int plen = dlp_build_path(dentry_addr, sc->path, sizeof(sc->path));
    if (plen <= 0) {
        return;
    }
    if (old_dentry) {
        dlp_build_path(old_dentry_addr, sc->old_path, sizeof(sc->old_path));
    }

    struct inode *inode = 0;
    if (old_dentry) {
        inode = BPF_CORE_READ(old_dentry, d_inode);
    }
    if (!inode) {
        inode = BPF_CORE_READ(dentry, d_inode);
    }
    __u64 dev = 0;
    __u64 ino = 0;
    if (inode) {
        dev = dlp_inode_dev(inode);
        ino = BPF_CORE_READ(inode, i_ino);
    }
    __u64 parent_dev = 0;
    __u64 parent_inode = 0;
    dlp_parent(dentry, &parent_dev, &parent_inode);

    struct dlp_file_event *e = bpf_ringbuf_reserve(&dlp_events, sizeof(*e), 0);
    if (!e) {
        return;
    }
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u8 op = (__u8)(op_flags & 0xff);
    __u8 flags = (__u8)((op_flags >> 8) & 0xff);
    e->ts_ns = bpf_ktime_get_ns();
    e->dev = dev;
    e->inode = ino;
    e->parent_dev = parent_dev;
    e->parent_inode = parent_inode;
    e->pid = (__u32)pid_tgid;
    e->tgid = (__u32)(pid_tgid >> 32);
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->_pad = 0;
    e->op = op;
    e->flags = flags;
    e->path_len = (__u16)plen;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    __builtin_memset(e->path, 0, sizeof(e->path));
    __builtin_memset(e->old_path, 0, sizeof(e->old_path));
    bpf_probe_read_kernel_str(e->path, sizeof(e->path), sc->path);
    if (old_dentry) {
        bpf_probe_read_kernel_str(e->old_path, sizeof(e->old_path), sc->old_path);
    }
    bpf_ringbuf_submit(e, 0);
}

SEC("lsm.s/file_open")
int BPF_PROG(dlp_file_open, struct file *file) {
    struct dlp_config *cfg = dlp_cfg();
    if (!cfg || !cfg->enabled || !file) {
        return 0;
    }
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    if (!dentry) {
        return 0;
    }
    struct inode *inode = dlp_file_inode(dentry);
    if (!inode) {
        return 0;
    }

    __u32 flags = BPF_CORE_READ(file, f_flags);
    __u32 acc = flags & O_ACCMODE;
    __u8 op = 0;
    if (acc == O_RDONLY) {
        op = DLP_OP_READ;
    } else if (acc == O_WRONLY) {
        op = DLP_OP_WRITE;
    } else if (acc == O_RDWR) {
        op = DLP_OP_READ | DLP_OP_WRITE;
    } else {
        return 0;
    }
    if (!dlp_precheck(cfg, dentry, op)) {
        return 0;
    }

    __u64 dev = dlp_inode_dev(inode);
    __u64 ino = BPF_CORE_READ(inode, i_ino);
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (dlp_is_duplicate(cfg, dev, ino, op, tgid)) {
        return 0;
    }

    __u8 eflags = 0;
    if (BPF_CORE_READ(file, f_mode) & FMODE_CREATED) {
        eflags = 1;
        op |= DLP_OP_CREATE;
    }
    dlp_submit((__u64)(unsigned long)dentry, 0, (__u32)op | ((__u32)eflags << 8));
    return 0;
}

SEC("lsm.s/inode_unlink")
int BPF_PROG(dlp_inode_unlink, struct inode *dir, struct dentry *dentry) {
    struct dlp_config *cfg = dlp_cfg();
    if (!cfg || !cfg->enabled || !dir || !dentry) {
        return 0;
    }
    struct inode *inode = dlp_file_inode(dentry);
    if (!inode) {
        return 0;
    }
    if (!dlp_precheck(cfg, dentry, DLP_OP_DELETE)) {
        return 0;
    }
    dlp_submit((__u64)(unsigned long)dentry, 0, DLP_OP_DELETE);
    return 0;
}

SEC("lsm.s/inode_rename")
int BPF_PROG(dlp_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry) {
    struct dlp_config *cfg = dlp_cfg();
    if (!cfg || !cfg->enabled || !old_dentry || !new_dentry) {
        return 0;
    }
    struct inode *old_inode = dlp_file_inode(old_dentry);
    struct inode *new_inode = dlp_file_inode(new_dentry);
    struct inode *inode = old_inode ? old_inode : new_inode;
    if (!inode) {
        return 0;
    }
    if (!dlp_precheck(cfg, new_dentry, DLP_OP_RENAME) &&
        !dlp_precheck(cfg, old_dentry, DLP_OP_RENAME)) {
        return 0;
    }
    dlp_submit((__u64)(unsigned long)new_dentry, (__u64)(unsigned long)old_dentry, DLP_OP_RENAME);
    return 0;
}
