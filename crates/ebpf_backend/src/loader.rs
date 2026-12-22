use aya::maps::Array;
use aya::programs::{
    tc::SchedClassifierLinkId, xdp::XdpLinkId, SchedClassifier, TcAttachType, Xdp, XdpFlags,
};
use aya::{Bpf, BpfLoader};
use log::{info, warn};

/// 多模块 eBPF 加载器 — 按功能独立加载 .o 文件
pub struct ModularLoader {
    pub file_bpf: Option<Bpf>,
    pub proc_bpf: Option<Bpf>,
    pub net_bpf: Option<Bpf>,
    /// DNS 审计独立 BPF 对象（tc ingress）
    pub dns_bpf: Option<Bpf>,
    /// 独立 DLP 文件采集器 BPF 对象（不依赖 file_agent/防篡改/勒索）
    pub dlp_bpf: Option<Bpf>,
    /// DNS tc ingress link id — 退出时精确 detach
    dns_tc_attached: Option<SchedClassifierLinkId>,
    /// 已挂载的 XDP (程序名, link_id) — 退出时精确 detach
    xdp_attached: Option<(String, XdpLinkId)>,
    /// 已挂载的 TC egress (程序名, link_id) — 退出时精确 detach。
    /// TC cls_bpf filter 在内核侧持有 prog 引用，进程退出不会自动卸载，必须显式处理
    tc_attached: Option<(String, SchedClassifierLinkId)>,
}

impl ModularLoader {
    pub fn new() -> Self {
        Self {
            file_bpf: None,
            proc_bpf: None,
            net_bpf: None,
            dns_bpf: None,
            dlp_bpf: None,
            dns_tc_attached: None,
            xdp_attached: None,
            tc_attached: None,
        }
    }

    pub fn load_file_agent(&mut self, path: &str) -> anyhow::Result<()> {
        info!("[EbpfBackend] 📦 解析 ELF: file_agent.bpf.o");
        let bpf = BpfLoader::new().load_file(path)?;
        // 列出文件中包含的所有 BPF 程序名
        for (name, _prog) in bpf.programs() {
            info!("[EbpfBackend]   发现程序: {}", name);
        }
        self.file_bpf = Some(bpf);
        Ok(())
    }

    pub fn load_proc_agent(
        &mut self,
        path: &str,
        proc_rules_max_entries: u32,
    ) -> anyhow::Result<()> {
        info!("[EbpfBackend] 📦 解析 ELF: proc_agent.bpf.o");
        let mut loader = BpfLoader::new();
        if proc_rules_max_entries > 0 {
            loader.set_max_entries("proc_rules", proc_rules_max_entries);
            loader.set_max_entries("proc_rules_ino", proc_rules_max_entries);
            info!(
                "[EbpfBackend]   proc_rules max_entries = {}",
                proc_rules_max_entries
            );
        }
        let bpf = loader.load_file(path)?;
        for (name, _prog) in bpf.programs() {
            info!("[EbpfBackend]   发现程序: {}", name);
        }
        self.proc_bpf = Some(bpf);
        Ok(())
    }

    pub fn load_net_agent(&mut self, path: &str) -> anyhow::Result<()> {
        info!("[EbpfBackend] 📦 解析 ELF: net_agent.bpf.o");
        let bpf = BpfLoader::new().load_file(path)?;
        for (name, _prog) in bpf.programs() {
            info!("[EbpfBackend]   发现程序: {}", name);
        }
        self.net_bpf = Some(bpf);
        Ok(())
    }

    pub fn load_dns_agent(&mut self, path: &str) -> anyhow::Result<()> {
        info!("[EbpfBackend] 📦 解析 ELF: dns_agent.bpf.o");
        let bpf = BpfLoader::new().load_file(path)?;
        for (name, _prog) in bpf.programs() {
            info!("[EbpfBackend]   发现程序: {}", name);
        }
        self.dns_bpf = Some(bpf);
        Ok(())
    }

    pub fn load_dlp_agent(&mut self, path: &str) -> anyhow::Result<()> {
        info!("[EbpfBackend] 📦 解析 ELF: dlp_agent.bpf.o");
        let bpf = BpfLoader::new().load_file(path)?;
        for (name, _prog) in bpf.programs() {
            info!("[EbpfBackend]   发现程序: {}", name);
        }
        self.dlp_bpf = Some(bpf);
        Ok(())
    }

    pub fn dlp_bpf_mut(&mut self) -> Option<&mut Bpf> {
        self.dlp_bpf.as_mut()
    }

    /// 挂载独立 DLP 采集器的 LSM 钩子（不依赖 file_agent）。
    pub fn attach_dlp_programs(&mut self) -> anyhow::Result<()> {
        use aya::Btf;
        let btf = Btf::from_sys_fs()?;
        let bpf = self
            .dlp_bpf
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("dlp agent not loaded"))?;
        for (prog_name, hook) in [
            ("dlp_file_open", "file_open"),
            ("dlp_inode_unlink", "inode_unlink"),
            ("dlp_inode_rename", "inode_rename"),
        ] {
            Self::attach_lsm_hook(bpf, prog_name, hook, &btf)?;
            info!("[EbpfBackend] ✅ DLP LSM attached: {} ({})", hook, prog_name);
        }
        Ok(())
    }

    /// 挂载 DNS 审计 tc ingress 程序。clsact qdisc 与 net_agent 的 tc egress 共用；
    /// 挂载失败仅告警，不影响主网络功能。
    pub fn attach_dns_program(&mut self, interface: &str) {
        let Some(bpf) = self.dns_bpf.as_mut() else {
            warn!("[EbpfBackend] ⚠ DNS agent 未加载，跳过 dns tc ingress");
            return;
        };
        let Some(prog) = bpf.program_mut("dns_tc_ingress") else {
            warn!("[EbpfBackend] ⚠ 未找到程序: dns_tc_ingress");
            return;
        };
        let result = (|| -> anyhow::Result<SchedClassifierLinkId> {
            let _ = std::process::Command::new("tc")
                .args(["qdisc", "add", "dev", interface, "clsact"])
                .output();
            let tc: &mut SchedClassifier = prog.try_into()?;
            tc.load()?;
            Ok(tc.attach(interface, TcAttachType::Ingress)?)
        })();
        match result {
            Ok(link_id) => {
                self.dns_tc_attached = Some(link_id);
                info!("[EbpfBackend] ✅ DNS tc ingress attached -> {}", interface);
            }
            Err(e) => warn!("[EbpfBackend] ⚠ DNS tc ingress 挂载失败（非致命）: {}", e),
        }
    }

    /// 加载并挂载单个 LSM 钩子。
    /// 调用方负责把错误降级为告警：LSM 是否启用由内核启动参数决定，
    /// 未启用时不应影响 XDP/TC/kprobe 等其它 eBPF 能力。
    fn attach_lsm_hook(
        bpf: &mut Bpf,
        prog_name: &str,
        hook: &str,
        btf: &aya::Btf,
    ) -> anyhow::Result<()> {
        use aya::programs::Lsm;
        let prog = bpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow::anyhow!("未找到程序: {}", prog_name))?;
        let lsm: &mut Lsm = prog.try_into()?;
        lsm.load(hook, btf)?;
        lsm.attach()?;
        Ok(())
    }

    /// 挂载文件管控 eBPF 程序 (LSM hooks)
    pub fn attach_file_programs(&mut self) -> anyhow::Result<()> {
        use aya::programs::KProbe;
        use aya::Btf;

        info!("[EbpfBackend] 🔌 获取 BTF (from sysfs)...");
        let btf = Btf::from_sys_fs()?;
        info!("[EbpfBackend] ✅ BTF 获取成功");
        let bpf = self
            .file_bpf
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("File agent not loaded"))?;

        // LSM 钩子是否被调用取决于内核启动参数 lsm=，运行中无法开启。
        // 注意：即使 lsm= 不含 bpf，aya 的 Lsm::attach() 仍可能"成功"——它只是
        // 给 BTF 里的 bpf_lsm_* trampoline 打了 fentry，但 LSM 框架不会调用它。
        // 因此这里按能力检测直接跳过，避免产生"已挂载"的假象。
        if crate::capability::EbpfCapability::check().bpf_lsm_ok {
            for (prog_name, hook) in [
                ("enforce_file_open", "file_open"),
                ("enforce_inode_create", "inode_create"),
                ("enforce_inode_unlink", "inode_unlink"),
                ("enforce_inode_rename", "inode_rename"),
                ("enforce_extort_inode_rename", "inode_rename"),
                ("enforce_inode_rmdir", "inode_rmdir"),
                ("enforce_inode_mkdir", "inode_mkdir"),
            ] {
                match Self::attach_lsm_hook(bpf, prog_name, hook, &btf) {
                    Ok(()) => info!("[EbpfBackend] ✅ LSM attached: {}", hook),
                    Err(e) => warn!(
                        "[EbpfBackend] ⚠ LSM {} ({}) 挂载失败，跳过该钩子: {}",
                        hook, prog_name, e
                    ),
                }
            }
        } else {
            warn!("[EbpfBackend] ⚠ BPF LSM 未启用，跳过全部文件管控 LSM 钩子（KProbe 等其它钩子不受影响）");
        }

        // vfs_mkdir 新目录继承：入口 kprobe 暂存参数，返回 kretprobe 完成继承。
        // 挂载失败（lockdown/符号缺失/校验失败）不应拖垮整个文件管控后端。
        for prog_name in ["trace_vfs_mkdir_entry", "enforce_vfs_mkdir"] {
            if let Some(prog) = bpf.program_mut(prog_name) {
                let result = (|| -> anyhow::Result<()> {
                    let kprobe: &mut KProbe = prog.try_into()?;
                    kprobe.load()?;
                    kprobe.attach("vfs_mkdir", 0)?;
                    Ok(())
                })();
                match result {
                    Ok(()) => info!("[EbpfBackend] ✅ KProbe attached: vfs_mkdir ({})", prog_name),
                    Err(e) => warn!(
                        "[EbpfBackend] ⚠ kprobe {} 挂载失败（非致命，新目录继承降级）: {}",
                        prog_name, e
                    ),
                }
            } else {
                warn!("[EbpfBackend] ⚠ 未找到程序: {}", prog_name);
            }
        }

        Ok(())
    }

    /// 挂载进程管控 eBPF 程序 (LSM bprm_check_security)
    pub fn attach_proc_programs(&mut self) -> anyhow::Result<()> {
        use aya::Btf;

        info!("[EbpfBackend] 🔌 获取 BTF (from sysfs)...");
        let btf = Btf::from_sys_fs()?;
        info!("[EbpfBackend] ✅ BTF 获取成功");
        let bpf = self
            .proc_bpf
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Proc agent not loaded"))?;

        // task_kill：防 kill 保护；进程执行拦截：bprm_check_security。
        // 与文件侧一样，LSM 未启用时直接跳过：attach 到未注册的 trampoline
        // 不会产生实际拦截，还会给出误导性的"已挂载"日志。
        if crate::capability::EbpfCapability::check().bpf_lsm_ok {
            for (prog_name, hook) in [
                ("enforce_bprm_check_security", "bprm_check_security"),
                ("enforce_task_kill", "task_kill"),
            ] {
                match Self::attach_lsm_hook(bpf, prog_name, hook, &btf) {
                    Ok(()) => info!("[EbpfBackend] ✅ LSM attached: {}", hook),
                    Err(e) => warn!(
                        "[EbpfBackend] ⚠ LSM {} ({}) 挂载失败，跳过该钩子: {}",
                        hook, prog_name, e
                    ),
                }
            }
        } else {
            warn!("[EbpfBackend] ⚠ BPF LSM 未启用，跳过进程管控/防杀 LSM 钩子");
        }

        Ok(())
    }

    /// 挂载网络管控 eBPF 程序 (XDP + TC egress + Cgroup connect4)
    pub fn attach_net_programs(&mut self, interface: &str, engine: &str) -> anyhow::Result<()> {
        let bpf = self
            .net_bpf
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Net agent not loaded"))?;

        if engine == "xdp" {
            // 先清理上次异常退出（SIGKILL/崩溃）可能残留的挂载：
            // - TC cls_bpf filter 内核侧持有 prog 引用，进程死亡不会自动卸载；
            // - kernel < 5.9 时 XDP netlink 挂载同样残留（>= 5.9 走 bpf_link 由内核自动回收）。
            // 本 agent 是该接口 XDP/clsact 的唯一属主，直接清掉旧挂载，避免 EEXIST / 双份拦截。
            let _ = std::process::Command::new("ip")
                .args(["link", "set", "dev", interface, "xdp", "off"])
                .output();
            let _ = std::process::Command::new("tc")
                .args(["qdisc", "del", "dev", interface, "clsact"])
                .output();

            // XDP (ingress)
            for name in &["xdp_pkt_mod", "xdp_packet_filter"] {
                if let Some(prog) = bpf.program_mut(name) {
                    info!("[EbpfBackend] 🔌 加载 XDP: {} on {}...", name, interface);
                    let xdp: &mut Xdp = prog.try_into()?;
                    xdp.load()?;
                    let link_id = xdp.attach(interface, XdpFlags::default())?;
                    self.xdp_attached = Some((name.to_string(), link_id));
                    info!("[EbpfBackend] ✅ XDP attached: {} -> {}", name, interface);
                    break;
                }
            }

            // TC egress (回程流量识别/改写)。挂在网桥（如 br0）等接口上可能因
            // clsact qdisc 无法建立而失败（内核返回 ENOENT）——与 cgroup connect4
            // 一样降级为警告，不阻断 XDP/进程/文件功能。
            if let Some(prog) = bpf.program_mut("tc_packet_filter") {
                info!(
                    "[EbpfBackend] 🔌 加载 TC egress: tc_packet_filter on {}...",
                    interface
                );
                let tc_result = (|| -> anyhow::Result<SchedClassifierLinkId> {
                    let _ = std::process::Command::new("tc")
                        .args(["qdisc", "add", "dev", interface, "clsact"])
                        .output();
                    let tc: &mut SchedClassifier = prog.try_into()?;
                    tc.load()?;
                    Ok(tc.attach(interface, TcAttachType::Egress)?)
                })();
                match tc_result {
                    Ok(link_id) => {
                        self.tc_attached = Some(("tc_packet_filter".to_string(), link_id));
                        info!(
                            "[EbpfBackend] ✅ TC Egress attached: tc_packet_filter -> {}",
                            interface
                        );
                    }
                    Err(e) => warn!(
                        "[EbpfBackend] ⚠ TC Egress 挂载失败（非致命，XDP 仍生效）: {}",
                        e
                    ),
                }
            } else {
                warn!("[EbpfBackend] ⚠ 未找到程序: tc_packet_filter");
            }
        }

        // 对内/对外通信审计 kprobe（完全不依赖 cgroup，也不影响现有 connect4）。
        // 只做只读观测：tcp_connect 外发 SYN 即上报（对齐驱动 netdos_tcp_out）。
        // 挂载失败仅告警，不阻断 XDP/TC/cgroup 等既有网络功能。
        use aya::programs::KProbe;
        for (prog_name, func) in [("netlog_tcp_connect", "tcp_connect")] {
            if let Some(prog) = bpf.program_mut(prog_name) {
                info!("[EbpfBackend] 🔌 加载 kprobe: {}...", func);
                let result = (|| -> anyhow::Result<()> {
                    let kp: &mut KProbe = prog.try_into()?;
                    kp.load()?;
                    kp.attach(func, 0)?;
                    Ok(())
                })();
                match result {
                    Ok(()) => info!("[EbpfBackend] ✅ KProbe attached: {}", func),
                    Err(e) => warn!(
                        "[EbpfBackend] ⚠ kprobe {} 挂载失败（非致命，对内/对外通信审计不可用）: {}",
                        func, e
                    ),
                }
            } else {
                warn!("[EbpfBackend] ⚠ 未找到程序: {}", prog_name);
            }
        }

        // Cgroup connect4 hook (本地连接拦截)
        // 注意: BPF_CGROUP_INET4_CONNECT 要求 cgroup v2 (unified hierarchy)。
        // 在 cgroup v1 或 hybrid 模式系统上，/sys/fs/cgroup 不是有效的 cgroup v2 fd，
        // 此时 attach 会失败。这是正常的——将错误降级为警告，不影响 XDP/TC 功能。
        if let Some(prog) = bpf.program_mut("enforce_connect4") {
            let cgroup_path = if std::path::Path::new("/sys/fs/cgroup/unified").exists() {
                "/sys/fs/cgroup/unified"
            } else if Self::is_cgroup_v2("/sys/fs/cgroup") {
                "/sys/fs/cgroup"
            } else {
                warn!("[EbpfBackend] ⚠ 系统非 cgroup v2，跳过 Cgroup connect4 挂载（cgroup v1 不支持此钩子）");
                return Ok(());
            };
            info!(
                "[EbpfBackend] 🔌 加载 Cgroup connect4 (cgroup_path={})...",
                cgroup_path
            );
            match (|| -> anyhow::Result<()> {
                let cgroup_fd = std::fs::File::open(cgroup_path)?;
                let program: &mut aya::programs::CgroupSockAddr = prog.try_into()?;
                program.load()?;
                program.attach(cgroup_fd)?;
                Ok(())
            })() {
                Ok(()) => info!("[EbpfBackend] ✅ Cgroup connect4 attached"),
                Err(e) => warn!(
                    "[EbpfBackend] ⚠ Cgroup connect4 挂载失败（非致命，XDP/TC 仍生效）: {}",
                    e
                ),
            }
        } else {
            warn!("[EbpfBackend] ⚠ 未找到程序: enforce_connect4");
        }

        Ok(())
    }

    pub fn file_bpf_mut(&mut self) -> Option<&mut Bpf> {
        self.file_bpf.as_mut()
    }

    pub fn dns_bpf_mut(&mut self) -> Option<&mut Bpf> {
        self.dns_bpf.as_mut()
    }

    /// 退出时卸载网络管控 eBPF（XDP/TC）。
    ///
    /// 为什么必须显式卸载：
    /// - TC (cls_bpf)：netlink filter 挂载，内核侧 filter 持有 prog 引用，
    ///   进程退出（包括 Ctrl+C 后的 process::exit）不会自动卸载，流量拦截会持续生效；
    /// - XDP：kernel >= 5.9 走 bpf_link 会随进程退出由内核自动回收，这里做确定性兜底。
    ///
    /// LSM/kprobe/cgroup connect4 为 bpf_link 挂载，内核随进程退出自动回收，无需处理。
    pub fn detach_net_programs(&mut self) {
        if let Some(link_id) = self.dns_tc_attached.take() {
            if let Some(bpf) = self.dns_bpf.as_mut() {
                if let Some(prog) = bpf.program_mut("dns_tc_ingress") {
                    let tc_res: Result<&mut SchedClassifier, _> = prog.try_into();
                    match tc_res {
                        Ok(tc) => match tc.detach(link_id) {
                            Ok(()) => info!("[EbpfBackend] ✅ DNS tc ingress 已卸载"),
                            Err(e) => warn!("[EbpfBackend] ⚠ DNS tc ingress 卸载失败: {}", e),
                        },
                        Err(e) => warn!("[EbpfBackend] ⚠ DNS tc 程序类型转换失败: {}", e),
                    }
                }
            }
        }
        if let Some((name, link_id)) = self.tc_attached.take() {
            if let Some(bpf) = self.net_bpf.as_mut() {
                if let Some(prog) = bpf.program_mut(&name) {
                    let tc_res: Result<&mut SchedClassifier, _> = prog.try_into();
                    match tc_res {
                        Ok(tc) => match tc.detach(link_id) {
                            Ok(()) => info!("[EbpfBackend] ✅ TC egress 已卸载: {}", name),
                            Err(e) => warn!("[EbpfBackend] ⚠ TC egress 卸载失败: {}: {}", name, e),
                        },
                        Err(e) => warn!("[EbpfBackend] ⚠ TC 程序类型转换失败 {}: {}", name, e),
                    }
                } else {
                    warn!("[EbpfBackend] ⚠ 未找到 TC 程序: {}", name);
                }
            }
        }
        if let Some((name, link_id)) = self.xdp_attached.take() {
            if let Some(bpf) = self.net_bpf.as_mut() {
                if let Some(prog) = bpf.program_mut(&name) {
                    let xdp_res: Result<&mut Xdp, _> = prog.try_into();
                    match xdp_res {
                        Ok(xdp) => match xdp.detach(link_id) {
                            Ok(()) => info!("[EbpfBackend] ✅ XDP 已卸载: {}", name),
                            Err(e) => warn!("[EbpfBackend] ⚠ XDP 卸载失败: {}: {}", name, e),
                        },
                        Err(e) => warn!("[EbpfBackend] ⚠ XDP 程序类型转换失败 {}: {}", name, e),
                    }
                } else {
                    warn!("[EbpfBackend] ⚠ 未找到 XDP 程序: {}", name);
                }
            }
        }
    }

    pub fn proc_bpf_mut(&mut self) -> Option<&mut Bpf> {
        self.proc_bpf.as_mut()
    }

    pub fn net_bpf_mut(&mut self) -> Option<&mut Bpf> {
        self.net_bpf.as_mut()
    }

    /// 写入 global_modes map (0=MONITOR, 1=PROTECT → eBPF 用 1=MONITOR, 2=PROTECT)
    pub fn set_global_mode(bpf: &mut Bpf, feature_idx: u32, protect: bool) -> anyhow::Result<()> {
        let map = match bpf.map_mut("global_modes") {
            Some(m) => m,
            None => {
                info!("[EbpfBackend] global_modes map 不存在，跳过");
                return Ok(());
            }
        };
        let mut arr: Array<_, u8> = Array::try_from(map)?;
        let val: u8 = if protect { 2 } else { 1 }; // 1=MONITOR, 2=PROTECT
        arr.set(feature_idx, val, 0)?;
        info!(
            "[EbpfBackend] ✅ global_modes[{}] = {} ({})",
            feature_idx,
            val,
            if protect { "PROTECT" } else { "MONITOR" }
        );
        Ok(())
    }

    /// 写入 agent PID 到 agent_pids map，让自保规则放行 agent 自身的文件操作
    pub fn set_agent_pid(bpf: &mut Bpf, pid: u32) -> anyhow::Result<()> {
        let map = match bpf.map_mut("agent_pids") {
            Some(m) => m,
            None => {
                info!("[EbpfBackend] agent_pids map 不存在，跳过");
                return Ok(());
            }
        };
        let mut arr: Array<_, u32> = Array::try_from(map)?;
        arr.set(0, pid, 0)?;
        info!(
            "[EbpfBackend] ✅ agent_pids[0] = {} (agent PID 已写入，自保规则将放行本进程)",
            pid
        );
        Ok(())
    }

    /// 把 MagicArmorAgent（agent manager）写入 agent_pids[1]，
    /// 放行其对自保目录的操作（如写 /opt/osec/log/agent.log），不再命中告警/拦截。
    pub fn add_agent_manager_pid(bpf: &mut Bpf, pid: u32) -> anyhow::Result<()> {
        let map = match bpf.map_mut("agent_pids") {
            Some(m) => m,
            None => {
                info!("[EbpfBackend] agent_pids map 不存在，跳过");
                return Ok(());
            }
        };
        let mut arr: Array<_, u32> = Array::try_from(map)?;
        arr.set(1, pid, 0)?;
        info!("[EbpfBackend] ✅ agent_pids[1] = {} (MagicArmorAgent 已加入自保白名单)", pid);
        Ok(())
    }

    /// 启用/禁用 eBPF 模块的 feature_switches
    /// feature_idx: 0=FILE, 1=PROC, 2=NET
    pub fn enable_feature(bpf: &mut Bpf, feature_idx: u32, enabled: bool) -> anyhow::Result<()> {
        let map = match bpf.map_mut("feature_switches") {
            Some(m) => m,
            None => {
                info!(
                    "[EbpfBackend] feature_switches map 不存在，跳过 enable({})",
                    feature_idx
                );
                return Ok(());
            }
        };
        let mut arr: Array<_, u8> = Array::try_from(map)?;
        let val: u8 = if enabled { 1 } else { 0 };
        arr.set(feature_idx, val, 0)?;
        info!(
            "[EbpfBackend] ✅ feature_switches[{}] = {}",
            feature_idx, val
        );
        Ok(())
    }

    /// 添加受保护 PID（防 kill），用于扩展自保规则。
    /// pid: TGID 值
    pub fn add_protected_pid(bpf: &mut Bpf, pid: u32) -> anyhow::Result<()> {
        use aya::maps::HashMap;
        let map = match bpf.map_mut("protected_pids") {
            Some(m) => m,
            None => {
                info!("[EbpfBackend] protected_pids map 不存在，跳过");
                return Ok(());
            }
        };
        let mut hash: HashMap<_, u32, u8> = HashMap::try_from(map)?;
        let val: u8 = 1;
        hash.insert(pid, val, 0)?;
        info!("[EbpfBackend] ✅ protected_pids[{}] 已添加（防 kill）", pid);
        Ok(())
    }

    /// 移除受保护 PID
    pub fn remove_protected_pid(bpf: &mut Bpf, pid: u32) -> anyhow::Result<()> {
        use aya::maps::HashMap;
        let map = match bpf.map_mut("protected_pids") {
            Some(m) => m,
            None => {
                info!("[EbpfBackend] protected_pids map 不存在，跳过");
                return Ok(());
            }
        };
        let mut hash: HashMap<_, u32, u8> = HashMap::try_from(map)?;
        // 幂等：PID 不在表里时直接视为成功，避免自保关闭/agent manager 重启时刷 ENOENT 告警。
        match hash.get(&pid, 0) {
            Ok(_) => {
                hash.remove(&pid)?;
                info!("[EbpfBackend] ✅ protected_pids[{}] 已移除", pid);
            }
            Err(aya::maps::MapError::KeyNotFound) => {
                info!("[EbpfBackend] protected_pids[{}] 本就不存在，跳过移除", pid);
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// 检测 /sys/fs/cgroup 是否为 cgroup v2 (unified hierarchy)
    /// cgroup v2 的 magic number 是 0x63677270 ("cgrp")，
    /// 通过 statfs 的 f_type 字段来判断
    fn is_cgroup_v2(path: &str) -> bool {
        let fd = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(_) => return false,
        };
        use std::os::unix::io::AsRawFd;
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        let ret = unsafe { libc::fstatfs(fd.as_raw_fd(), &mut stat) };
        if ret != 0 {
            return false;
        }
        // CGROUP2_SUPER_MAGIC = 0x63677270
        stat.f_type == 0x63677270
    }
}
