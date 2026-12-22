use std::sync::{Arc, OnceLock};

/// DpiWriter adapter: bridges `pattern::DpiWriter` → `SecurityBackend`.
/// Registered at startup so `PatternRulesMgr` can route through the active backend.
struct BackendDpiWriter;

impl pattern::DpiWriter for BackendDpiWriter {
    fn clear_all(&self) {
        if let Some(b) = super::backend::get_backend() {
            let _ = b.write_dpi_file_patterns("", true, false);
            let _ = b.write_dpi_rules("", true);
            let _ = b.write_dpi_true_process("", true);
        }
    }

    fn write_pair(&self, pat: &str, rule: &str) {
        if let Some(b) = super::backend::get_backend() {
            if !pat.is_empty() {
                let _ = b.write_dpi_file_patterns(pat, false, false);
            }
            if !rule.is_empty() {
                let _ = b.write_dpi_rules(rule, false);
            }
        }
    }

    fn write_true_process(&self, data: &str) {
        if !data.is_empty() {
            if let Some(b) = super::backend::get_backend() {
                let _ = b.write_dpi_true_process(data, false);
            }
        }
    }

    fn build(&self) {
        if let Some(b) = super::backend::get_backend() {
            let _ = b.write_dpi_file_patterns("", false, true);
        }
    }

    fn clear_process(&self) {
        if let Some(b) = super::backend::get_backend() {
            let _ = b.write_process_dpi_patterns("", true, false);
            let _ = b.write_process_dpi_rules("", true);
        }
    }

    fn write_process_pair(&self, pat: &str, rule: &str) {
        if let Some(b) = super::backend::get_backend() {
            if !pat.is_empty() {
                let _ = b.write_process_dpi_patterns(pat, false, false);
            }
            if !rule.is_empty() {
                let _ = b.write_process_dpi_rules(rule, false);
            }
        }
    }

    fn build_process(&self) {
        if let Some(b) = super::backend::get_backend() {
            let _ = b.write_process_dpi_patterns("", false, true);
        }
    }
}

/// Register the DPI writer adapter (call after `set_backend`).
pub fn init_dpi_writer() {
    pattern::set_dpi_writer(Arc::new(BackendDpiWriter));
}

/// 进程规则查询结果（gRPC 诊断接口用：进程是否在 proc_rules 白/黑名单表中）
#[derive(Debug, Clone, Default)]
pub struct ProcRuleQueryResult {
    pub found: bool,
    pub action: i32, // 0=白名单(allow), 1=黑名单(deny), -1=未命中
    pub mode: i32,   // 0=inherit, 1=monitor, 2=protect
    pub dev: u64,
    pub inode: u64,
    pub resolved_path: String,
    pub message: String,
}

/// 安全后端抽象 — 驱动模式写 /proc/osec ，eBPF 模式写 BPF maps
pub trait SecurityBackend: Send + Sync {
    /// 后端是否已初始化可用
    fn is_active(&self) -> bool;
    /// 后端名称: "driver" / "ebpf"
    fn name(&self) -> &str;

    // ── 进程管控 ──
    fn add_md5_rules(&self, data: &str) -> Result<(), String>;
    fn notify_process_update(&self) -> Result<(), String>;
    fn get_process_whitelist(&self) -> Vec<String>;
    fn get_process_blacklist(&self) -> Vec<String>;
    /// 查询 hash 对应的文件路径（从 md5_map 中获取，eBPF 模式有效）
    fn lookup_hash_paths(&self, _hash: &str) -> Vec<String> { Vec::new() }
    /// 获取额外可执行文件扫描目录：eBPF 模式返回容器 overlay rootfs 路径，
    /// task_global_proc 据此扫描容器内可执行文件并上报服务器。
    /// 返回值: Vec<overlay_root>，task_global_proc 自行拼接 bin/sbin/usr/bin 等子目录扫描。
    fn get_executable_overlay_roots(&self) -> Vec<String> { Vec::new() }
    /// 触发容器 overlay 补扫并回写 md5_map：task_global_proc 扫描完容器目录后调用，
    /// 确保后续容器进程 exec 能直接命中 BPF 缓存。驱动/空后端空操作。
    fn trigger_overlay_rescan(&self) {}
    /// 获取已知可执行文件列表（path, md5）：eBPF 模式从扫描缓存读取，
    /// 含标准目录 + 容器 overlay + 运行中进程；驱动/空后端返回空 Vec。
    fn get_known_executables(&self) -> Vec<(String, String)> { Vec::new() }
    /// 查询指定进程（路径或 dev/inode）是否在 proc_rules 白/黑名单表中。
    /// eBPF 模式：解析 path → (dev,inode) 后查 BPF map；驱动/noop 模式：默认返回 Err。
    fn query_process_rule(&self, _path: &str, _dev: u64, _inode: u64) -> Result<ProcRuleQueryResult, String> {
        Err("当前后端不支持进程规则查询".into())
    }

    // ── 网络 / 准入 ──
    fn write_tcp_force_ecn(&self, enable: bool) -> Result<(), String>;
    fn write_ipv4_block_policies(&self, ips: &[String]) -> Result<(), String>;
    fn write_ipv6_block_policies(&self, ips: &[String]) -> Result<(), String>;
    fn write_net_rules(&self, rules: &str) -> Result<(), String>;
    fn write_netblock_switch(&self, value: &str) -> Result<(), String>;
    fn write_defense_switch(&self, rule_type: &str, value: &str) -> Result<(), String>;

    // ── DPI / 模式匹配 ──
    fn write_dpi_file_patterns(&self, data: &str, clear: bool, build: bool) -> Result<(), String>;
    fn write_dpi_rules(&self, data: &str, clear: bool) -> Result<(), String>;
    fn write_process_dpi_patterns(&self, data: &str, clear: bool, build: bool) -> Result<(), String>;
    fn write_process_dpi_rules(&self, data: &str, clear: bool) -> Result<(), String>;
    fn write_dpi_true_process(&self, data: &str, clear: bool) -> Result<(), String>;

    // ── 运行时开关同步 ──
    /// eBPF模式：将file/proc的switch和protect写入BPF maps；driver模式：空操作
    fn sync_switches(&self, _file_switch: bool, _proc_switch: bool,
                     _syslog_process_switch: bool,
                     _file_protect: bool, _proc_protect: bool,
                     _extortion_switch: bool, _extortion_protect: bool) -> Result<(), String> {
        Ok(())
    }

    /// eBPF 模式：切换防篡改是否管理目录创建/删除（feature_switches[2]）。
    /// driver/noop 模式默认空操作，保持原有驱动行为。
    fn sync_tamper_dir_guard(&self, _enabled: bool) -> Result<(), String> {
        Ok(())
    }

    // ── 其他 /proc/osec ──
    fn emit_docker_event(&self, kind: u8, flag: u8, pid: i32) -> Result<(), String>;
    fn clear_docker_rt(&self) -> Result<(), String>;
    fn write_business_ports(&self, ports: &[u16]) -> Result<(), String>;
    /// 下发需从“对外通信”日志中排除的服务器 IP（IPv4/IPv6）。默认空操作。
    fn write_server_ips(&self, _ips: &[std::net::IpAddr]) -> Result<(), String> {
        Ok(())
    }
    fn write_self_protection(&self, num: u32) -> Result<(), String>;

    // ── 退出清理 ──
    /// 进程退出前的后端清理（eBPF 模式：卸载 XDP/TC 网络管控程序 + 还原 sysctl），默认无操作。
    /// driver/noop 后端无需清理。
    fn shutdown(&self) {}
}

/// 全局后端单例
static BACKEND: OnceLock<Arc<dyn SecurityBackend>> = OnceLock::new();

pub fn set_backend(b: Arc<dyn SecurityBackend>) {
    let _ = BACKEND.set(b);
}

pub fn get_backend() -> Option<Arc<dyn SecurityBackend>> {
    BACKEND.get().cloned()
}

/// 当前实际生效的是否为驱动后端。
/// 注意：必须基于已初始化的后端判断，而不是 net_info.ini 的 BACKEND_MODE；
/// driver 加载失败回退 eBPF 时，配置仍是 driver，但实际后端是 ebpf。
pub fn is_driver_backend() -> bool {
    get_backend().map(|b| b.name() == "driver").unwrap_or(false)
}

/// 当前实际生效的是否为 eBPF 后端（含 driver 失败后的 ebpf-fallback）。
pub fn is_ebpf_backend() -> bool {
    get_backend().map(|b| b.name() == "ebpf").unwrap_or(false)
}

/// 便捷：对后端执行操作
pub fn with_backend<F, R>(f: F) -> Result<R, String>
where
    F: FnOnce(&dyn SecurityBackend) -> Result<R, String>,
{
    match BACKEND.get() {
        Some(b) => {
            //log::info!("[with_backend] backend={} calling...", b.name());
            f(b.as_ref())
        }
        None => {
            log::error!("[with_backend] ❌ BACKEND not initialized!");
            Err("SecurityBackend not initialized".to_string())
        }
    }
}

/// 空后端 — 当驱动和 eBPF 都不可用时使用，所有安全操作均为空操作，
/// 程序仍然可以正常运行（策略下发、心跳上报等非内核功能不受影响）
pub struct NoopBackend;

impl SecurityBackend for NoopBackend {
    fn is_active(&self) -> bool {
        false
    }
    fn name(&self) -> &str {
        "noop"
    }

    fn add_md5_rules(&self, _data: &str) -> Result<(), String> {
        Ok(())
    }
    fn notify_process_update(&self) -> Result<(), String> {
        Ok(())
    }
    fn get_process_whitelist(&self) -> Vec<String> {
        Vec::new()
    }
    fn get_process_blacklist(&self) -> Vec<String> {
        Vec::new()
    }

    fn write_tcp_force_ecn(&self, _enable: bool) -> Result<(), String> {
        Ok(())
    }
    fn write_ipv4_block_policies(&self, _ips: &[String]) -> Result<(), String> {
        Ok(())
    }
    fn write_ipv6_block_policies(&self, _ips: &[String]) -> Result<(), String> {
        Ok(())
    }
    fn write_net_rules(&self, _rules: &str) -> Result<(), String> {
        Ok(())
    }
    fn write_netblock_switch(&self, _value: &str) -> Result<(), String> {
        Ok(())
    }
    fn write_defense_switch(&self, _rule_type: &str, _value: &str) -> Result<(), String> {
        Ok(())
    }

    fn write_dpi_file_patterns(&self, _data: &str, _clear: bool, _build: bool) -> Result<(), String> {
        Ok(())
    }
    fn write_dpi_rules(&self, _data: &str, _clear: bool) -> Result<(), String> {
        Ok(())
    }
    fn write_process_dpi_patterns(&self, _data: &str, _clear: bool, _build: bool) -> Result<(), String> {
        Ok(())
    }
    fn write_process_dpi_rules(&self, _data: &str, _clear: bool) -> Result<(), String> {
        Ok(())
    }
    fn write_dpi_true_process(&self, _data: &str, _clear: bool) -> Result<(), String> {
        Ok(())
    }

    fn emit_docker_event(&self, _kind: u8, _flag: u8, _pid: i32) -> Result<(), String> {
        Ok(())
    }
    fn clear_docker_rt(&self) -> Result<(), String> {
        Ok(())
    }
    fn write_business_ports(&self, _ports: &[u16]) -> Result<(), String> {
        Ok(())
    }
    fn write_self_protection(&self, _num: u32) -> Result<(), String> {
        Ok(())
    }
}
