use libc::{sigaction, SIGPIPE, SIG_IGN, SA_RESTART, sigemptyset};
use tokio::signal::unix::{signal as unix_signal, SignalKind};
use online::StartOnline;
use task::{TaskService, TimerTask};
use kernel_event::{StartKernelHandler, EventHandler,send_data_to_kernel};
use kernel_module::{LoadKernelDriver, unload_driver, ensure_kernel_hold, DriverBackend};
#[cfg(feature = "ebpf")]
use ebpf_backend::{EbpfBackend, capability::EbpfCapability};
use common::backend::{SecurityBackend, NoopBackend, set_backend, init_dpi_writer};
use common::manager::boot::BootManager;
use std::net::IpAddr;
use reporter::{AuditLogInfo, AuditProcess, EdrProcessLog, StartBashLog, StartAutoProcess, StartEdrProcess};
use tokio::sync::mpsc;
use logging::{log_info, CustomLogger, log_error, log_warn};
use netlink::netlink::NlSockInfo;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::process::Command;
use config::net_info::NETINFO_CONFIG;
use grpc_gateway::agent_mode::{AgentMode, AGENT_MODE, ADMISSION_NETWORK_ANOMALY};
use udisk::{StartUsbService, StartUsbHotplugHandler};
use docker::StartDockerMonitor;
use virus_scan_grpc::StartVirusScanGrpcService;
use std::fs;
use std::path::Path;
use std::time::Duration;


mod dlp;

const PID_FILE: &str = "/var/run/osec_backend.pid";

/// 上报用的后端版本串：BPF LSM 未启用时，文件/进程/防杀不会生效，
/// 在版本串后加括号说明，方便服务端直接看出哪些能力缺失。
/// 保留 "ebpf" 前缀，避免影响现有按前缀判断后端类型的逻辑。
/// 启动阶段探测哪块网卡能连到管理服务器，并提前安装 /32 主机路由。
/// 必须早于 probe_online()，否则 agent 的 /v1/auth 会先按错误的默认路由超时。
/// 只做 TCP 连接探测（服务器可能禁 ping），不依赖 vpn-helper。
fn ensure_server_route_before_online() {
    use std::io;
    use std::mem;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
    use std::os::raw::c_void;
    use std::process::Command as StdCommand;

    let (server_ip, server_url) = {
        let cfg = NETINFO_CONFIG.lock().unwrap();
        (cfg.server_ip.clone(), cfg.server_ip_port.clone())
    };
    if server_ip.is_empty() {
        return;
    }
    let port: u16 = server_url
        .rsplit(':')
        .next()
        .and_then(|p| p.trim_end_matches('/').parse().ok())
        .unwrap_or(443);
    let ip: Ipv4Addr = match server_ip.parse() {
        Ok(v) => v,
        Err(_) => {
            log_warn!("[startup] SERVER_IP={} 不是 IPv4，跳过路由自动配置", server_ip);
            return;
        }
    };

    // 当前路由（默认路由或已有指定路由）已经能连到管理服务器就不动路由表。
    let sock_addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
    if TcpStream::connect_timeout(&sock_addr, Duration::from_millis(1200)).is_ok() {
        log_info!(
            "[startup] 当前路由已可达管理服务器 {}:{}，跳过路由自动配置",
            server_ip,
            port
        );
        return;
    }

    let out = match StdCommand::new("ip").args(["-o", "-4", "addr", "show"]).output() {
        Ok(o) => o,
        Err(e) => {
            log_warn!("[startup] 枚举网卡失败: {}", e);
            return;
        }
    };

    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let dev = tokens[1];
        if dev == "lo" {
            continue;
        }
        let state = fs::read_to_string(format!("/sys/class/net/{}/operstate", dev))
            .unwrap_or_default();
        if !state.trim().eq_ignore_ascii_case("up") {
            continue;
        }
        let addr = match tokens.iter().position(|x| *x == "inet").and_then(|i| tokens.get(i + 1)) {
            Some(a) => *a,
            None => continue,
        };
        let src_ip: Ipv4Addr = match addr.split('/').next().unwrap_or("").parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if src_ip.is_loopback() || src_ip.is_link_local() {
            continue;
        }

        // SO_BINDTODEVICE + 非阻塞 TCP 连接探测
        let reachable = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            if fd < 0 {
                continue;
            }
            let mut dev_bytes = dev.as_bytes().to_vec();
            dev_bytes.push(0);
            let ok_bind = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                dev_bytes.as_ptr() as *const c_void,
                dev_bytes.len() as libc::socklen_t,
            ) == 0;
            if !ok_bind {
                libc::close(fd);
                continue;
            }
            libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
            let mut sock_addr: libc::sockaddr_in = mem::zeroed();
            sock_addr.sin_family = libc::AF_INET as u16;
            sock_addr.sin_port = port.to_be();
            sock_addr.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
            let rc = libc::connect(
                fd,
                &sock_addr as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
            let mut ok = rc == 0;
            if !ok && io::Error::last_os_error().raw_os_error() == Some(libc::EINPROGRESS) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT | libc::POLLERR | libc::POLLHUP,
                    revents: 0,
                };
                if libc::poll(&mut pfd, 1, 1200) > 0 {
                    let mut err: libc::c_int = 0;
                    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
                    if libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        &mut err as *mut _ as *mut c_void,
                        &mut len,
                    ) == 0 && err == 0
                    {
                        ok = true;
                    }
                }
            }
            libc::close(fd);
            ok
        };

        if reachable {
            let via = StdCommand::new("ip")
                .args(["route", "show", "default", "dev", dev])
                .output()
                .ok()
                .and_then(|o| {
                    let text = String::from_utf8_lossy(&o.stdout);
                    let t: Vec<&str> = text.split_whitespace().collect();
                    t.iter()
                        .position(|x| *x == "via")
                        .and_then(|i| t.get(i + 1))
                        .map(|s| s.to_string())
                });
            let mut args: Vec<String> = vec![
                "route".into(),
                "replace".into(),
                format!("{}/32", server_ip),
            ];
            if let Some(v) = &via {
                args.push("via".into());
                args.push(v.clone());
            }
            args.push("dev".into());
            args.push(dev.to_string());
            args.push("src".into());
            args.push(src_ip.to_string());
            match StdCommand::new("ip").args(&args).status() {
                Ok(st) if st.success() => log_info!(
                    "[startup] 管理服务器路由已配置: {}/32 via {} dev {}（探测 {} 可达）",
                    server_ip,
                    via.as_deref().unwrap_or("(direct)"),
                    dev,
                    dev
                ),
                Ok(st) => log_warn!("[startup] 配置管理服务器路由失败: ip {} 退出码 {}", args.join(" "), st),
                Err(e) => log_warn!("[startup] 配置管理服务器路由失败: {}", e),
            }
            return;
        }
    }
    log_warn!("[startup] 未找到可达管理服务器 {} 的网卡，跳过路由自动配置", server_ip);
}

#[cfg(feature = "ebpf")]
fn ebpf_mod_ver(base: &str) -> String {
    if EbpfCapability::check().bpf_lsm_ok {
        base.to_string()
    } else {
        format!("{}(NoLSM)", base)
    }
}

// 非 eBPF 构建（如 loongarch64 --no-default-features）不依赖 ebpf_backend，
// 保持版本名不变即可；调用点本身也在 ebpf 分支内。
#[cfg(not(feature = "ebpf"))]
fn ebpf_mod_ver(base: &str) -> String {
    base.to_string()
}

fn pid_is_running(pid: u32) -> bool {
    Path::new(&format!("/proc/{}", pid)).exists()
}

fn ensure_single_instance() {
    if Path::new(PID_FILE).exists() {
        if let Ok(content) = fs::read_to_string(PID_FILE) {
            if let Ok(old_pid) = content.trim().parse::<u32>() {

                if pid_is_running(old_pid) {
                    eprintln!("❌ osec_backend 已在运行 (PID={})！", old_pid);
                    std::process::exit(1);
                }
            }
        }
    }

    let current_pid = std::process::id();
    if let Err(e) = fs::write(PID_FILE, current_pid.to_string()) {
        eprintln!("⚠ 无法写入 PID 文件: {}", e);
    }

    println!("✔ 单实例检查通过，当前 PID={}", current_pid);
}

// ====== KYSEC (麒麟安全防护) 升级后恢复 ======
// 升级前 task_fetcher 会把各安全功能状态保存到 /tmp/kysec_upgrade_pending 并关闭；
// 升级脚本末尾 `systemctl restart osec` 重启本进程（MagicArmor_0），这里启动时检测标记文件，
// 对 /opt/osec、/opt/EndpointSecurityApp 加白并恢复各安全功能。

const KYSEC_PENDING_FILE: &str = "/tmp/kysec_upgrade_pending";

fn is_kylin_os() -> bool {
    fs::read_to_string("/etc/os-release")
        .map(|c| c.to_lowercase().contains("kylin"))
        .unwrap_or(false)
}

async fn command_exists(cmd: &str) -> bool {
    let script = format!("command -v {} >/dev/null 2>&1", cmd);
    Command::new("/bin/sh")
        .arg("-c")
        .arg(&script)
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

async fn is_kysec_available() -> bool {
    if !is_kylin_os() {
        return false;
    }
    command_exists("getstatus").await
        && command_exists("setstatus").await
        && command_exists("kysec_set").await
}

/// 对目录下所有可执行文件与库（*.so*/*.a/*.la）加白，与安装脚本规则一致。
async fn kysec_whitelist_dir(dir: &str) {
    let mut cmd = Command::new("find");
    cmd.arg(dir)
        .arg("-type").arg("f")
        .arg("(")
        .arg("-executable")
        .arg("-o")
        .arg("-name").arg("*.so*")
        .arg("-o")
        .arg("-name").arg("*.a")
        .arg("-o")
        .arg("-name").arg("*.la")
        .arg("-o")
        .arg("-name").arg("*.ko")
        .arg(")");
    if let Ok(output) = cmd.output().await {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let f = line.trim();
            if !f.is_empty() {
                let _ = Command::new("kysec_set")
                    .args(["-n", "exectl", "-v", "verified"])
                    .arg(f)
                    .status()
                    .await;
            }
        }
    }
}

/// 升级后恢复：检测标记文件 → 加白 /opt/osec、/opt/EndpointSecurityApp → 恢复各安全功能 → 删除标记文件。
async fn kysec_restore_after_upgrade() {
    if !is_kysec_available().await {
        return;
    }
    if !Path::new(KYSEC_PENDING_FILE).exists() {
        return;
    }
    let content = fs::read_to_string(KYSEC_PENDING_FILE).unwrap_or_default();

    kysec_whitelist_dir("/opt/osec").await;
    kysec_whitelist_dir("/opt/EndpointSecurityApp").await;
    kysec_whitelist_dir("/opt/vigilixav").await;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((feature, value)) = line.split_once('=') {
            let feature = feature.trim();
            let value = value.trim();
            if feature.is_empty() || value.is_empty() {
                continue;
            }
            let _ = Command::new("setstatus")
                .args(["-f", feature, value])
                .status()
                .await;
        }
    }

    let _ = fs::remove_file(KYSEC_PENDING_FILE);
}

/// eBPF 模式下发管理服务器 IP（写入 server_ips/server_ips6 BPF map）。
/// driver 模式的 netlink 0x703 在启动段保持原逻辑，不经过此函数。
/// 调用方需已持有/读取配置并传入 ips，避免在 cfg 锁内重复加锁造成死锁。
fn apply_server_ip_filter(backend: &dyn SecurityBackend, ips: &[std::net::IpAddr]) {
    if ips.is_empty() {
        return;
    }
    match backend.write_server_ips(ips) {
        Ok(()) => log_info!("[startup] 对外通信日志过滤服务器 IP: {:?}", ips),
        Err(e) => log_error!("[startup] 下发服务器 IP 过滤失败: {}", e),
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    ensure_single_instance(); 
    // 初始化日志
    CustomLogger::init("/opt/osec/osec_backend.conf")
        .await
        .expect("无法初始化日志");
    // panic 默认只写 stderr；daemon 化后 stderr 指向已关闭的 pty，panic 会彻底静默
    install_panic_hook();
    // 忽略 SIGPIPE 信号
    unsafe {
        let mut sa: sigaction = std::mem::zeroed();
        sa.sa_sigaction = SIG_IGN as usize;
        sa.sa_flags = SA_RESTART;
        sigemptyset(&mut sa.sa_mask);
        if sigaction(SIGPIPE, &sa, std::ptr::null_mut()) != 0 {
            panic!("sigaction failed to set SIGPIPE to ignore");
        }
    }
    log_info!("程序开始启动");

    // 升级后 KYSEC 恢复：若存在标记文件，说明刚经历一次升级，加白并恢复执行控制
    //kysec_restore_after_upgrade().await;

    // 卸载现有内核驱动（driver 模式才会用，ebpf 模式跳过）
    // 如果卸载失败，记录失败次数，后续可能跳过驱动加载
    match unload_driver() {
        Err(e) => {
            kernel_module::increment_driver_fail_count();
            log_error!("驱动卸载失败: {} (fail_count={})", e, kernel_module::read_driver_fail_count());
        }
        Ok(()) => {
            log_info!("驱动卸载检查完成");
        }
    }

    // 初始化 BootManager
    let init = BootManager::init().await;

    // 初始化 SQLite 数据库（受 [SQLITE_DB] 和 [DB_POLICY] 开关控制）
    local_store::init_all();

    // 启动早期同步探测服务器连通性：拿到 token 才算真正在线。
    // 在线则跳过 DB 进程策略加载（交给服务器重推），离线才加载本地表并下发。
    // 先给管理服务器装好正确出口的路由，再做在线探测，避免 /v1/auth 走错网卡超时。
    ensure_server_route_before_online();

    let online = match online::probe_online(Duration::from_secs(5)).await {
        Some(_) => { log_info!("[startup] 在线探测成功（拿到 token），跳过 DB 进程策略加载"); true }
        None => { log_info!("[startup] 在线探测失败（拿不到 token），按离线处理"); false }
    };

    // 从 DB 恢复策略到内存（仅 SQLite 开关开启时生效）。
    // 具体加载统一由 task::policy_store 在后端就绪后执行（DB 单一来源）。
    {
        let cfg = NETINFO_CONFIG.lock().unwrap();
        let db_enabled = cfg.sqlite_db.enabled;
        let load_process = cfg.db_policy.process_policy;
        let load_peripheral = cfg.db_policy.peripheral_policy;
        let usb_protect = cfg.usb_protect;
        drop(cfg);
        log_info!("[startup] cfg: sqlite_db.enabled={} db_policy.process_policy={} db_policy.peripheral_policy={} usb_protect={} online={}",
            db_enabled, load_process, load_peripheral, usb_protect, online);
    }

    // 创建通信通道
    // 文件审计通道：4096 在压测/告警风暴下容易被 try_send 填满（no available capacity），
    // 提高到 16384，降低突发场景下的告警丢弃概率。
    let (file_audit_log_tx, file_audit_log_rx) = mpsc::channel::<AuditLogInfo>(8192);
    reporter::set_audit_log_tx(file_audit_log_tx.clone());
    let (auto_process_tx, auto_process_rx) = mpsc::channel::<AuditProcess>(4096);
    reporter::set_auto_process_tx(auto_process_tx.clone());
    // 进程启动系统日志（eBPF 模式）：/v1/putsyslog
    let (edr_process_tx, edr_process_rx) = mpsc::channel::<EdrProcessLog>(4096);
    reporter::set_edr_process_tx(edr_process_tx.clone());
    let (token_tx, token_rx) = mpsc::channel::<String>(8);
    let (host_is_offline_tx, host_is_offline_rx) = mpsc::channel::<bool>(8);

    // LeakGuard DLP capture adapters: eBPF tap and driver (netlink/zcopy) tap.
    #[cfg(feature = "ebpf")]
    let mut dlp_bpf_ebpf: Option<Arc<ebpf_backend::EbpfBackend>> = None;
    let dlp_ebpf_adapter = Arc::new(lg_backend::legacy::LegacyEbpfAdapter::new());
    let dlp_driver_adapter = Arc::new(
        lg_backend::legacy::LegacyDriverAdapter::new()
            .with_host(lg_core::HostId::from(dlp::local_hostname())),
    );

    // 捕获 eBPF 后端引用，供策略下发完成后再启动后台 MD5 扫描（避免与下发互锁）
    #[cfg(feature = "ebpf")]
    let mut ebpf_scan: Option<Arc<ebpf_backend::EbpfBackend>> = None;

    // ── 后端选择 ──
    {
        let mut cfg = NETINFO_CONFIG.lock().unwrap();
        // 提前算好服务器 IP（此处置于 cfg 锁内，后续避免重复加锁死锁）
        let server_ips = cfg.get_server_ips();
        let backend_mode = cfg.backend_mode.clone();
        let admission_enabled = cfg.admission.enabled;
        let admission_mode = cfg.admission.mode;
        let admission_switch = cfg.admission_switch;
        // .o 加载由 [EBPF] 段独立控制，服务器 SWITCH/PROTECT 只控制运行时行为
        let proc_enabled = cfg.ebpf_proc_agent;
        // 勒索防护复用 file_agent 的 LSM 钩子；即使 EBPF_FILE_AGENT=0，
        // 只要 EXTORTION_SWITCH=1 也必须加载 file_agent，否则勒索规则无法生效。
        let file_enabled = cfg.ebpf_file_agent || cfg.extortion_switch || cfg.extortion_protect;
        let net_enabled = cfg.ebpf_net_agent;
        let extortion_switch = cfg.extortion_switch;
        let extortion_protect = cfg.extortion_protect;
        log_info!("[eBPF] 模块加载: proc={}, file={}, net={}", proc_enabled, file_enabled, net_enabled);
        log_info!("[eBPF] 运行时开关: proc_switch={}, file_switch={}, extortion_switch={} | 模式: proc_protect={}, file_protect={}, extortion_protect={}",
            cfg.proc_switch, cfg.file_switch, extortion_switch, cfg.proc_protect, cfg.file_protect, extortion_protect);

        log_info!("后端模式: {}", backend_mode);

        let backend: Arc<dyn SecurityBackend> = match backend_mode.as_str() {
            #[cfg(feature = "ebpf")]
            "ebpf" => {
                // 纯 eBPF 模式：不加载驱动，直接初始化 eBPF
                log_info!("===== 进入 eBPF 模式 =====");
                log_info!("[eBPF] 检测系统能力...");
                let cap = EbpfCapability::check();
                log_info!("[eBPF] 内核版本: {} (ok={})", cap.kernel_version, cap.kernel_ok);
                log_info!("[eBPF] BTF: {}  |  BPF LSM: {}  |  bpffs: {}",
                    cap.btf_ok, cap.bpf_lsm_ok, cap.bpf_fs_ok);
                for warning in cap.warnings() {
                    log_warn!("[eBPF] ⚠️ {}", warning);
                }
                if !cap.all_ok() {
                    for reason in cap.fail_reasons() {
                        log_error!("[eBPF] ❌ 能力检测失败: {}", reason);
                    }
                    std::process::exit(1);
                }
                log_info!("[eBPF] ✅ 能力检测通过");

                log_info!("[eBPF] 使用接口: {}", cfg.ifcfg);
                log_info!("[eBPF] 创建 EbpfBackend (bpf_dir=/opt/osec/bpf)...");
                let ebpf = Arc::new(EbpfBackend::new(
                    "/opt/osec/bpf",
                    file_enabled, cfg.file_switch, cfg.file_protect, cfg.tamper_dir_guard,
                    proc_enabled, cfg.proc_switch, cfg.syslog_process_switch, cfg.proc_protect,
                    extortion_switch, extortion_protect,
                    net_enabled,
                    cfg.ebpf_dns_agent,
                    cfg.syslog_dns_switch,
                    &cfg.ifcfg, "xdp",
                    cfg.ebpf_proc_rules_max_entries,
                ).unwrap_or_else(|e| {
                    log_error!("EbpfBackend 创建失败: {}", e);
                    std::process::exit(1);
                }));

                // 在 attach LSM + 开启保护模式之前，先把信任进程白名单下发到 proc_rules。
                // 否则保护模式一开、白名单还没写入，agent 自身调用的 /usr/sbin/tc 等信任进程会被拦截。
                // 此时 BPF maps 已由 EbpfBackend::new() 创建（proc_rules 已存在），可安全写入。
                set_backend(ebpf.clone());
                init_dpi_writer();
                pattern::process_pattern_rules_mgr::PROCESS_PATTERN_RULES_MGR.lock().init();

                // kprobe 在 init() 内挂载；服务器 IP 过滤表必须在挂载前写好，
                // 避免启动瞬间 agent 自身心跳被误报为“对外通信”。
                apply_server_ip_filter(ebpf.as_ref(), &server_ips);
                if let Err(e) = ebpf.init() {
                    log_error!("[eBPF] ❌ EbpfBackend 初始化失败: {}", e);
                    std::process::exit(1);
                }
                // init() 内会关闭 feature_switches[1] 避免空表误报，
                // 此时信任白名单已写入 proc_rules，可以安全开启进程检测。
                ebpf.enable_proc_detection();
                log_info!("[eBPF] ✅ EbpfBackend 初始化完成，所有 BPF 程序已加载到内核");

                // 扫描系统可执行文件目录（hash→inode 映射）留到策略下发之后再启动，
                // 避免与 apply_loaded_policy_to_kernel 争抢 md5_map 锁导致主线程阻塞。
                ebpf_scan = Some(ebpf.clone());

                // 把 LeakGuard DLP tap 挂到 ringbuf reader 上
                dlp_ebpf_adapter.install_on_ebpf_backend(&ebpf);

                // 独立 DLP BPF 采集器（不依赖 file_agent / 防篡改 / 防勒索）
                match dlp::setup_dlp_bpf_collector(&ebpf, "/opt/osec/bpf", &cfg.dlp) {
                    Ok(()) => dlp_bpf_ebpf = Some(ebpf.clone()),
                    Err(e) => {
                        log_warn!("[LeakGuard] 独立 DLP BPF 采集器启动失败（不影响其他功能）: {}", e);
                    }
                }

                // 启动 eBPF 进程/文件事件 ring buffer reader（拦截/监控告警上报）
                ebpf.start_proc_event_reader();
                ebpf.start_file_event_reader();
                // 启动网络事件 ring buffer reader（虚开端口/重定向命中 → 告警队列）
                ebpf.start_net_event_reader();
                // 启动对内/对外通信 ring buffer reader（netlog_events → syslog 队列）
                ebpf.start_netlog_event_reader();
                ebpf.start_vir_port_neigh_resolver();
                ebpf.start_dns_event_reader();
                ebpf.start_container_scan_loop();
                // 自保后门：Unix socket .self.sock，口令 `veda <YYYY+MD+1> 0` 关自保（复刻驱动 /proc/osec/self）
                ebpf.start_self_backdoor();
                // 虚开端口/对内对外通信告警上报 worker：批量 POST（对齐驱动模式路径）
                {
                    let bm = Arc::new(init.clone());
                    let bm_netlog = bm.clone();
                    tokio::spawn(async move {
                        reporter::fake_port_audit::run_open_port_audit_worker(bm).await;
                    });
                    tokio::spawn(async move {
                        reporter::net_log_audit::run_net_log_worker(bm_netlog).await;
                    });
                }

                // 准入控制：ECN-Echo
                if admission_enabled && admission_mode == 1 {
                    if let Err(e) = ebpf.write_tcp_force_ecn(true) {
                        log_error!("eBPF ECN 设置失败: {}", e);
                    }
                }

                cfg.mod_ver = ebpf_mod_ver("ebpf");
                ebpf
            }
            _ => {
                // driver 模式：先检查失败计数，超过上限则跳过驱动，直接 fallback eBPF
                let mod_ver = if kernel_module::should_skip_driver() {
                    log_warn!("驱动连续失败已达 {} 次上限，跳过内核驱动加载，尝试 eBPF",
                        kernel_module::read_driver_fail_count());
                    String::new()
                } else {
                    let mut init_clone = init.clone();
                    match init_clone.load_kernel_driver().await {
                        Ok(ver) => {
                            kernel_module::reset_driver_fail_count();
                            ver
                        }
                        Err(e) => {
                            log_error!("驱动加载失败: {}", e);
                            let count = kernel_module::increment_driver_fail_count();
                            log_warn!("驱动失败次数: {}/{}", count, kernel_module::MAX_DRIVER_FAILURES);
                            String::new()
                        }
                    }
                };

                if !mod_ver.is_empty() {
                    log_info!("驱动加载成功: {}", mod_ver);
                    cfg.mod_ver = mod_ver;
                    ensure_kernel_hold();

                    // 准入控制通过 /proc
                    if admission_enabled {
                        let proc_path = "/proc/osec/tcp_force_ecn";
                        if std::path::Path::new(proc_path).exists() {
                            let val = match admission_mode {
                                0 => "0", 1 => "1", 2 => "0", _ => "0",
                            };
                            let _ = std::fs::write(proc_path, val);
                        }
                    }

                    Arc::new(DriverBackend::new())
                } else {
                    // 驱动失败，fallback 到 eBPF（如果编译时启用）
                    #[cfg(feature = "ebpf")]
                    {
                        log_warn!("驱动加载失败，尝试 fallback 到 eBPF 模式");
                        let cap = EbpfCapability::check();
                        for warning in cap.warnings() {
                            log_warn!("[eBPF] ⚠️ {}", warning);
                        }
                        if !cap.all_ok() {
                            for reason in cap.fail_reasons() {
                                log_error!("eBPF 能力检测失败: {}", reason);
                            }
                            log_warn!("驱动和 eBPF 均不可用，以空后端模式继续运行");
                            cfg.mod_ver = "noop".to_string();
                            Arc::new(NoopBackend)
                        } else {
                            match EbpfBackend::new(
                                "/opt/osec/bpf",
                                file_enabled, cfg.file_switch, cfg.file_protect, cfg.tamper_dir_guard,
                                proc_enabled, cfg.proc_switch, cfg.syslog_process_switch, cfg.proc_protect,
                                extortion_switch, extortion_protect,
                                net_enabled,
                                cfg.ebpf_dns_agent,
                                cfg.syslog_dns_switch,
                                &cfg.ifcfg, "xdp",
                                cfg.ebpf_proc_rules_max_entries,
                            ) {
                                Ok(raw_ebpf) => {
                                    let ebpf = Arc::new(raw_ebpf);
                                    // 保护模式生效前先下发信任进程白名单（同主 eBPF 分支）
                                    set_backend(ebpf.clone());
                                    init_dpi_writer();
                                    pattern::process_pattern_rules_mgr::PROCESS_PATTERN_RULES_MGR.lock().init();
                                    // 过滤表先于 kprobe 挂载写入（同主 eBPF 分支）
                                    apply_server_ip_filter(ebpf.as_ref(), &server_ips);
                                    if let Err(e) = ebpf.init() {
                                        log_error!("EbpfBackend fallback init 失败: {}", e);
                                        log_warn!("eBPF 初始化失败，以空后端模式继续运行");
                                        cfg.mod_ver = "noop".to_string();
                                        Arc::new(NoopBackend)
                                    } else {
                                        // init() 内会关闭 feature_switches[1] 避免空表误报，
                                        // 此时信任白名单已写入 proc_rules，可以安全开启进程检测。
                                        ebpf.enable_proc_detection();
                                        // 后台扫描同样后移（与主 eBPF 分支一致）
                                        ebpf_scan = Some(ebpf.clone());
                                        dlp_ebpf_adapter.install_on_ebpf_backend(&ebpf);
                                        match dlp::setup_dlp_bpf_collector(&ebpf, "/opt/osec/bpf", &cfg.dlp) {
                                            Ok(()) => dlp_bpf_ebpf = Some(ebpf.clone()),
                                            Err(e) => {
                                                log_warn!("[LeakGuard] 独立 DLP BPF 采集器启动失败（不影响其他功能）: {}", e);
                                            }
                                        }
                                        ebpf.start_proc_event_reader();
                                        ebpf.start_file_event_reader();
                                        ebpf.start_net_event_reader();
                                        ebpf.start_netlog_event_reader();
                                        ebpf.start_vir_port_neigh_resolver();
                ebpf.start_dns_event_reader();
                                        ebpf.start_container_scan_loop();
                                        // 自保后门：Unix socket .self.sock（复刻驱动 /proc/osec/self）
                                        ebpf.start_self_backdoor();
                                        // 虚开端口/对内对外通信告警上报 worker：批量 POST（对齐驱动模式路径）
                                        {
                                            let bm = Arc::new(init.clone());
                                            let bm_netlog = bm.clone();
                                            tokio::spawn(async move {
                                                reporter::fake_port_audit::run_open_port_audit_worker(bm).await;
                                            });
                                            tokio::spawn(async move {
                                                reporter::net_log_audit::run_net_log_worker(bm_netlog).await;
                                            });
                                        }

                                        // 准入控制：ECN-Echo
                                        if admission_enabled && admission_mode == 1 {
                                            if let Err(e) = ebpf.write_tcp_force_ecn(true) {
                                                log_error!("eBPF ECN 设置失败: {}", e);
                                            }
                                        }

                                        cfg.mod_ver = ebpf_mod_ver("ebpf-fallback");
                                        ebpf
                                    }
                                }
                                Err(e) => {
                                    log_error!("EbpfBackend fallback 创建失败: {}", e);
                                    log_warn!("eBPF 创建失败，以空后端模式继续运行");
                                    cfg.mod_ver = "noop".to_string();
                                    Arc::new(NoopBackend)
                                }
                            }
                        }
                    }
                    #[cfg(not(feature = "ebpf"))]
                    {
                        log_warn!("驱动加载失败，eBPF 未编译，以空后端模式继续运行");
                        cfg.mod_ver = "noop".to_string();
                        Arc::new(NoopBackend)
                    }
                }
            }
        };

        // 设置全局后端
        set_backend(backend);

        // 注册 DPI writer 适配器，使 PatternRulesMgr 的 DPI 下发走 SecurityBackend
        init_dpi_writer();

        // 启动时根据配置文件应用自保开关（离线/在线都生效，不依赖 token/服务器）。
        // 自保走专用 self_protect_dirs + protected_pids，与 DPI dir_policies 完全独立。
        // 仅 eBPF 后端（含 driver 失败后的 ebpf-fallback）；driver 模式走 netlink/驱动逻辑。
        let is_ebpf_backend = common::backend::get_backend()
            .map(|b| b.name() == "ebpf")
            .unwrap_or(false);
        if is_ebpf_backend {
            let self_protect = cfg.self_protect_switch;
            if let Err(e) = common::backend::with_backend(|b| b.write_self_protection(self_protect as u32)) {
                log_warn!("[eBPF] 启动应用自保开关失败: {}", e);
            }
        }

        let _ = cfg.to_ini(&format!("{}/net_info.ini", cfg.app_path));

        // 初始化 ADMISSION 全局变量
        agent_local_svc::ADMISSION_MODE.store(admission_mode, std::sync::atomic::Ordering::Relaxed);
        if admission_mode == 2 {
            agent_local_svc::ADMISSION_EFFECTIVE.store(admission_switch as u8, std::sync::atomic::Ordering::Relaxed);
        } else {
            agent_local_svc::ADMISSION_EFFECTIVE.store(admission_mode, std::sync::atomic::Ordering::Relaxed);
        }
        if admission_enabled && admission_mode == 2 {
            let hub = agent_local_svc::AgentDataHub::new();
            hub.start_auto_detect();
        }
        drop(cfg);
    }

    // ── 策略单一来源：后端就绪后统一从 SQLite 加载并下发 ──
    // 默认进程白名单是代码内常量，不属于服务器/gRPC 策略，先初始化。
    pattern::process_pattern_rules_mgr::PROCESS_PATTERN_RULES_MGR.lock().init();
    // GLOBAL_PATTERN_MGR 由 policy_store 读取 DB 后使用，必须先注册。
    task::task_fetcher::GLOBAL_PATTERN_MGR.set(init.pattern_mgr()).ok();
    task::policy_store::mark_backend_ready();

    // 自保固定文件规则（非服务器策略）在 DB 策略加载后安装一次；之后开关变化
    // 只切内核开关，不再重建 DPI 表。
    {
        let mod_ver = NETINFO_CONFIG.lock().unwrap().mod_ver.clone();
        if !mod_ver.is_empty() {
            let mgr = init.pattern_mgr();
            let mut pm = mgr.lock().unwrap();
            pm.ensure_self_file_rules();
        }
    }

    // 启动时若 usb_protect 开启，物理禁用所有已加载的黑名单设备（策略已从 DB 加载）
    {
        let usb_protect = NETINFO_CONFIG.lock().unwrap().usb_protect;
        if usb_protect {
            let black_eids: Vec<String> = {
                let guard = udisk::list::SHARED_USB_LIST.lock().unwrap();
                guard.get_blacklist().iter().map(|d| d.perpheral_eid.clone()).collect()
            };
            if !black_eids.is_empty() {
                log_info!("[startup] usb_protect 开启，禁用 {} 个已加载黑名单设备", black_eids.len());
                udisk::monitor::handle_blacklist_update(&black_eids);
            }
        }
    }

    // 策略下发完成后再启动 eBPF 后台 MD5 扫描，避免与下发争抢 md5_map 锁阻塞主线程。
    #[cfg(feature = "ebpf")]
    if let Some(ebpf) = ebpf_scan {
        let scan_dirs: Vec<String> = [
            "/bin", "/usr/bin", "/usr/sbin", "/usr/local/bin",
        ].iter().map(|s| s.to_string()).collect();
        tokio::task::spawn_blocking(move || {
            if let Err(e) = ebpf.scan_executables(&scan_dirs, true) {
                log_error!("[EbpfBackend] 扫描可执行文件失败: {}", e);
            }
            // 扫描完成后，从 DB 重建非扫描目录(/opt 等)可执行文件的 md5_map，
            // 避免重启后这些白名单进程再次被拦截一次。
            if let Err(e) = ebpf.load_md5_inode_cache() {
                log_error!("[EbpfBackend] 从 DB 加载 md5_inode_cache 失败: {}", e);
            }
            // 扫描容器 overlay rootfs 中的可执行文件（Docker/Podman/containerd），
            // 路径存储为容器内逻辑路径（如 /bin/ls），不含 overlay 前缀。
            if let Err(e) = ebpf.scan_container_overlays() {
                log_error!("[EbpfBackend] 扫描容器 overlay 失败: {}", e);
            }
            // 枚举运行中进程（含容器/其它 mount ns 进程），预填 inode_md5_map：
            // 容器里已运行的二进制后续 exec 时能直接命中缓存，不依赖 /proc/<pid>/root 的瞬时时序。
            if let Err(e) = ebpf.scan_running_processes() {
                log_error!("[EbpfBackend] 枚举运行进程预填 inode_md5_map 失败: {}", e);
            }
        });
        log_info!("eBPF md5_map 后台扫描已启动");
    }

    // 初始 AGENT_MODE 以启动探测结果为准（token 才是真正上线的依据）
    if online {
        AGENT_MODE.store(AgentMode::Online as u8, std::sync::atomic::Ordering::Relaxed);
    } else {
        AGENT_MODE.store(AgentMode::Offline as u8, std::sync::atomic::Ordering::Relaxed);
        ADMISSION_NETWORK_ANOMALY.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    log_info!("当前模式: {}", if online { "在线" } else { "离线" });

    // 创建 Netlink 套接字（仅驱动后端需要；eBPF/noop 不加载 osec_base，跳过）
    let nl_sock = if common::backend::is_driver_backend() {
        NlSockInfo::create_socket()
            .map_err(|e| {
                logging::log_error!("Netlink套接字创建失败: {}", e);
                e
            })
            .ok()
    } else {
        logging::log_info!("[backend] 当前非 driver 后端，跳过 Netlink 套接字初始化");
        None
    };


    if let Some(ref sock) = nl_sock {
        match send_data_to_kernel(sock) {
            Ok(msg) => log_info!("向内核发送数据成功: {}", msg),
            Err(e) => log_error!("向内核发送数据失败: {}", e),
        }
        let cfg = NETINFO_CONFIG.lock().unwrap();

        if let Ok(ip) = cfg.server_ip.parse::<IpAddr>() {
            let bytes = match ip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            // 这里调用 send_message
            sock.send_message(0x703, &bytes)?; // 或者用 match 处理错误
        } else {
            log_error!("Invalid IP address: {}", cfg.server_ip);
        }

        // driver 模式：启动时按配置下发自保防 kill 开关（离线/从未上线也生效）。
        // eBPF 模式的自保已在后端初始化阶段写入专用 map，避免重复。
        if !cfg.mod_ver.starts_with("ebpf") && cfg.self_protect_switch {
            match sock.send_uint32(0x103, 1) {
                Ok(_) => log_info!("启动下发自保开关: 开 (netlink 0x103)"),
                Err(e) => log_warn!("启动下发自保开关失败: {}", e),
            }
        }

        drop(cfg);
    } else {
        log_error!("Netlink socket 未创建，跳过 send_data_to_kernel");
    }
/*
    // 初始化信号处理
    let sigint = unix_signal(SignalKind::interrupt())?;
    let  sigterm = unix_signal(SignalKind::terminate())?;
*/
    
    // 启动异步任务
    let start_services_handle = tokio::spawn({
        let mut init = init.clone();
        async move {
            init.start_services(token_tx, host_is_offline_rx)
                .await
                .map_err(|e| {
                    logging::log_error!("start_services 失败: {}", e);
                    std::io::Error::new(std::io::ErrorKind::Other, e)
                })
        }
    });

    let log_services_handler = tokio::spawn({
        let mut init = init.clone();
        async move {
            init.start_log_services(file_audit_log_rx)
                .await
                .map_err(|e| {
                    logging::log_error!("start_log_services 失败: {}", e);
                    std::io::Error::new(std::io::ErrorKind::Other, e)
                })
        }
    });

    let auto_process_handle = tokio::spawn({
        let mut init = init.clone();
        async move {
            init.start_auto_process_services(auto_process_rx)
                .await
                .map_err(|e| {
                    logging::log_error!("start_auto_process_services 失败: {}", e);
                    std::io::Error::new(std::io::ErrorKind::Other, e)
                })
        }
    });

    let edr_process_handle = tokio::spawn({
        let mut init = init.clone();
        async move {
            init.start_edr_process_services(edr_process_rx)
                .await
                .map_err(|e| {
                    logging::log_error!("start_edr_process_services 失败: {}", e);
                    std::io::Error::new(std::io::ErrorKind::Other, e)
                })
        }
    });

    let task_fetcher_handle = tokio::spawn({
        let mut init = init.clone();
        let nl_sock = nl_sock.clone();
        async move {
            init.task_fetcher(host_is_offline_tx, token_rx, nl_sock)
                .await
                .map_err(|e| {
                    logging::log_error!("task_fetcher 失败: {}", e);
                    std::io::Error::new(std::io::ErrorKind::Other, e)
                })
        }
    });

    let timer_task_handle = tokio::spawn({
        let mut init = init.clone();
        async move {
            init.start_timer_task()
                .await
                .map_err(|e| {
                    logging::log_error!("start_timer_task 失败: {}", e);
                    std::io::Error::new(std::io::ErrorKind::Other, e)
                })
        }
    });

    // 关键后台任务守护：这些任务一旦 panic 或提前返回，进程就变成
    // "还活着但不拉任务、不上报、自保也关不掉"的半死状态，外部完全看不出来。
    // 统一交给 watchdog：任一任务结束 = 业务链已断 -> 清理后退出，由 systemd/osecmonitor 拉起。
    spawn_critical_watchdog(vec![
        ("start_services(online)", start_services_handle),
        ("task_fetcher", task_fetcher_handle),
        ("log_services", log_services_handler),
        ("auto_process", auto_process_handle),
        ("edr_process", edr_process_handle),
        ("timer_task", timer_task_handle),
    ]);

    let event_handler = Arc::new(Mutex::new(EventHandler::new()));
    {
        let mut handler = event_handler.lock().await;
        handler
            .set_driver_event_tap(dlp_driver_adapter.driver_event_tap())
            .await;
    }
    let event_handler_send = Arc::clone(&event_handler);
    let mut task_kernel_rcv_handler = None;
    if let Some(nl_sock) = nl_sock {
        let tx = file_audit_log_tx.clone();
        let nl_sock_send = nl_sock.clone();
        let mut init_send = init.clone();
        if let Err(e) = init_send
            .start_kernel_send_handler(nl_sock_send, event_handler_send, tx)
            .await
        {
            logging::log_error!("start_kernel_send_handler 失败: {}", e);
        }
        let event_handler_rcv = Arc::clone(&event_handler);
        task_kernel_rcv_handler = Some(tokio::spawn({
            let mut init = init.clone();
            let nl_sock = nl_sock.clone();
            async move {
                init.start_kernel_rcv_handler(nl_sock, event_handler_rcv)
                    .await
                    .map_err(|e| {
                        logging::log_error!("start_kernel_rcv_handler 失败: {}", e);
                        std::io::Error::new(std::io::ErrorKind::Other, e)
                    })
            }
        }));
    } else {
        logging::log_error!("无法创建 socket，跳过内核事件处理");
    }

    // 启动 LeakGuard DLP 事件消费循环（独立线程，不阻塞原有 Agent 业务）
    let dlp_backend_kind = if common::backend::is_ebpf_backend() {
        lg_core::BackendKind::Bpf
    } else if common::backend::is_driver_backend() {
        lg_core::BackendKind::Driver
    } else {
        lg_core::BackendKind::UserSpace
    };
    let mut dlp_runtime = match dlp::DlpRuntime::start(
        dlp_backend_kind,
        Arc::clone(&dlp_ebpf_adapter),
        Arc::clone(&dlp_driver_adapter),
    ) {
        Ok(Some(runtime)) => {
            log_info!("[LeakGuard] DLP 事件消费循环已启动 (backend={:?})", dlp_backend_kind);
            Some(runtime)
        }
        Ok(None) => {
            log_info!("[LeakGuard] DLP 已禁用 ([DLP] ENABLED=0)，不启动事件消费循环");
            None
        }
        Err(e) => {
            log_error!("[LeakGuard] DLP 启动失败（不影响现有 Agent）: {}", e);
            None
        }
    };

    // 仅在 DLP 消费管线就绪后再启动独立 BPF reader，避免启动阶段积压大量文件事件。
    #[cfg(feature = "ebpf")]
    if let Some(ebpf) = dlp_bpf_ebpf.take() {
        if dlp_runtime.is_some() {
            ebpf.start_dlp_event_reader();
        }
    }

    // 读取系统组件开关
    let (sys_usb, sys_docker) = {
        let cfg = NETINFO_CONFIG.lock().unwrap();
        (cfg.system.usb_hotplug, cfg.system.docker_monitor)
    };

    // 创建USB热插拔信号通道
    let (usb_hotplug_tx, usb_hotplug_rx) = mpsc::channel::<bool>(100);

    let usb_monitor_handle = if sys_usb {
        Some(tokio::spawn({
            let mut init = init.clone();
            let tx = file_audit_log_tx.clone();
            async move {
                init.start_usb_services(tx, usb_hotplug_tx)
                    .await
                    .map_err(|e| {
                        logging::log_error!("start_usb_services 失败: {}", e);
                        std::io::Error::new(std::io::ErrorKind::Other, e)
                    })
            }
        }))
    } else {
        log_info!("[SYSTEM] USB_HOTPLUG=0，跳过 USB 服务启动");
        None
    };

    let usb_hotplug_handler_handle = if sys_usb {
        Some(tokio::spawn({
            let mut init = init.clone();
            async move {
                init.start_usb_hotplug_handler(usb_hotplug_rx)
                    .await
                    .map_err(|e| {
                        logging::log_error!("start_usb_hotplug_handler 失败: {}", e);
                        std::io::Error::new(std::io::ErrorKind::Other, e)
                    })
            }
        }))
    } else {
        None
    };

    let start_docker_monitor_handle = if sys_docker && common::backend::is_driver_backend() {
        Some(tokio::spawn({
            let mut init = init.clone();
            async move {
                init.start_docker_monitor_services()
                    .await
                    .map_err(|e| {
                        logging::log_error!("start_docker_monitor_services 失败: {}", e);
                        std::io::Error::new(std::io::ErrorKind::Other, e)
                    })
            }
        }))
    } else {
        if sys_docker {
            log_info!("[SYSTEM] 当前非 driver 后端，跳过 Docker /proc/osec/docker_rt 监控");
        } else {
            log_info!("[SYSTEM] DOCKER_MONITOR=0，跳过 Docker 监控服务启动");
        }
        None
    };

    // 启动病毒扫描 gRPC 服务
    let virus_scan_handle = tokio::spawn({
        let mut init = init.clone();
        async move {
            init.start_virus_scan_grpc_service()
                .await
                .map_err(|e| {
                    logging::log_error!("start_virus_scan_grpc_service 失败: {}", e);
                    std::io::Error::new(std::io::ErrorKind::Other, e)
                })
        }
    });
    // 升级后 KYSEC 恢复：若存在标记文件，说明刚经历一次升级，加白并恢复执行控制
    kysec_restore_after_upgrade().await;

    // 等待所有任务完成或接收退出信号
    println!("程序正在运行，按 Ctrl+C 或发送 SIGTERM 退出...");

    shutdown_signal().await;
    log_info!("程序退出，执行清理...");

    // 前台 Ctrl+C 必须一定能退出：清理里任何一步（loader 锁、XDP/TC detach、
    // rmmod）卡住都不该让进程赖着不走。3 秒兜底强制退出。
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(3));
        logging::log_error!("[shutdown] 清理超时 3s，强制退出");
        unsafe { libc::_exit(0) };
    });

    if let Some(runtime) = dlp_runtime.take() {
        runtime.stop();
        logging::log_info!("[LeakGuard] DLP 事件消费循环已停止");
    }

    // 后端清理：eBPF 模式还原 NET_AGENT 设置的 sysctl（accept_local / ip_forward）
    logging::log_info!("[shutdown] 卸载 eBPF/XDP/TC ...");
    if let Some(b) = common::backend::get_backend() {
        b.shutdown();
    }
    logging::log_info!("[shutdown] eBPF 清理完成");

    // 卸载驱动
    if let Err(e) = unload_driver() {
        log_error!("卸载驱动失败: {}", e);
    } else {
        log_info!("驱动卸载成功");
    }

    // 可选：等待一小段时间让日志 flush（如果日志是异步的）
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    log_info!("程序已安全退出");
     std::process::exit(0);
    //Ok(())

}

/// 安装 panic hook：把 panic 的线程名、位置、内容写进 backend.log。
///
/// Rust 的 panic 默认只写 stderr，而 agent 常以前台/daemon 方式长期运行，
/// stderr 一旦丢失，panic 就完全静默 —— 现场只能看到"日志写到一半没了"。
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        let payload = info.payload();
        let msg = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<非字符串 panic payload>".to_string());
        logging::log_error!(
            "[panic] 线程='{}' 位置={} 内容={}",
            std::thread::current().name().unwrap_or("<unnamed>"),
            location,
            msg
        );
        // 保留默认行为：RUST_BACKTRACE=1 时仍能拿到栈
        default_hook(info);
    }));
}

/// 关键后台任务 watchdog。
///
/// 这些任务都是裸 `tokio::spawn`，panic 只结束那一个任务，进程本身继续运行，
/// 于是出现"自保还开着 + 不拉任务 + 后门失效"的半死状态（见 2026-11-26 现场分析）。
/// 这里轮询 JoinHandle，任一任务结束就当作致命错误：打印原因、走与正常退出相同的
/// 清理路径（卸载 XDP/TC，避免 filter 残留拦流量），然后 exit(1)。
fn spawn_critical_watchdog(
    mut tasks: Vec<(&'static str, tokio::task::JoinHandle<std::io::Result<String>>)>,
) {
    tokio::spawn(async move {
        loop {
            if let Some(pos) = tasks.iter().position(|(_, h)| h.is_finished()) {
                let (name, handle) = tasks.swap_remove(pos);
                let reason = match handle.await {
                    Ok(Ok(_)) => "任务正常返回，业务链已断".to_string(),
                    Ok(Err(e)) => format!("任务返回错误: {}", e),
                    Err(e) if e.is_panic() => format!("任务 panic: {}", e),
                    Err(e) => format!("任务被取消: {}", e),
                };
                logging::log_error!("[watchdog] 关键任务 {} 已结束（{}）", name, reason);
                logging::log_error!("[watchdog] 进程无法继续提供服务，执行清理后退出");
                if let Some(b) = common::backend::get_backend() {
                    b.shutdown();
                }
                if let Err(e) = unload_driver() {
                    logging::log_error!("[watchdog] 卸载驱动失败: {}", e);
                }
                // 给日志一点 flush 时间
                tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                logging::log_error!("[watchdog] 退出，交由 systemd/osecmonitor 重新拉起");
                std::process::exit(1);
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(300)).await;
        }
    });
}

async fn shutdown_signal() {
    let mut sigint = unix_signal(SignalKind::interrupt()).expect("注册 SIGINT 失败");
    let mut sigterm = unix_signal(SignalKind::terminate()).expect("注册 SIGTERM 失败");

    tokio::select! {
        _ = sigint.recv() => log_info!("收到 SIGINT (Ctrl+C)"),
        _ = sigterm.recv() => log_info!("收到 SIGTERM"),
    }
}

