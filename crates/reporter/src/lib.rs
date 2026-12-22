// crates/reporter/src/lib.rs
use serde::Serialize;
use std::sync::{Mutex, OnceLock};
use tokio::sync::mpsc;
use logging::{log_info, log_warn, log_error};
pub mod file_audit;
pub mod event_tap;
pub use event_tap::{DriverEventTap, SharedDriverEventTap};
pub mod process_audit;
pub mod fake_port_audit;
pub mod dnslog_audit;
pub mod self_protect;
pub mod netlink_msg;
pub mod net_service_log;
pub mod net_log_audit;
pub mod log_worker;
pub use log_worker::{StartBashLog, StartAutoProcess, StartEdrProcess};

/// 全局 mpsc 发送端：用于将告警推送到 log_worker → HTTP /v1/alertupload
pub static AUDIT_LOG_TX: OnceLock<Mutex<Option<mpsc::Sender<AuditLogInfo>>>> = OnceLock::new();

/// 由 main.rs 初始化：注册 mpsc sender 以供 eBPF 等后端上报告警
pub fn set_audit_log_tx(tx: mpsc::Sender<AuditLogInfo>) {
    let _ = AUDIT_LOG_TX.set(Mutex::new(Some(tx)));
}

/// 全局 mpsc 发送端：用于将不明进程推送到 auto_process_worker → HTTP /v1/autouploadprocess
pub static AUTO_PROCESS_TX: OnceLock<Mutex<Option<mpsc::Sender<AuditProcess>>>> = OnceLock::new();

/// 由 main.rs 初始化：注册 autouploadprocess 上报 sender
pub fn set_auto_process_tx(tx: mpsc::Sender<AuditProcess>) {
    let _ = AUTO_PROCESS_TX.set(Mutex::new(Some(tx)));
}

/// 全局 mpsc 发送端：进程启动系统日志 → HTTP /v1/putsyslog
/// 驱动模式由 ProcessAuditHandler 直接上报；eBPF 模式走此通道批量上报。
pub static EDR_PROCESS_TX: OnceLock<Mutex<Option<mpsc::Sender<EdrProcessLog>>>> = OnceLock::new();

/// 由 main.rs 初始化：注册 EdrProcessLog 上报 sender
pub fn set_edr_process_tx(tx: mpsc::Sender<EdrProcessLog>) {
    let _ = EDR_PROCESS_TX.set(Mutex::new(Some(tx)));
}

/// eBPF 后端调用：将进程启动系统日志送入 putsyslog 上报队列
pub fn send_to_edr_process(log: &EdrProcessLog) {
    let tx = EDR_PROCESS_TX.get();
    if tx.is_none() {
        log_error!("[上报] ❌ EdrProcessLog 通道未初始化");
        return;
    }
    if let Some(mutex) = tx {
        if let Ok(guard) = mutex.lock() {
            if let Some(ref tx) = *guard {
                if let Err(e) = tx.try_send(log.clone()) {
                    match e {
                        mpsc::error::TrySendError::Closed(_) => {
                            log_error!("[上报] ❌ EdrProcessLog 通道已关闭");
                        }
                        mpsc::error::TrySendError::Full(_) => {
                            log_error!("[上报] ❌ EdrProcessLog 通道已满，丢弃 pid={}", log.p_id);
                        }
                    }
                }
            }
        }
    }
}

/// eBPF 等后端调用：将不明进程信息送入 autouploadprocess 上报队列
pub fn send_to_autoupload_process(proc: &AuditProcess) {
    if let Some(mutex) = AUTO_PROCESS_TX.get() {
        if let Ok(guard) = mutex.lock() {
            if let Some(ref tx) = *guard {
                if let Err(e) = tx.try_send(proc.clone()) {
                    if matches!(e, mpsc::error::TrySendError::Closed(_)) {
                        log_error!("[上报] ❌ autouploadprocess 通道已关闭");
                    }
                }
            }
        }
    }
}
pub mod build_json;
pub use build_json::{build_alert_log_json,build_auto_process_list_json,build_batch_process_edr_json, build_open_port_json, build_dns_log_json, build_self_protect_alert_log_json};

use std::fs;
use std::path::PathBuf;
use users::{get_user_by_uid, os::unix::UserExt};
#[repr(u32)]
#[derive(Debug, PartialEq)]
pub enum RulesType {
    SelfProtectionType = 0,
    LesouProtectionType = 1,
    TamperProtectionType = 2,
}

impl RulesType {
    pub fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(RulesType::SelfProtectionType),
            1 => Some(RulesType::LesouProtectionType),
            2 => Some(RulesType::TamperProtectionType),
            _ => None,
        }
    }
}
#[derive(Serialize, Debug, Clone)]
pub struct AuditLogInfo {
    pub file_path: Option<String>,
    pub rename_dir: Option<String>,
    pub exception_process: Option<String>,
    pub md5: Option<String>,
    pub n_type: u16,
    pub n_level: u32,
    pub n_time: u64,
    pub notice_remark: Option<String>,
    pub peripheral_name: Option<String>,
    pub peripheral_remark: Option<String>,
    pub peripheral_eid: Option<String>,
    pub p_param: Option<String>,
}

/// Convert AuditLogInfo to AlertEvent and broadcast to gRPC AlertService.
/// 只广播三类：进程告警、文件审计、USB插拔。其余 n_type 不推 gRPC。
/// SSH 登录由 broadcast_ssh_log 单独处理。
/// 将告警推送到 HTTP 上报通道（log_worker → POST /v1/alertupload）
/// eBPF 等后端直接调用此函数，将告警同时送入 HTTP 上报队列
pub fn send_to_http_upload(log: &AuditLogInfo) {
    if let Some(mutex) = AUDIT_LOG_TX.get() {
        if let Ok(guard) = mutex.lock() {
            if let Some(ref tx) = *guard {
                match tx.try_send(log.clone()) {
                    Ok(_) => {
                        /*log_info!("[上报] ✅ 告警已推入上报队列 n_type={} path={:?}",
                            log.n_type, log.file_path);*/
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        log_warn!("[上报] ⚠️ 上报队列满，丢弃告警 n_type={}", log.n_type);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        log_error!("[上报] ❌ 上报通道已关闭");
                    }
                }
            }
        }
    }
}

pub fn broadcast_audit_log(log: &AuditLogInfo) {
    // 检查 ALERT_PUSH 开关：0=不推 gRPC，1=推（默认）
    let push_enabled = config::net_info::NETINFO_CONFIG.lock()
        .map(|c| c.grpc_alert_push)
        .unwrap_or(true);
    if !push_enabled {
        return;
    }

    let alert_type = match log.n_type {
        // 进程告警
        1001..=1002 | 1101..=1104 => 1, // PROCESS_ALERT
        // 模块告警
        1201..=1202 | 1301..=1302 => 1, // PROCESS_ALERT
        // 防篡改-文件夹
        2001..=2105 => 2, // FILE_ALERT
        // 防篡改-文件
        3001..=3105 => 2, // FILE_ALERT
        // 外设告警
        9003..=9008 => 3, // DEVICE_ALERT
        // 不在白名单内的不推 gRPC
        _ => return,
    };
    grpc_gateway::notify::broadcast_alert(grpc_gateway::alert::AlertEvent {
        alert_id: uuid::Uuid::new_v4().to_string(),
        r#type: alert_type,
        level: log.n_level,
        timestamp: log.n_time,
        file_path: log.file_path.clone().unwrap_or_default(),
        process_name: log.exception_process.clone().unwrap_or_default(),
        md5: log.md5.clone().unwrap_or_default(),
        remark: log.notice_remark.clone().unwrap_or_default(),
        peripheral_name: log.peripheral_name.clone().unwrap_or_default(),
        peripheral_eid: log.peripheral_eid.clone().unwrap_or_default(),
        rename_dir: log.rename_dir.clone().unwrap_or_default(),
        p_param: log.p_param.clone().unwrap_or_default(),
        n_type: log.n_type as u32,
    });

    // 持久化到 alert.db（受 [SQLITE_DB] ENABLED 和 [DB_POLICY] ALERT_LOG 双重开关控制）
    persist_alert_to_db(log, alert_type);
}

/// 将告警持久化到 SQLite alert.db
/// 仅当 [SQLITE_DB] ENABLED=1 且 [DB_POLICY] ALERT_LOG=1 时写入
fn persist_alert_to_db(log: &AuditLogInfo, alert_type: i32) {
    if !local_store::sqlite_db_enabled() {
        return;
    }
    let db_policy_enabled = config::net_info::NETINFO_CONFIG
        .lock()
        .map(|c| c.db_policy.alert_log)
        .unwrap_or(false);
    if !db_policy_enabled {
        return;
    }

    let now = chrono::Local::now().timestamp();
    // path:   进程/文件=可执行路径, 外设=peripheral_name
    // identifier: 进程/文件/勒索=md5, 外设=peripheral_eid
    let row = local_store::alert_log::AlertLogRow {
        id: 0,
        alert_type,
        level: log.n_level as i32,
        process: log.exception_process.clone().unwrap_or_default(),
        path: match alert_type {
            3 => log.peripheral_name.clone().unwrap_or_default(),
            _ => log.file_path.clone().unwrap_or_default(),
        },
        pid: 0,
        detail: log.notice_remark.clone().unwrap_or_default(),
        identifier: match alert_type {
            1 | 2 | 5 => log.md5.clone().unwrap_or_default(),
            3 => log.peripheral_eid.clone().unwrap_or_default(),
            _ => String::new(),
        },
        n_type: log.n_type as u32,
        handle_status: local_store::alert_log::HANDLE_STATUS_PENDING,
        handle_status_label: "未处理".to_string(),
        handle_user: String::new(),
        handled_at: 0,
        created_at: now,
    };
    let max_rows = config::net_info::NETINFO_CONFIG
        .lock()
        .map(|c| c.db_policy.alert_max_rows)
        .unwrap_or(0);
    if let Err(e) = local_store::alert_log::insert(&row, max_rows) {
        log_error!("[alert] 写入 alert.db 失败: {}", e);
    }
}

/// Broadcast SysNetLog (network communication log) to gRPC AlertService.
pub fn broadcast_net_log(log: &crate::SysNetLog) {
    grpc_gateway::notify::broadcast_alert(grpc_gateway::alert::AlertEvent {
        alert_id: uuid::Uuid::new_v4().to_string(),
        r#type: 4, level: 1, timestamp: log.time as u64,
        file_path: log.p_dir.clone().unwrap_or_default(),
        process_name: String::new(),
        md5: log.hash.clone().unwrap_or_default(),
        remark: format!("proto:{} {}:{}", log.proto, log.source_ip.clone().unwrap_or_default(), log.source_port),
        peripheral_name: String::new(), peripheral_eid: String::new(),
        rename_dir: String::new(), p_param: String::new(),
        n_type: log.log_type as u32,
    });
}

/// Broadcast SyslogSshLog (SSH login log) to gRPC AlertService.
pub fn broadcast_ssh_log(log: &crate::SyslogSshLog) {
    grpc_gateway::notify::broadcast_alert(grpc_gateway::alert::AlertEvent {
        alert_id: uuid::Uuid::new_v4().to_string(),
        r#type: 0, level: if log.status == 0 { 1 } else { 2 },
        timestamp: log.time as u64,
        file_path: String::new(),
        process_name: format!("{}:{}", log.login_type, log.username),
        md5: String::new(),
        remark: format!("IP:{} type:{}", log.ip, log.login_type),
        peripheral_name: String::new(), peripheral_eid: String::new(),
        rename_dir: String::new(), p_param: String::new(),
        n_type: log.log_type as u32,
    });
}

#[derive(Debug, Clone)]
pub struct EdrProcessLog {
    pub uid: String,
    pub hash: String,
    pub p_id: i32,
    pub p_dir: String,
    pub p_param: Option<String>,
    pub pp_hash: String,
    pub pp_id: i32,
    pub pp_dir: String,
    pub pp_param: Option<String>,
    pub time: i32,
    pub log_type: i32,
}

#[derive(Debug, Clone)]
pub struct AuditProcess {
    pub n_time: i64,
    pub str_name: String,
    pub str_vendor: String,
    pub str_package: String,
    pub n_process_id: u32,
    pub n_parent_id: u32,
    pub n_priority: i32,
    pub n_thread_count: i32,
    pub n_working_set_size: i64,
    pub str_start_time: String,
    pub str_executable_path: String,
    pub str_user: String,
    pub hash: String,
    pub map_depends: Vec<String>,
}


#[derive(Serialize,  Debug)]
pub struct SysNetLog {
    pub uid: Option<String>,
    pub p_id: i32,
    pub p_dir: Option<String>,
    pub res_ip: Option<String>,
    pub rs_port: u16,
    pub proto: u32,
    pub time: i32,
    pub log_type: i32,
    pub hash: Option<String>,
    pub source_ip: Option<String>,
    pub source_port: u16,
}

pub fn get_user_name(uid: u32) -> String {
    match get_user_by_uid(uid) {
        Some(user) => user.name().to_string_lossy().to_string(),
        None => "root".to_string(), // 默认 root
    }
}

/// 获取指定进程的可执行路径 `/proc/<pid>/exe`
pub fn get_process_path(pid: u32) -> Option<String> {
    let exe_path = format!("/proc/{}/exe", pid);
    match fs::read_link(&exe_path) {
        Ok(path_buf) => Some(path_buf.to_string_lossy().to_string()),
        Err(_) => None,
    }
}

#[derive(Serialize, Debug)]
pub struct OpenPortLog {
    pub weight: i32,
    pub time: i32,
    pub attack_ip: String,
    pub destination_ip: String,
    pub open_port: i32,
    pub redirect_ip: String,
    pub redirect_port: i32,
}

#[derive(Serialize, Debug)]
pub struct DnsLog {
    pub uid: Option<String>,
    pub p_id: i32,
    pub p_dir: Option<String>,
    pub domain_name: Option<String>,
    pub res_ip: Option<String>,
    pub time: i32,
    pub log_type: i32,
    pub hash: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct SelfProtectLogInfo {
    pub file_dir: Option<String>,
    pub proc_dir: Option<String>,
    pub proc_hash: Option<String>,
    pub proc_param: Option<String>,
    pub target_dir: Option<String>,
    pub n_type: u16,
    pub n_level: u32,
    pub n_time: u64,
}

/// SSH登录日志结构
#[derive(Serialize, Debug, Clone)]
pub struct SyslogSshLog {
    pub ip: String,
    pub username: String,
    #[serde(rename = "type")]
    pub login_type: String,
    pub status: i32,
    pub log_type: i32,
    pub time: i64,
}

