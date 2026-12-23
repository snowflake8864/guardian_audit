//! Global broadcast/sender channels shared across crates.
//! Placed in grpc_gateway to avoid circular dependencies.

use std::sync::{LazyLock, OnceLock};
use tokio::sync::{broadcast, mpsc};

use crate::alert::AlertEvent;
use crate::policy_watch::PolicyChangeType;

// ============================================================================
// Policy change notifications (task_fetcher → gRPC PolicyWatchService)
// ============================================================================

pub static POLICY_CHANGE_TX: LazyLock<broadcast::Sender<PolicyChangeType>> =
    LazyLock::new(|| {
        let (tx, _) = broadcast::channel(64);
        tx
    });

pub fn notify_policy_change(change: PolicyChangeType) {
    let _ = POLICY_CHANGE_TX.send(change);
}

pub fn subscribe_policy_changes() -> broadcast::Receiver<PolicyChangeType> {
    POLICY_CHANGE_TX.subscribe()
}

// ============================================================================
// Alert broadcast (log_worker → gRPC AlertService)
// ============================================================================

pub static ALERT_TX: LazyLock<broadcast::Sender<AlertEvent>> =
    LazyLock::new(|| {
        let (tx, _) = broadcast::channel(256);
        tx
    });

/// Called by log_worker when a new AuditLogInfo arrives.
pub fn broadcast_alert(event: AlertEvent) {
    let _ = ALERT_TX.send(event);
}

/// Called by gRPC AlertService to subscribe.
pub fn subscribe_alerts() -> broadcast::Receiver<AlertEvent> {
    ALERT_TX.subscribe()
}

// ============================================================================
// Local task submission (gRPC LocalTaskService → task_fetcher)
// ============================================================================

/// Sender for locally submitted task IDs (from gRPC to task_fetcher).
/// Initialized by task_fetcher::run() on startup.
pub static LOCAL_TASK_TX: OnceLock<mpsc::UnboundedSender<i32>> = OnceLock::new();

/// Called by task_fetcher::run() to set itself as the receiver.
pub fn init_local_task_rx() -> mpsc::UnboundedReceiver<i32> {
    let (tx, rx) = mpsc::unbounded_channel();
    LOCAL_TASK_TX.set(tx).ok(); // silently ignore double-init
    rx
}

/// Called by gRPC LocalTaskService to submit a task.
/// Returns false if task_fetcher hasn't initialized the channel yet.
pub fn submit_local_task(task_id: i32) -> bool {
    match LOCAL_TASK_TX.get() {
        Some(tx) => tx.send(task_id).is_ok(),
        None => false,
    }
}

// ============================================================================
// Local upgrade submission (gRPC LocalTaskService → task_fetcher)
// 对应 TriggerLocalUpdate RPC：从本地 upgrade/ 目录触发升级，无需服务器参与下载
// ============================================================================

/// Sender for locally triggered upgrade (zip path or empty string for auto-scan).
pub static LOCAL_UPGRADE_TX: OnceLock<mpsc::UnboundedSender<String>> = OnceLock::new();

/// Called by task_fetcher::run() to set itself as the receiver.
pub fn init_local_upgrade_rx() -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel();
    LOCAL_UPGRADE_TX.set(tx).ok();
    rx
}

/// Called by gRPC LocalTaskService to trigger a local upgrade.
/// `zip_path` 为空字符串时自动扫描 /opt/osec/upgrade/ 目录。
/// Returns false if task_fetcher hasn't initialized the channel yet.
pub fn submit_local_upgrade(zip_path: String) -> bool {
    match LOCAL_UPGRADE_TX.get() {
        Some(tx) => tx.send(zip_path).is_ok(),
        None => false,
    }
}

// ============================================================================
// Local antivirus engine upgrade submission (gRPC → task_fetcher)
// 对应 TriggerLocalAntivirusEngineUpgrade RPC：仅升级 vigilixav 引擎，跳过服务器下载
// ============================================================================

pub static LOCAL_ANTIVIRUS_UPGRADE_TX: OnceLock<mpsc::UnboundedSender<String>> = OnceLock::new();

pub fn init_local_antivirus_upgrade_rx() -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel();
    LOCAL_ANTIVIRUS_UPGRADE_TX.set(tx).ok();
    rx
}

pub fn submit_local_antivirus_upgrade(zip_path: String) -> bool {
    match LOCAL_ANTIVIRUS_UPGRADE_TX.get() {
        Some(tx) => tx.send(zip_path).is_ok(),
        None => false,
    }
}

// ============================================================================
// DirPolicy / ExtortPolicy caches (populated by task_fetcher, read by gRPC)
// ============================================================================

use std::sync::Mutex;

pub static DIR_POLICY_CACHE: LazyLock<Mutex<Vec<crate::dir_policy::DirectionScanRule>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

pub static EXTORT_POLICY_CACHE: LazyLock<Mutex<Vec<crate::extort_policy::ExtortProtectRule>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

pub static VIRTUAL_PORT_CACHE: LazyLock<Mutex<Vec<crate::virtual_port::VirtualPortRule>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

pub static TRUST_DIR_CACHE: LazyLock<Mutex<Vec<crate::trust_dir::GlobalTrustDir>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));
