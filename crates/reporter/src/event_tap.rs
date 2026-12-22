//! Optional driver-mode event tap used by LeakGuard adapters.
//!
//! Handlers continue their legacy reporting; when a tap is registered they
//! also forward parsed records to the DLP bridge.

use std::sync::Arc;
use zcopy_mgr::{AvFileInfo, AvProcessInfo};

pub trait DriverEventTap: Send + Sync {
    fn on_file_audit(&self, _info: &AvFileInfo) {}
    fn on_process_audit(&self, _info: &AvProcessInfo) {}
    fn on_net_log(&self, _log: &crate::SysNetLog) {}
    fn on_openport(&self, _log: &crate::OpenPortLog) {}
    fn on_dns(&self, _log: &crate::DnsLog) {}
}

pub type SharedDriverEventTap = Arc<dyn DriverEventTap>;
