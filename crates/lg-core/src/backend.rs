use crate::error::CoreResult;
use crate::event::{Channel, Event};
use crate::verdict::Verdict;
use serde::{Deserialize, Serialize};

/// Kernel-side capture backend kinds, ordered by preference (Bpf > Driver > UserSpace).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Bpf,
    Driver,
    UserSpace,
}

impl BackendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            BackendKind::Bpf => "bpf",
            BackendKind::Driver => "driver",
            BackendKind::UserSpace => "user_space",
        }
    }
}

/// Kernel hook categories a backend may support.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hook {
    FileOpen,
    FilePermission,
    BprmCheckSecurity,
    SocketConnect,
    SocketSendmsg,
    TaskKill,
    Other(String),
}

/// Result of a backend capability probe. A backend can be available for only
/// some channels; missing channels degrade per-channel instead of failing globally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    pub backend: BackendKind,
    pub available: bool,
    pub channels: Vec<Channel>,
    pub lsm_hooks: bool,
    pub sync_verdict: bool,
    pub audit_only: bool,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
}

impl Capability {
    pub fn unavailable(backend: BackendKind, reason: impl Into<String>) -> Self {
        Self {
            backend,
            available: false,
            channels: Vec::new(),
            lsm_hooks: false,
            sync_verdict: false,
            audit_only: false,
            reasons: vec![reason.into()],
            warnings: Vec::new(),
        }
    }

    pub fn supports(&self, channel: Channel) -> bool {
        self.available && self.channels.contains(&channel)
    }
}

/// Unified capture backend abstraction.
///
/// Implementations: BPF (preferred), kernel driver (fallback), and the built-in
/// user-space audit-only backend (final fallback). The trait is intentionally
/// synchronous for the current agent threads; async adapters can wrap it later.
pub trait CaptureBackend: Send + Sync {
    fn kind(&self) -> BackendKind;
    fn probe(&self) -> Capability;

    fn attach(&self, _hooks: &[Hook]) -> CoreResult<()> {
        Ok(())
    }

    fn poll_events(&self, _max: usize) -> CoreResult<Vec<Event>> {
        Ok(Vec::new())
    }

    fn submit_verdict(&self, _verdict: &Verdict) -> CoreResult<()> {
        Ok(())
    }

    fn detach(&self) -> CoreResult<()> {
        Ok(())
    }
}
