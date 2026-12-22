use lg_core::{BackendKind, Capability, CaptureBackend, Channel};

/// Final fallback: never collects kernel events and never blocks; it exists so
/// the agent can keep running in an explicit audit-only state.
pub struct AuditOnlyBackend;

impl CaptureBackend for AuditOnlyBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::UserSpace
    }

    fn probe(&self) -> Capability {
        Capability {
            backend: BackendKind::UserSpace,
            available: true,
            channels: vec![
                Channel::Fs,
                Channel::Usb,
                Channel::Network,
                Channel::Ui,
                Channel::Clipboard,
                Channel::Print,
            ],
            lsm_hooks: false,
            sync_verdict: false,
            audit_only: true,
            reasons: vec!["audit-only fallback: no kernel capture backend".to_string()],
            warnings: Vec::new(),
        }
    }
}
