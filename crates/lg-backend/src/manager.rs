use crate::audit_only::AuditOnlyBackend;
use crate::error::BackendError;
use lg_core::{
    BackendKind, Capability, CaptureBackend, Channel, CoreError, Event, Hook, Verdict,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

pub const ALL_CHANNELS: [Channel; 6] = [
    Channel::Fs,
    Channel::Usb,
    Channel::Network,
    Channel::Ui,
    Channel::Clipboard,
    Channel::Print,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSelection {
    pub configured: Option<BackendKind>,
    pub force: bool,
    pub effective: BackendKind,
    pub audit_only: bool,
    pub fallback_reason: Option<String>,
    pub capabilities: Vec<Capability>,
    pub channel_backends: BTreeMap<Channel, BackendKind>,
    pub hooks: Vec<Hook>,
}

struct ProbeEntry {
    backend: Arc<dyn CaptureBackend>,
    kind: BackendKind,
    capability: Capability,
}

struct Plan {
    selection: BackendSelection,
    needed: Vec<(BackendKind, Arc<dyn CaptureBackend>)>,
}

/// Manages capture backend probing, priority selection, per-channel routing,
/// attach fallback and verdict routing.
pub struct BackendManager {
    configured: Option<BackendKind>,
    force: bool,
    backends: Vec<Arc<dyn CaptureBackend>>,
    attached: Vec<(BackendKind, Arc<dyn CaptureBackend>)>,
    selection: Option<BackendSelection>,
}

impl BackendManager {
    pub fn new(
        configured: Option<BackendKind>,
        force: bool,
        mut backends: Vec<Arc<dyn CaptureBackend>>,
    ) -> Self {
        if !backends.iter().any(|b| b.kind() == BackendKind::UserSpace) {
            backends.push(Arc::new(AuditOnlyBackend));
        }
        Self {
            configured,
            force,
            backends,
            attached: Vec::new(),
            selection: None,
        }
    }

    pub fn configured(&self) -> Option<BackendKind> {
        self.configured
    }

    pub fn is_force(&self) -> bool {
        self.force
    }

    pub fn selection(&self) -> Option<&BackendSelection> {
        self.selection.as_ref()
    }

    fn probe_all(&self) -> Vec<ProbeEntry> {
        self.backends
            .iter()
            .map(|backend| {
                let capability = backend.probe();
                let kind = backend.kind();
                ProbeEntry {
                    backend: backend.clone(),
                    kind,
                    capability,
                }
            })
            .collect()
    }

    pub fn probe_capabilities(&self) -> Vec<Capability> {
        self.probe_all().into_iter().map(|e| e.capability).collect()
    }

    fn order(
        &self,
        excluded_kinds: &HashSet<BackendKind>,
    ) -> Result<Vec<BackendKind>, BackendError> {
        if self.force {
            let pref = self
                .configured
                .ok_or(BackendError::ForceRequiresPreference)?;
            if excluded_kinds.contains(&pref) {
                return Ok(Vec::new());
            }
            return Ok(vec![pref]);
        }

        let mut order = Vec::new();
        if let Some(pref) = self.configured {
            if !excluded_kinds.contains(&pref) {
                order.push(pref);
            }
        }
        for kind in [BackendKind::Bpf, BackendKind::Driver, BackendKind::UserSpace] {
            if !excluded_kinds.contains(&kind) && !order.contains(&kind) {
                order.push(kind);
            }
        }
        Ok(order)
    }

    fn select_plan(
        &self,
        entries: &[ProbeEntry],
        excluded_kinds: &HashSet<BackendKind>,
        extra_reasons: &[String],
    ) -> Result<Plan, BackendError> {
        let order = self.order(excluded_kinds)?;
        if order.is_empty() {
            return Err(BackendError::NoBackendAvailable);
        }

        if self.force {
            let pref = self
                .configured
                .ok_or(BackendError::ForceRequiresPreference)?;
            let entry = entries
                .iter()
                .find(|e| e.kind == pref && e.capability.available)
                .ok_or(BackendError::ForcedBackendUnavailable(pref))?;
            let mut channel_backends = BTreeMap::new();
            for channel in ALL_CHANNELS {
                channel_backends.insert(channel, pref);
            }
            let selection = BackendSelection {
                configured: self.configured,
                force: true,
                effective: pref,
                audit_only: entry.capability.audit_only,
                fallback_reason: if extra_reasons.is_empty() {
                    None
                } else {
                    Some(extra_reasons.join("; "))
                },
                capabilities: entries.iter().map(|e| e.capability.clone()).collect(),
                channel_backends,
                hooks: Vec::new(),
            };
            return Ok(Plan {
                selection,
                needed: vec![(pref, entry.backend.clone())],
            });
        }

        let mut channel_backends = BTreeMap::new();
        for channel in ALL_CHANNELS {
            let mut chosen: Option<BackendKind> = None;
            for kind in &order {
                let supports = entries.iter().any(|e| {
                    e.kind == *kind && e.capability.supports(channel)
                });
                if supports {
                    chosen = Some(*kind);
                    break;
                }
            }
            let kind = match chosen {
                Some(kind) => kind,
                None => order
                    .iter()
                    .rev()
                    .find(|kind| {
                        entries
                            .iter()
                            .any(|e| e.kind == **kind && e.capability.available)
                    })
                    .copied()
                    .unwrap_or(BackendKind::UserSpace),
            };
            channel_backends.insert(channel, kind);
        }

        let effective_entry = order
            .iter()
            .find_map(|kind| {
                entries
                    .iter()
                    .find(|e| e.kind == *kind && e.capability.available)
            });
        let (effective, audit_only) = match effective_entry {
            Some(entry) => (entry.kind, entry.capability.audit_only),
            None => return Err(BackendError::NoBackendAvailable),
        };

        let mut needed_kinds: BTreeSet<BackendKind> =
            channel_backends.values().copied().collect();
        needed_kinds.insert(effective);
        let mut needed = Vec::new();
        for kind in needed_kinds {
            let entry = entries
                .iter()
                .find(|e| e.kind == kind && e.capability.available)
                .ok_or(BackendError::NoBackendAvailable)?;
            needed.push((kind, entry.backend.clone()));
        }

        let mut reasons = extra_reasons.to_vec();
        if let Some(pref) = self.configured {
            if effective != pref {
                reasons.push(format!(
                    "configured backend {:?} unavailable; effective backend is {:?}",
                    pref, effective
                ));
            }
        } else if effective != BackendKind::Bpf {
            reasons.push(format!(
                "preferred backend Bpf unavailable; effective backend is {:?}",
                effective
            ));
        }
        if effective == BackendKind::UserSpace {
            reasons.push("no kernel backend available; using user-space fallback".to_string());
        }

        let selection = BackendSelection {
            configured: self.configured,
            force: false,
            effective,
            audit_only,
            fallback_reason: if reasons.is_empty() {
                None
            } else {
                Some(reasons.join("; "))
            },
            capabilities: entries.iter().map(|e| e.capability.clone()).collect(),
            channel_backends,
            hooks: Vec::new(),
        };

        Ok(Plan { selection, needed })
    }

    /// Pure planning: probe and select without attaching anything.
    pub fn plan_selection(&self) -> Result<BackendSelection, BackendError> {
        let entries = self.probe_all();
        let plan = self.select_plan(&entries, &HashSet::new(), &[])?;
        Ok(plan.selection)
    }

    /// Probe, select, attach, and fall back on attach failure (unless force=true).
    pub fn activate(&mut self, hooks: &[Hook]) -> Result<BackendSelection, BackendError> {
        let entries = self.probe_all();
        let mut excluded_kinds: HashSet<BackendKind> = HashSet::new();
        let mut extra_reasons: Vec<String> = Vec::new();

        for _ in 0..8 {
            let plan = self.select_plan(&entries, &excluded_kinds, &extra_reasons)?;
            let mut attached_now: Vec<(BackendKind, Arc<dyn CaptureBackend>)> = Vec::new();
            let mut attach_error: Option<(BackendKind, CoreError)> = None;

            for (kind, backend) in &plan.needed {
                match backend.attach(hooks) {
                    Ok(()) => attached_now.push((*kind, backend.clone())),
                    Err(error) => {
                        let _ = backend.detach();
                        attach_error = Some((*kind, error));
                        break;
                    }
                }
            }

            if let Some((kind, error)) = attach_error {
                for (_, backend) in &attached_now {
                    let _ = backend.detach();
                }
                if self.force {
                    return Err(BackendError::ForcedBackendAttachFailed(
                        kind,
                        error.to_string(),
                    ));
                }
                excluded_kinds.insert(kind);
                extra_reasons.push(format!(
                    "backend {:?} attach failed; degraded: {}",
                    kind, error
                ));
                continue;
            }

            let mut selection = plan.selection;
            selection.hooks = hooks.to_vec();
            self.attached = attached_now;
            self.selection = Some(selection.clone());
            return Ok(selection);
        }

        Err(BackendError::NoBackendAvailable)
    }

    pub fn poll_events(&self, max: usize) -> Result<Vec<Event>, CoreError> {
        let mut remaining = max;
        let mut events = Vec::new();
        for (_, backend) in &self.attached {
            if remaining == 0 {
                break;
            }
            match backend.poll_events(remaining) {
                Ok(mut batch) => {
                    remaining = remaining.saturating_sub(batch.len());
                    events.append(&mut batch);
                }
                Err(error) => {
                    if events.is_empty() {
                        return Err(error);
                    }
                }
            }
        }
        Ok(events)
    }

    pub fn submit_verdict(
        &self,
        kind: BackendKind,
        verdict: &Verdict,
    ) -> Result<(), CoreError> {
        let backend = self
            .attached
            .iter()
            .find(|(attached_kind, _)| *attached_kind == kind)
            .map(|(_, backend)| backend)
            .ok_or_else(|| {
                CoreError::Enforcement(format!("backend {:?} is not attached", kind))
            })?;
        backend.submit_verdict(verdict)
    }

    pub fn attached_kinds(&self) -> Vec<BackendKind> {
        self.attached.iter().map(|(kind, _)| *kind).collect()
    }

    pub fn detach_all(&mut self) -> Result<(), CoreError> {
        let mut first_error: Option<CoreError> = None;
        for (_, backend) in &self.attached {
            if let Err(error) = backend.detach() {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        self.attached.clear();
        self.selection = None;
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lg_core::{
        BackendKind, Capability, CaptureBackend, Channel, CoreResult, Event, EventId, HostId,
        Hook, Object, Operation, Verdict, VerdictDecision,
    };
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    struct FakeBackend {
        kind: BackendKind,
        capability: Capability,
        fail_attach: bool,
        attach_calls: AtomicUsize,
        detach_calls: AtomicUsize,
        events: Mutex<VecDeque<Event>>,
        verdicts: Mutex<Vec<Verdict>>,
        hooks: Mutex<Vec<Hook>>,
    }

    impl FakeBackend {
        fn new(kind: BackendKind, capability: Capability) -> Arc<Self> {
            Arc::new(Self {
                kind,
                capability,
                fail_attach: false,
                attach_calls: AtomicUsize::new(0),
                detach_calls: AtomicUsize::new(0),
                events: Mutex::new(VecDeque::new()),
                verdicts: Mutex::new(Vec::new()),
                hooks: Mutex::new(Vec::new()),
            })
        }

        fn failing(mut self: Arc<Self>) -> Arc<Self> {
            Arc::get_mut(&mut self).expect("unique").fail_attach = true;
            self
        }

        fn push_event(&self, event: Event) {
            self.events.lock().unwrap().push_back(event);
        }

        fn verdicts(&self) -> Vec<Verdict> {
            self.verdicts.lock().unwrap().clone()
        }
    }

    impl CaptureBackend for FakeBackend {
        fn kind(&self) -> BackendKind {
            self.kind
        }

        fn probe(&self) -> Capability {
            self.capability.clone()
        }

        fn attach(&self, hooks: &[Hook]) -> CoreResult<()> {
            self.attach_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_attach {
                return Err(lg_core::CoreError::Enforcement("attach failed".into()));
            }
            *self.hooks.lock().unwrap() = hooks.to_vec();
            Ok(())
        }

        fn poll_events(&self, max: usize) -> CoreResult<Vec<Event>> {
            let mut queue = self.events.lock().unwrap();
            let mut out = Vec::new();
            while out.len() < max {
                match queue.pop_front() {
                    Some(event) => out.push(event),
                    None => break,
                }
            }
            Ok(out)
        }

        fn submit_verdict(&self, verdict: &Verdict) -> CoreResult<()> {
            self.verdicts.lock().unwrap().push(verdict.clone());
            Ok(())
        }

        fn detach(&self) -> CoreResult<()> {
            self.detach_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn cap(kind: BackendKind, channels: &[Channel]) -> Capability {
        Capability {
            backend: kind,
            available: true,
            channels: channels.to_vec(),
            lsm_hooks: true,
            sync_verdict: false,
            audit_only: false,
            reasons: vec![],
            warnings: vec![],
        }
    }

    fn unavailable(kind: BackendKind) -> Capability {
        Capability::unavailable(kind, "not supported")
    }

    fn sample_event(id: &str) -> Event {
        Event::new(
            EventId::from(id),
            HostId::from("host-a"),
            Channel::Fs,
            Operation::Read,
            Object::default(),
        )
    }

    fn sample_verdict() -> Verdict {
        Verdict {
            request_id: 7,
            decision: VerdictDecision::Deny,
            reason: 1,
            deadline_ns: 100_000_000,
        }
    }

    #[test]
    fn bpf_is_preferred_over_driver() {
        let bpf = FakeBackend::new(BackendKind::Bpf, cap(BackendKind::Bpf, &[Channel::Fs]));
        let drv = FakeBackend::new(
            BackendKind::Driver,
            cap(BackendKind::Driver, &[Channel::Fs, Channel::Network]),
        );
        let mut manager = BackendManager::new(
            None,
            false,
            vec![
                Arc::clone(&drv) as Arc<dyn CaptureBackend>,
                Arc::clone(&bpf) as Arc<dyn CaptureBackend>,
            ],
        );
        let selection = manager.activate(&[Hook::FileOpen]).unwrap();
        assert_eq!(selection.effective, BackendKind::Bpf);
        assert_eq!(selection.channel_backends.get(&Channel::Fs), Some(&BackendKind::Bpf));
        assert_eq!(selection.channel_backends.get(&Channel::Network), Some(&BackendKind::Driver));
        let attached = manager.attached_kinds();
        assert!(attached.contains(&BackendKind::Bpf));
        assert!(attached.contains(&BackendKind::Driver));
        assert_eq!(bpf.attach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(drv.attach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*bpf.hooks.lock().unwrap(), vec![Hook::FileOpen]);
        assert!(selection.fallback_reason.is_none());
    }

    #[test]
    fn falls_back_to_driver_when_bpf_unavailable() {
        let bpf = FakeBackend::new(BackendKind::Bpf, unavailable(BackendKind::Bpf));
        let drv = FakeBackend::new(
            BackendKind::Driver,
            cap(BackendKind::Driver, &[Channel::Fs, Channel::Network]),
        );
        let mut manager = BackendManager::new(
            None,
            false,
            vec![
                Arc::clone(&bpf) as Arc<dyn CaptureBackend>,
                Arc::clone(&drv) as Arc<dyn CaptureBackend>,
            ],
        );
        let selection = manager.activate(&[]).unwrap();
        assert_eq!(selection.effective, BackendKind::Driver);
        assert_eq!(selection.channel_backends.get(&Channel::Fs), Some(&BackendKind::Driver));
        assert_eq!(selection.channel_backends.get(&Channel::Network), Some(&BackendKind::Driver));
        assert!(selection.fallback_reason.is_some());
        assert_eq!(bpf.attach_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn attach_failure_degrades_to_next_backend() {
        let bpf = FakeBackend::new(BackendKind::Bpf, cap(BackendKind::Bpf, &[Channel::Fs]));
        let bpf = bpf.failing();
        let drv = FakeBackend::new(BackendKind::Driver, cap(BackendKind::Driver, &[Channel::Fs]));
        let mut manager = BackendManager::new(
            None,
            false,
            vec![
                Arc::clone(&bpf) as Arc<dyn CaptureBackend>,
                Arc::clone(&drv) as Arc<dyn CaptureBackend>,
            ],
        );
        let selection = manager.activate(&[]).unwrap();
        assert_eq!(selection.effective, BackendKind::Driver);
        assert!(selection
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("attach failed"));
        assert_eq!(bpf.detach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(drv.attach_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn all_unavailable_falls_back_to_audit_only() {
        let bpf = FakeBackend::new(BackendKind::Bpf, unavailable(BackendKind::Bpf));
        let drv = FakeBackend::new(BackendKind::Driver, unavailable(BackendKind::Driver));
        let mut manager = BackendManager::new(
            None,
            false,
            vec![
                Arc::clone(&bpf) as Arc<dyn CaptureBackend>,
                Arc::clone(&drv) as Arc<dyn CaptureBackend>,
            ],
        );
        let selection = manager.activate(&[]).unwrap();
        assert_eq!(selection.effective, BackendKind::UserSpace);
        assert!(selection.audit_only);
        assert!(selection
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("user-space fallback"));
        assert_eq!(manager.attached_kinds(), vec![BackendKind::UserSpace]);
        assert!(manager.poll_events(10).unwrap().is_empty());
    }

    #[test]
    fn force_requires_preference_and_available_backend() {
        let bpf = FakeBackend::new(BackendKind::Bpf, unavailable(BackendKind::Bpf));
        let mut no_pref = BackendManager::new(
            None,
            true,
            vec![Arc::clone(&bpf) as Arc<dyn CaptureBackend>],
        );
        assert_eq!(
            no_pref.activate(&[]).unwrap_err(),
            BackendError::ForceRequiresPreference
        );

        let mut forced = BackendManager::new(
            Some(BackendKind::Bpf),
            true,
            vec![Arc::clone(&bpf) as Arc<dyn CaptureBackend>],
        );
        assert_eq!(
            forced.activate(&[]).unwrap_err(),
            BackendError::ForcedBackendUnavailable(BackendKind::Bpf)
        );
    }

    #[test]
    fn force_attach_failure_returns_error_without_fallback() {
        let bpf = FakeBackend::new(BackendKind::Bpf, cap(BackendKind::Bpf, &[Channel::Fs]));
        let bpf = bpf.failing();
        let drv = FakeBackend::new(BackendKind::Driver, cap(BackendKind::Driver, &[Channel::Fs]));
        let mut manager = BackendManager::new(
            Some(BackendKind::Bpf),
            true,
            vec![
                Arc::clone(&bpf) as Arc<dyn CaptureBackend>,
                Arc::clone(&drv) as Arc<dyn CaptureBackend>,
            ],
        );
        assert_eq!(
            manager.activate(&[]).unwrap_err(),
            BackendError::ForcedBackendAttachFailed(BackendKind::Bpf, "enforcement error: attach failed".into())
        );
        assert!(manager.attached_kinds().is_empty());
        assert_eq!(drv.attach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(bpf.detach_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn routes_events_and_verdicts_per_backend() {
        let bpf = FakeBackend::new(BackendKind::Bpf, cap(BackendKind::Bpf, &[Channel::Fs]));
        let drv = FakeBackend::new(
            BackendKind::Driver,
            cap(BackendKind::Driver, &[Channel::Network]),
        );
        let mut manager = BackendManager::new(
            None,
            false,
            vec![
                Arc::clone(&bpf) as Arc<dyn CaptureBackend>,
                Arc::clone(&drv) as Arc<dyn CaptureBackend>,
            ],
        );
        let selection = manager.activate(&[]).unwrap();
        assert_eq!(selection.channel_backends.get(&Channel::Fs), Some(&BackendKind::Bpf));
        assert_eq!(selection.channel_backends.get(&Channel::Network), Some(&BackendKind::Driver));

        bpf.push_event(sample_event("e-bpf"));
        drv.push_event(sample_event("e-driver"));
        let events = manager.poll_events(10).unwrap();
        assert_eq!(events.len(), 2);

        let verdict = sample_verdict();
        manager.submit_verdict(BackendKind::Bpf, &verdict).unwrap();
        manager.submit_verdict(BackendKind::Driver, &verdict).unwrap();
        assert_eq!(bpf.verdicts(), vec![verdict.clone()]);
        assert_eq!(drv.verdicts(), vec![verdict]);
    }

    #[test]
    fn detach_all_clears_state_and_calls_detach() {
        let bpf = FakeBackend::new(BackendKind::Bpf, cap(BackendKind::Bpf, &[Channel::Fs]));
        let mut manager = BackendManager::new(
            None,
            false,
            vec![Arc::clone(&bpf) as Arc<dyn CaptureBackend>],
        );
        manager.activate(&[]).unwrap();
        assert!(manager.selection().is_some());
        manager.detach_all().unwrap();
        assert!(manager.selection().is_none());
        assert!(manager.attached_kinds().is_empty());
        assert!(bpf.detach_calls.load(Ordering::SeqCst) >= 1);
    }
}
