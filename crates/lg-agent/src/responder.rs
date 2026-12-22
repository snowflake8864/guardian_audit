use crate::config::RunMode;
use lg_core::{Action, ActionOutcome, CoreResult, Decision, Event, Responder};

/// P1 responder: never touches the filesystem. Real quarantine / approval
/// enforcement is a later phase; until then it reports skipped enforcement honestly.
pub struct LocalResponder {
    pub mode: RunMode,
}

impl LocalResponder {
    pub fn new(mode: RunMode) -> Self {
        Self { mode }
    }
}

impl Responder for LocalResponder {
    fn apply(&self, _event: &Event, decision: &Decision) -> CoreResult<ActionOutcome> {
        if !decision.action.is_enforcing() {
            return Ok(ActionOutcome {
                action: decision.action,
                executed: true,
                blocked: false,
                detail: None,
            });
        }

        if self.mode != RunMode::Protect {
            return Ok(ActionOutcome {
                action: decision.action,
                executed: false,
                blocked: false,
                detail: Some(format!("mode={:?}: enforcement skipped", self.mode)),
            });
        }

        Ok(ActionOutcome {
            action: decision.action,
            executed: false,
            blocked: false,
            detail: Some("enforcement_not_implemented".to_string()),
        })
    }
}

#[allow(dead_code)]
fn _action_is_copy(action: Action) -> Action {
    action
}
