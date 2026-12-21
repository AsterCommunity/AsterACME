//! Render the same outcomes checked by the independent deployment matrix.
use crate::deployment::machine::MachineState;
use crate::deployment::{DeploymentEffect, DeploymentEvent, DeploymentMachine, DeploymentRefusal};
use std::fmt::Write as _;
use std::path::Path;

fn label(state: &DeploymentMachine) -> String {
    let phase = state.persisted().phase;
    match &state.state {
        MachineState::Idle(c) => match &c.pending_generation {
            Some(pending) => format!("Idle({phase:?}, pending={pending})"),
            None => format!("Idle({phase:?})"),
        },
        MachineState::Publishing { before, .. } => format!("Publishing(from {:?})", before.phase),
        MachineState::Published { .. } => format!("Published({phase:?})"),
        MachineState::Reloading {
            before, attempt, ..
        } => format!("Reloading({attempt}, from {:?})", before.phase),
    }
}

pub(super) struct Table(String);

impl Table {
    pub(super) fn new() -> Self {
        Self(String::from(
            "Representative payloads only. `Unexpected` results are omitted. `Queued` and `PublishStarted` target a new generation. The `Published(ReloadFailed)` input has two prior attempts.\n\n| State | Event | Result |\n|---|---|---|\n",
        ))
    }

    pub(super) fn row(
        &mut self,
        from: &DeploymentMachine,
        event: &DeploymentEvent,
        result: &Result<(DeploymentMachine, DeploymentEffect), DeploymentRefusal>,
    ) {
        let outcome = match result {
            Ok((to, effect)) => format!("{} / {effect:?}", label(to)),
            Err(DeploymentRefusal::Unexpected) => return,
            Err(error) => format!("Err({error:?})"),
        };
        writeln!(self.0, "| `{}` | `{event:?}` | `{outcome}` |", label(from)).unwrap();
    }

    pub(super) fn check(self) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/deployment/transitions.md");
        if std::env::var_os("ASTER_ACME_UPDATE_ISSUANCE_TABLES").is_some() {
            std::fs::write(&path, &self.0).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path).unwrap(), self.0);
    }
}
