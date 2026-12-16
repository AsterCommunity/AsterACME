//! Interactive alternate-chain selection during the download stage.
//! CA-provided names are untrusted terminal text; labels are escaped and the
//! decision stays index-based so duplicate names cannot collide.
use crate::common::{context::CommandContext, session::OutputSession};
use aster_acme::issuance::{ChainDecision, ChainIdentity, ChainSelector};
use aster_acme::{issuance::IssueError, solver::ExecutionContext};

pub(super) struct InteractiveChainSelector {
    output: OutputSession,
}

impl InteractiveChainSelector {
    pub(super) fn new(cli: &CommandContext) -> Self {
        Self {
            output: cli.output.clone(),
        }
    }
}

impl ChainSelector for InteractiveChainSelector {
    fn select(
        &self,
        candidates: &[ChainIdentity],
        execution: &ExecutionContext,
    ) -> Result<ChainDecision, IssueError> {
        execution.check()?;
        let decision = prompt_chain(
            crate::common::terminal::bounded::launch_worker,
            candidates,
            &self.output,
            execution,
        )?;
        execution.check()?;
        Ok(decision)
    }
}

fn prompt_chain(
    launch: crate::common::terminal::bounded::Launch,
    candidates: &[ChainIdentity],
    output: &OutputSession,
    execution: &ExecutionContext,
) -> Result<ChainDecision, IssueError> {
    use crate::common::terminal::bounded::{self, Prompt};
    let decision = select_chain(candidates, |labels| {
        bounded::prompt(
            launch,
            aster_acme::issuance::InteractionPurpose::ChainSelection,
            &Prompt::Select {
                message: "Certificate chain:".into(),
                choices: labels.to_vec(),
            },
            output,
            execution,
        )
        .map(Some)
    })?;
    confirm_preference(decision, || {
        bounded::prompt(
            launch,
            aster_acme::issuance::InteractionPurpose::ChainSelection,
            &Prompt::Confirm {
                message: "Prefer this chain for future renewals?".into(),
            },
            output,
            execution,
        )
        .map(|answer| answer == 1)
    })
}

fn confirm_preference(
    decision: ChainDecision,
    confirm: impl FnOnce() -> Result<bool, IssueError>,
) -> Result<ChainDecision, IssueError> {
    let ChainDecision::Selected {
        index,
        remember: false,
    } = decision
    else {
        return Ok(decision);
    };
    Ok(ChainDecision::Selected {
        index,
        remember: confirm()?,
    })
}

fn select_chain(
    candidates: &[ChainIdentity],
    prompt: impl FnOnce(&[String]) -> Result<Option<usize>, IssueError>,
) -> Result<ChainDecision, IssueError> {
    // Each row owns its decision: the policy row is not a candidate, and the
    // current default remains selectable by its original candidate index.
    let mut choices = vec![("Follow CA default".to_owned(), ChainDecision::DefaultChain)];
    choices.extend(candidates.iter().enumerate().map(|(index, identity)| {
        let fingerprint = &identity.fingerprint_sha256;
        let fingerprint = fingerprint.get(..16).unwrap_or(fingerprint);
        let name = crate::common::output::safe(&identity.dn);
        let label = format!("{name} — sha256:{fingerprint}…");
        // The library always offers the CA default chain first.
        let label = if index == 0 {
            format!("{label} [current CA default]")
        } else {
            label
        };
        (
            label,
            ChainDecision::Selected {
                index,
                remember: false,
            },
        )
    }));
    let labels = choices
        .iter()
        .map(|(label, _)| label.clone())
        .collect::<Vec<_>>();
    Ok(prompt(&labels)?
        .and_then(|row| choices.get(row))
        .map_or(ChainDecision::Abandon, |(_, decision)| decision.clone()))
}

#[cfg(test)]
mod tests;
