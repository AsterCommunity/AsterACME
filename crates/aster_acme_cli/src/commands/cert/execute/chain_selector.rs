//! Interactive alternate-chain selection during the download stage.
//! CA-provided names are untrusted terminal text; labels are escaped and the
//! decision stays index-based so duplicate names cannot collide.
use crate::common::{context::CommandContext, session::OutputSession, terminal};
use aster_acme::issuance::{ChainCandidate, ChainDecision, ChainSelector};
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
        candidates: &[ChainCandidate],
        execution: &ExecutionContext,
    ) -> Result<ChainDecision, IssueError> {
        execution.check()?;
        let decision = prompt_chain(candidates, &self.output)?;
        execution.check()?;
        Ok(decision)
    }
}

fn prompt_chain(
    candidates: &[ChainCandidate],
    output: &OutputSession,
) -> Result<ChainDecision, IssueError> {
    let decision = select_chain(candidates, |labels| {
        prompt_issue(terminal::select_index_or_back(
            "Certificate chain:",
            labels,
            0,
            output,
        ))
    })?;
    confirm_preference(decision, || {
        prompt_issue(terminal::confirm_value(
            "Prefer this chain for future renewals?",
            false,
            output,
        ))
    })
}

fn prompt_issue<T>(result: crate::common::error::CliResult<T>) -> Result<T, IssueError> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            let mut source: &(dyn std::error::Error + 'static) = error.as_ref();
            loop {
                if source.is::<terminal::Canceled>() {
                    return Err(IssueError::Cancelled);
                }
                match source.source() {
                    Some(cause) => source = cause,
                    None => {
                        return Err(IssueError::Publication(format!(
                            "chain selection prompt failed: {error}"
                        )));
                    }
                }
            }
        }
    }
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
    candidates: &[ChainCandidate],
    prompt: impl FnOnce(&[String]) -> Result<Option<usize>, IssueError>,
) -> Result<ChainDecision, IssueError> {
    let labels = candidates
        .iter()
        .map(|candidate| {
            let identity = &candidate.identity;
            let fingerprint = &identity.fingerprint_sha256;
            let fingerprint = fingerprint.get(..16).unwrap_or(fingerprint);
            let name = crate::common::output::safe(&identity.dn);
            let label = format!("{name} — sha256:{fingerprint}…");
            if candidate.is_default {
                format!("Use CA default chain ({label})")
            } else {
                label
            }
        })
        .collect::<Vec<_>>();
    Ok(match prompt(&labels)? {
        Some(0) => ChainDecision::DefaultChain,
        Some(index) => match candidates.get(index) {
            Some(_) => ChainDecision::Selected {
                index,
                remember: false,
            },
            None => ChainDecision::Abandon,
        },
        None => ChainDecision::Abandon,
    })
}

#[cfg(test)]
mod tests {
    use crate::commands::cert::execute::chain_selector::{
        confirm_preference, prompt_chain, select_chain,
    };
    use aster_acme::issuance::IssueError;
    use aster_acme::issuance::{ChainCandidate, ChainDecision, ChainIdentity};

    #[cfg(unix)]
    #[test]
    #[ignore = "native inquire chain-selection PTY fixture"]
    fn chain_prompt_child() {
        use crate::common::session::OutputSession;
        let candidates = ["Default", "Alternate"].map(|name| ChainCandidate {
            is_default: name == "Default",
            identity: ChainIdentity {
                dn: format!("CN={name}"),
                common_name: Some(name.to_owned()),
                fingerprint_sha256: "0123456789abcdef0123456789abcdef".to_owned(),
            },
        });
        let output = OutputSession::new(false);
        match prompt_chain(&candidates, &output) {
            Ok(ChainDecision::DefaultChain) => println!("CHAIN_PROMPT_DEFAULT"),
            Ok(ChainDecision::Selected { index: 1, remember }) => {
                println!("CHAIN_PROMPT_ALTERNATE_REMEMBER={remember}");
            }
            Ok(ChainDecision::Abandon) => println!("CHAIN_PROMPT_ESC"),
            Err(IssueError::Cancelled) => println!("CHAIN_PROMPT_CTRL_C"),
            result => panic!("unexpected PTY prompt result: {result:?}"),
        }
    }

    #[test]
    fn menu_rows_select_the_candidates_they_display() {
        let candidates = ["Default", "Yucca", "Bulgur"].map(|name| ChainCandidate {
            is_default: name == "Default",
            identity: ChainIdentity {
                dn: format!("CN={name}"),
                common_name: Some(name.to_owned()),
                fingerprint_sha256: "0123456789abcdef".to_owned(),
            },
        });
        for (input, expected) in [
            (Some(0), ChainDecision::DefaultChain),
            (
                Some(1),
                ChainDecision::Selected {
                    index: 1,
                    remember: false,
                },
            ),
            (
                Some(2),
                ChainDecision::Selected {
                    index: 2,
                    remember: false,
                },
            ),
            (Some(3), ChainDecision::Abandon),
            (None, ChainDecision::Abandon),
        ] {
            let actual = select_chain(&candidates, |labels| {
                assert_eq!(
                    labels,
                    [
                        "Use CA default chain (CN=Default — sha256:0123456789abcdef…)",
                        "CN=Yucca — sha256:0123456789abcdef…",
                        "CN=Bulgur — sha256:0123456789abcdef…",
                    ]
                );
                Ok(input)
            });
            assert_eq!(actual.unwrap(), expected);
        }
    }

    #[test]
    fn default_selection_skips_soft_preference_confirmation() {
        for decision in [ChainDecision::DefaultChain, ChainDecision::Abandon] {
            let actual = confirm_preference(decision.clone(), || {
                panic!("default and cancel do not ask to save a preference")
            });
            assert_eq!(actual.unwrap(), decision);
        }
    }

    #[test]
    fn concrete_selection_uses_the_second_answer_for_preference_policy() {
        for (answer, expected) in [(false, false), (true, true)] {
            let actual = confirm_preference(
                ChainDecision::Selected {
                    index: 2,
                    remember: false,
                },
                || Ok(answer),
            )
            .unwrap();
            assert_eq!(
                actual,
                ChainDecision::Selected {
                    index: 2,
                    remember: expected,
                }
            );
        }
    }
}
