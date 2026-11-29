//! Interactive alternate-chain selection during the download stage.
//! CA-provided names are untrusted terminal text; labels are escaped and the
//! decision stays index-based so duplicate names cannot collide.
use crate::common::{context::CommandContext, session::OutputSession};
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
        let decision = prompt_chain(candidates, &self.output, execution)?;
        execution.check()?;
        Ok(decision)
    }
}

fn prompt_chain(
    candidates: &[ChainCandidate],
    output: &OutputSession,
    execution: &ExecutionContext,
) -> Result<ChainDecision, IssueError> {
    use crate::common::terminal::bounded::{self, Prompt};
    let decision = select_chain(candidates, |labels| {
        bounded::prompt(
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
    use crate::commands::cert::execute::chain_selector::{confirm_preference, select_chain};
    use aster_acme::issuance::{ChainCandidate, ChainDecision, ChainIdentity};

    #[cfg(unix)]
    #[test]
    #[ignore = "native inquire chain-selection PTY fixture"]
    fn chain_prompt_child() {
        use crate::commands::cert::execute::chain_selector::prompt_chain;
        use crate::common::session::OutputSession;
        use aster_acme::{issuance::IssueError, solver::ExecutionContext};
        use std::time::{Duration, Instant};
        let candidates = ["Default", "Alternate"].map(|name| ChainCandidate {
            is_default: name == "Default",
            identity: ChainIdentity {
                dn: format!("CN={name}"),
                common_name: Some(name.to_owned()),
                fingerprint_sha256: "0123456789abcdef0123456789abcdef".to_owned(),
            },
        });
        let output = OutputSession::new(false);
        let mode = std::env::var("ASTER_ACME_CHAIN_CASE").unwrap_or_default();
        let cancellation = tokio_util::sync::CancellationToken::new();
        let timer = (mode == "cancel" || mode == "confirm-cancel").then(|| {
            let token = cancellation.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(500));
                token.cancel();
            })
        });
        let execution = ExecutionContext {
            cancellation,
            deadline: Instant::now()
                + if mode == "timeout" || mode == "confirm-timeout" {
                    Duration::from_millis(700)
                } else {
                    Duration::from_secs(10)
                },
        };
        let result = prompt_chain(&candidates, &output, &execution);
        if let Some(timer) = timer {
            timer.join().unwrap();
        }
        match result {
            Ok(ChainDecision::DefaultChain) => println!("CHAIN_PROMPT_DEFAULT"),
            Ok(ChainDecision::Selected { index: 1, remember }) => {
                println!("CHAIN_PROMPT_ALTERNATE_REMEMBER={remember}");
            }
            Ok(ChainDecision::Abandon) => println!("CHAIN_PROMPT_ESC"),
            Err(IssueError::Cancelled) => println!("CHAIN_PROMPT_CTRL_C"),
            Err(IssueError::TimedOut) => println!("CHAIN_PROMPT_TIMEOUT"),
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
