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
    candidates: &[ChainCandidate],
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
    candidates: &[ChainCandidate],
    prompt: impl FnOnce(&[String]) -> Result<Option<usize>, IssueError>,
) -> Result<ChainDecision, IssueError> {
    // Each row owns its decision: the policy row is not a candidate, and the
    // current default remains selectable by its original candidate index.
    let mut choices = vec![("Follow CA default".to_owned(), ChainDecision::DefaultChain)];
    choices.extend(candidates.iter().enumerate().map(|(index, candidate)| {
        let identity = &candidate.identity;
        let fingerprint = &identity.fingerprint_sha256;
        let fingerprint = fingerprint.get(..16).unwrap_or(fingerprint);
        let name = crate::common::output::safe(&identity.dn);
        let label = format!("{name} — sha256:{fingerprint}…");
        let label = if candidate.is_default {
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
        let mode = std::env::var("ASTER_ACME_CHAIN_CASE").unwrap_or_default();
        let candidates = ["Default", "Alternate"].map(|name| ChainCandidate {
            is_default: name == "Default",
            identity: ChainIdentity {
                dn: format!("CN={name}"),
                common_name: Some(name.to_owned()),
                fingerprint_sha256: "0123456789abcdef0123456789abcdef".to_owned(),
            },
        });
        let output = OutputSession::new(false);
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
        let offered = if mode.starts_with("single-") {
            &candidates[..1]
        } else {
            &candidates[..]
        };
        let result = prompt_chain(
            crate::common::terminal::bounded::tests::launch_test_worker,
            offered,
            &output,
            &execution,
        );
        if let Some(timer) = timer {
            timer.join().unwrap();
        }
        match result {
            Ok(ChainDecision::DefaultChain) => println!("CHAIN_PROMPT_DEFAULT"),
            Ok(ChainDecision::Selected { index: 0, remember }) => {
                println!("CHAIN_PROMPT_CURRENT_DEFAULT_REMEMBER={remember}");
            }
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
                    index: 0,
                    remember: false,
                },
            ),
            (
                Some(2),
                ChainDecision::Selected {
                    index: 1,
                    remember: false,
                },
            ),
            (
                Some(3),
                ChainDecision::Selected {
                    index: 2,
                    remember: false,
                },
            ),
            (Some(4), ChainDecision::Abandon),
            (Some(usize::MAX), ChainDecision::Abandon),
            (None, ChainDecision::Abandon),
        ] {
            let actual = select_chain(&candidates, |labels| {
                assert_eq!(
                    labels,
                    [
                        "Follow CA default",
                        "CN=Default — sha256:0123456789abcdef… [current CA default]",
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
    fn a_single_chain_still_offers_policy_and_concrete_selection() {
        let candidates = [ChainCandidate {
            is_default: true,
            identity: ChainIdentity {
                dn: "CN=Only CA".into(),
                common_name: Some("Only CA".into()),
                fingerprint_sha256: "0123456789abcdef".into(),
            },
        }];
        for (row, expected) in [
            (Some(0), ChainDecision::DefaultChain),
            (
                Some(1),
                ChainDecision::Selected {
                    index: 0,
                    remember: false,
                },
            ),
            (Some(2), ChainDecision::Abandon),
            (None, ChainDecision::Abandon),
        ] {
            let decision = select_chain(&candidates, |labels| {
                assert_eq!(
                    labels,
                    [
                        "Follow CA default",
                        "CN=Only CA — sha256:0123456789abcdef… [current CA default]",
                    ]
                );
                Ok(row)
            })
            .unwrap();
            assert_eq!(decision, expected);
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
        for (index, answer) in [(0, false), (0, true), (1, false), (1, true)] {
            let actual = confirm_preference(
                ChainDecision::Selected {
                    index,
                    remember: false,
                },
                || Ok(answer),
            )
            .unwrap();
            assert_eq!(
                actual,
                ChainDecision::Selected {
                    index,
                    remember: answer,
                }
            );
        }
    }

    /// Re-executes the test binary into no test at all: the prompt child exits
    /// without a selection whether or not the test runs on a terminal.
    fn launch_without_worker(command: &mut std::process::Command, _payload: &str) {
        command.args(["--exact", "no::such::prompt::worker"]);
    }

    #[test]
    fn failed_chain_prompt_reports_chain_selection_interaction() {
        use crate::commands::cert::execute::chain_selector::prompt_chain;
        use crate::common::session::OutputSession;
        use aster_acme::{
            issuance::{InteractionPurpose, IssueError},
            solver::ExecutionContext,
        };
        let candidates = ["Default", "Alternate"].map(|name| ChainCandidate {
            is_default: name == "Default",
            identity: ChainIdentity {
                dn: format!("CN={name}"),
                common_name: Some(name.to_owned()),
                fingerprint_sha256: "0123456789abcdef0123456789abcdef".to_owned(),
            },
        });
        let execution = ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
        };
        let result = prompt_chain(
            launch_without_worker,
            &candidates,
            &OutputSession::new(false),
            &execution,
        );
        assert!(
            matches!(
                result,
                Err(IssueError::Interaction {
                    purpose: InteractionPurpose::ChainSelection,
                    ..
                })
            ),
            "{result:?}"
        );
    }
}
