//! Independent pre-migration predicates for the alpha.4 evidence matrix.
// TODO(v0.1.0-beta.1): remove with the v1 journal reader.
use crate::issuance::tests::{alpha4_journal::checkpoints, fixture, request, saved_journal};
use crate::issuance::{Generation, IssueError, IssueRecord, Journal, Selection, read_journal};
use aster_acme::account::AccountRecord;
use aster_acme::issuance::{BlockedReason, RenewalPredecessor, RequestFailure};
use aster_acme::renewal::{
    admission::{self, RenewalAdmission},
    refresh_due, renewal_due,
};
use aster_acme::transport::TransportError;
use aster_acme_core::{renewal::RenewalTiming, workflow::SubmissionState};
use aster_acme_protocol::url::AcmeUrl;
use serde::Deserialize;
use std::fmt::Write as _;
use time::{Duration, OffsetDateTime};

#[derive(Deserialize)]
struct Old {
    phase: String,
    new_order_intent_saved: bool,
    order_url: Option<AcmeUrl>,
    creation_failure: Option<RequestFailure>,
    finalize_rejection: Option<RequestFailure>,
    finalize_submitted: SubmissionState,
    renewal: Option<toml::Table>,
    selected_chain: Option<toml::Table>,
}

#[derive(Clone, Copy, Debug)]
struct Observation {
    order: Option<&'static str>,
    authorization: Option<&'static str>,
    elapsed: bool,
}

impl Observation {
    fn expired(self) -> bool {
        self.elapsed && self.order.is_some() && self.order != Some("valid")
    }

    fn auth_failed(self) -> bool {
        self.order != Some("valid") && self.authorization == Some("invalid")
    }

    fn attach(self, text: &str) -> String {
        let mut header = String::from("version = 1\n");
        if let Some(status) = self.order {
            let expires = if self.elapsed {
                "2026-12-21T00:00:00Z"
            } else {
                "2027-01-01T00:00:00Z"
            };
            writeln!(header, r#"order_json = '{{"status":"{status}","identifiers":[{{"type":"dns","value":"example.com"}}],"expires":"{expires}","authorizations":[],"finalize":"https://ca.example/finalize"}}'"#).unwrap();
        }
        if let Some(auth) = self.authorization {
            let (status, expires) = if auth == "locally_expired" {
                ("pending", "2026-12-20T00:00:00Z")
            } else {
                (auth, "2027-01-01T00:00:00Z")
            };
            writeln!(header, r#"authorizations_json = '[{{"url":"https://ca.example/auth/1","resource":{{"identifier":{{"type":"dns","value":"example.com"}},"status":"{status}","expires":"{expires}","challenges":[]}},"challenge_url":null,"validation_requirement":null,"cleanup_pending":false,"acknowledgement":"not_submitted"}}]'"#).unwrap();
        }
        text.replacen("version = 1", &header, 1)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Recovery {
    Ready,
    Response(u16),
    InvalidOrder,
    UnknownCreation,
    AuthorizationFailed,
    Expired,
}

fn recovery(result: Result<(), IssueError>) -> Recovery {
    match result {
        Ok(()) => Recovery::Ready,
        Err(IssueError::Transport(
            TransportError::Problem { status, .. } | TransportError::HttpStatus { status, .. },
        )) => Recovery::Response(status),
        Err(IssueError::InvalidOrder { .. }) => Recovery::InvalidOrder,
        Err(IssueError::CreationUncertain) => Recovery::UnknownCreation,
        Err(IssueError::AuthorizationFailed { .. }) => Recovery::AuthorizationFailed,
        Err(IssueError::Expired) => Recovery::Expired,
        Err(error) => panic!("unexpected recovery error {error:?}"),
    }
}

impl Old {
    fn unfinished(&self) -> bool {
        self.phase != "completed"
    }

    fn resume_candidate(&self, obs: Observation) -> bool {
        self.unfinished()
            && self.creation_failure.is_none()
            && self.finalize_rejection.is_none()
            && !obs.auth_failed()
            && obs.order != Some("invalid")
    }

    fn matches_unfinished(&self, obs: Observation) -> bool {
        self.resume_candidate(obs)
            && !obs.expired()
            && (obs.order == Some("valid")
                || matches!(obs.authorization, None | Some("pending" | "valid")))
    }

    fn recovery(&self, obs: Observation) -> Recovery {
        if let Some(failure) = self
            .finalize_rejection
            .as_ref()
            .or(self.creation_failure.as_ref())
        {
            Recovery::Response(failure.status)
        } else if obs.order == Some("invalid") {
            Recovery::InvalidOrder
        } else if self.new_order_intent_saved && self.order_url.is_none() {
            Recovery::UnknownCreation
        } else if obs.auth_failed() {
            Recovery::AuthorizationFailed
        } else if obs.expired() {
            Recovery::Expired
        } else {
            Recovery::Ready
        }
    }

    fn failed_unresumable(&self, obs: Observation) -> bool {
        if self.renewal.is_some() || obs.order == Some("valid") || !self.unfinished() {
            return false;
        }
        if let Some(failure) = &self.creation_failure {
            return matches!(failure.status, 400..=499)
                && !matches!(failure.status, 408 | 429)
                && failure.problem.is_some();
        }
        self.finalize_rejection.is_some()
            || obs.auth_failed()
            || obs.order == Some("invalid")
            || (obs.expired() && self.finalize_submitted != SubmissionState::Submitted)
    }

    fn cleanup_eligible(&self, obs: Observation) -> bool {
        !self.unfinished()
            || self.finalize_rejection.is_some()
            || obs.auth_failed()
            || obs.order == Some("invalid")
            || (self.finalize_submitted != SubmissionState::Submitted
                && obs.expired()
                && matches!(obs.order, Some("pending" | "ready")))
    }

    fn uncertainty(&self) -> Option<BlockedReason> {
        match &self.creation_failure {
            Some(f)
                if !(matches!(f.status, 408 | 429)
                    || matches!(f.status, 400..=499) && f.problem.is_some()) =>
            {
                Some(BlockedReason::NewOrderOutcomeUnknown)
            }
            None if self.new_order_intent_saved && self.order_url.is_none() => {
                Some(BlockedReason::NewOrderLocationMissing)
            }
            _ => None,
        }
    }

    fn compare(
        &self,
        record: &IssueRecord,
        obs: Observation,
        account: &AccountRecord,
        now: OffsetDateTime,
    ) {
        let context = (&self.phase, obs);
        assert_eq!(record.unfinished(), self.unfinished(), "{context:?}");
        assert_eq!(
            record.resume_candidate(),
            self.resume_candidate(obs),
            "{context:?}"
        );
        assert_eq!(
            record.matches_unfinished_request(&request(), account, now),
            self.matches_unfinished(obs),
            "{context:?}"
        );
        assert_eq!(
            recovery(record.check_recovery(now)),
            self.recovery(obs),
            "{context:?}"
        );
        assert_eq!(
            record.failed_unresumable(now),
            self.failed_unresumable(obs),
            "{context:?}"
        );
        assert_eq!(
            record.publication_cleanup_eligible(now),
            self.cleanup_eligible(obs),
            "{context:?}"
        );
        assert_eq!(
            record.deployment_eligible(),
            !self.unfinished(),
            "{context:?}"
        );
        // publication_recovery_pending is crate-private. With a due plan and no
        // children or backoff, renewal_due exposes that exact admission gate.
        let promoting =
            self.phase == "downloading" && self.selected_chain.is_some() && self.renewal.is_some();
        for selection in [Selection::Historical, Selection::InUse] {
            let generation = Generation {
                record: record.clone(),
                selection,
                deployments: 0,
            };
            assert_eq!(
                renewal_due(&generation, &[], now),
                selection == Selection::InUse && (!self.unfinished() || promoting),
                "{context:?}"
            );
            assert_eq!(
                refresh_due(&generation, now),
                selection == Selection::InUse && !self.unfinished(),
                "{context:?}"
            );
        }
    }

    fn compare_admission(
        &self,
        record: &IssueRecord,
        obs: Observation,
        parent: &Generation,
        now: OffsetDateTime,
    ) {
        let retry_at = self
            .finalize_rejection
            .as_ref()
            .or(self.creation_failure.as_ref())
            .and_then(|f| f.retry_at);
        let failed = record.renewal_failure(now);
        assert_eq!(failed.is_some(), self.unfinished());
        if let Some(failed) = failed {
            assert_eq!(failed.blocked_reason, self.uncertainty());
            assert_eq!(failed.ca_retry_at, retry_at);
        }
        let result = admission::evaluate(
            parent,
            std::slice::from_ref(record),
            RenewalTiming::Now,
            None,
            now,
        );
        match self.uncertainty() {
            Some(BlockedReason::NewOrderLocationMissing) => {
                assert!(matches!(result, Err(IssueError::CreationUncertain)));
            }
            Some(BlockedReason::NewOrderOutcomeUnknown) => {
                assert!(matches!(result, Err(IssueError::MutationUncertain(_))));
            }
            Some(BlockedReason::RetryDeadlineOverflow) => unreachable!(),
            None if retry_at.is_some_and(|at| at > now) => {
                assert!(matches!(result, Err(IssueError::Transport(_))));
            }
            None if self.resume_candidate(obs) && !obs.expired() => assert!(
                matches!(result, Ok(RenewalAdmission::Resume(child)) if child.operation_id == record.operation_id)
            ),
            None => assert!(matches!(result, Ok(RenewalAdmission::Start))),
        }
    }
}

#[tokio::test]
async fn alpha4_predicates_agree_for_reachable_checkpoints_and_observations() {
    let fixture = fixture().await;
    let mut account = fixture.account.clone();
    let now = OffsetDateTime::parse(
        "2026-12-21T00:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let parent = Generation {
        record: crate::issuance::tests::completed_generation(&fixture).await,
        selection: Selection::InUse,
        deployments: 0,
    };
    let mut count = 0;
    for (_, text) in checkpoints() {
        let old = toml::from_str::<Journal<Old>>(&text).unwrap().operation;
        for order in [
            None,
            Some("pending"),
            Some("ready"),
            Some("processing"),
            Some("valid"),
            Some("invalid"),
        ] {
            for authorization in [
                None,
                Some("pending"),
                Some("valid"),
                Some("invalid"),
                Some("locally_expired"),
            ] {
                // No CA resource can have been observed before Location, and
                // download and promotion can only start on a valid order.
                if old.order_url.is_none() && (order.is_some() || authorization.is_some())
                    || matches!(old.phase.as_str(), "downloading" | "completed")
                        && order != Some("valid")
                {
                    continue;
                }
                for elapsed in [false, true] {
                    let obs = Observation {
                        order,
                        authorization,
                        elapsed,
                    };
                    let (_root, path) = saved_journal(&obs.attach(&text));
                    let mut record = read_journal(&path).unwrap();
                    account.account_id.clone_from(&record.account_id);
                    account.directory_url.clone_from(&record.directory);
                    account.lifecycle = aster_acme_core::account::AccountLifecycle::Active {
                        url: record.account_url.clone(),
                    };
                    old.compare(&record, obs, &account, now);
                    record.renewal_of = Some(RenewalPredecessor {
                        operation_id: parent.record.operation_id.clone(),
                        certificate_id: None,
                        retained_validation: Vec::new(),
                    });
                    old.compare_admission(&record, obs, &parent, now);
                    if old.creation_failure.is_some() || old.finalize_rejection.is_some() {
                        for at in [now - Duration::NANOSECOND, now + Duration::NANOSECOND] {
                            old.compare_admission(&record, obs, &parent, at);
                        }
                    }
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 600);
}
