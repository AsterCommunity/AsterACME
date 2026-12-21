//! Which renewal failures count toward backoff, for every `IssueError` variant.
use crate::crypto::key_algorithm::KeyAlgorithm;
use crate::issuance::{
    CertificateName, InteractionPurpose, IssueError, LeaseKind, ProfileError, PublicationError,
    ViolationKind,
};
use crate::renewal::admission::{AdmissionError, AttemptOutcome};
use aster_acme_core::protocol::AuthorizationStatus;
use time::OffsetDateTime;

/// One value of every variant, each with the outcome it must have.
#[expect(
    clippy::too_many_lines,
    reason = "a flat table with one sample per IssueError variant"
)]
fn samples() -> Vec<(IssueError, AttemptOutcome)> {
    use AttemptOutcome::{Counted, NotCounted};
    vec![
        (IssueError::Cancelled, NotCounted),
        (
            IssueError::LeaseUnavailable(LeaseKind::Certificate),
            NotCounted,
        ),
        (
            IssueError::LeaseUnavailable(LeaseKind::ProviderRegistry),
            NotCounted,
        ),
        (
            IssueError::RenewalAdmission(AdmissionError::KeyAlgorithmConflict {
                pending: KeyAlgorithm::EcdsaP256,
                requested: KeyAlgorithm::EcdsaP384,
            }),
            NotCounted,
        ),
        (
            IssueError::RenewalAdmission(AdmissionError::NotInUse),
            Counted,
        ),
        (
            IssueError::RenewalAdmission(AdmissionError::Uncertain(
                crate::issuance::BlockedReason::NewOrderOutcomeUnknown,
            )),
            Counted,
        ),
        (
            IssueError::RenewalAdmission(AdmissionError::CaBackoff),
            Counted,
        ),
        (
            IssueError::RenewalAdmission(AdmissionError::MissingPlan),
            Counted,
        ),
        (
            IssueError::RenewalAdmission(AdmissionError::RevocationUncertain),
            Counted,
        ),
        (
            IssueError::RenewalAdmission(AdmissionError::Ambiguous),
            Counted,
        ),
        (
            IssueError::MaintenanceReadback {
                operation: Box::new(IssueError::TimedOut),
                readback: Box::new(IssueError::TimedOut),
            },
            Counted,
        ),
        (
            IssueError::AuthorizationFailed {
                status: AuthorizationStatus::Invalid,
                problem: None,
            },
            Counted,
        ),
        (IssueError::InvalidInput("local"), Counted),
        (
            IssueError::ProtocolViolation(ViolationKind::Order, "bad"),
            Counted,
        ),
        (
            IssueError::IdentifierKindMismatch {
                method: crate::challenge::ChallengeKind::Dns01,
            },
            Counted,
        ),
        (IssueError::SolverContract("contract"), Counted),
        (
            IssueError::ChainUnavailable {
                requested: "CN=Missing".into(),
                available: vec![],
            },
            Counted,
        ),
        (
            IssueError::Profile(ProfileError {
                requested: "classic".into(),
                advertised: None,
            }),
            Counted,
        ),
        (
            IssueError::Publication(PublicationError::Webroot {
                path: ".well-known/acme-challenge".into(),
                detail: "denied".into(),
            }),
            Counted,
        ),
        (
            IssueError::Interaction {
                purpose: InteractionPurpose::ValidationConfirmation,
                detail: "closed".into(),
            },
            Counted,
        ),
        (
            IssueError::DnsProvider(aster_acme_dns::ProviderFailure::Host {
                code: aster_acme_dns::HostErrorCode::ProcessSpawnFailed,
                side_effect: aster_acme_dns::SideEffect::None,
            }),
            Counted,
        ),
        (
            IssueError::DnsRouting(aster_acme_dns::routing::RouteError::CnameLoop),
            Counted,
        ),
        (
            IssueError::DnsPropagation(
                aster_acme_dns::propagation::PropagationError::InvalidPolicy,
            ),
            Counted,
        ),
        (IssueError::DnsRetryAt(OffsetDateTime::UNIX_EPOCH), Counted),
        (
            IssueError::NameAlreadyExists(CertificateName::new("web").unwrap()),
            Counted,
        ),
        (
            IssueError::Revocation(crate::revocation::RevocationError::InvalidCertificate),
            Counted,
        ),
        (IssueError::CreationUncertain, Counted),
        (
            IssueError::Transition(aster_acme_core::issuance::IssuanceRefusal::Unexpected),
            Counted,
        ),
        (
            IssueError::Acknowledgement(aster_acme_core::workflow::AckRefusal::Unexpected),
            Counted,
        ),
        (IssueError::MutationUncertain("unknown"), Counted),
        (IssueError::Expired, Counted),
        (
            IssueError::PollLimit {
                completed: 1,
                limit: 1,
            },
            Counted,
        ),
        (IssueError::InvalidOrder { problem: None }, Counted),
        (IssueError::TimedOut, Counted),
        (
            IssueError::Transport(crate::transport::TransportError::InvalidOptions),
            Counted,
        ),
        (
            IssueError::Store(crate::storage::issuance::CertStoreError::Worker {
                path: std::path::PathBuf::new(),
            }),
            Counted,
        ),
        (
            IssueError::AccountStore(crate::storage::account::AccountStoreError::new(
                crate::storage::account::AccountStoreErrorKind::KeyMissing,
                "missing",
            )),
            Counted,
        ),
        (
            IssueError::Identifier(crate::identifier::IdentifierError::InvalidDnsName(
                "bad".into(),
            )),
            Counted,
        ),
        (
            IssueError::State(aster_acme_core::machine::StateError::InvalidOrder),
            Counted,
        ),
        (
            IssueError::Deployment(crate::deployment::DeploymentRefusal::Unexpected),
            Counted,
        ),
        (
            IssueError::Challenge(crate::challenge::ChallengeError::InvalidToken),
            Counted,
        ),
        (
            IssueError::Crypto(crate::crypto::CryptoError::Randomness),
            Counted,
        ),
    ]
}

/// Fails to compile when a variant is added, so the table above gets a sample.
fn listed(error: &IssueError) -> bool {
    match error {
        IssueError::MaintenanceReadback { .. }
        | IssueError::RenewalAdmission(_)
        | IssueError::LeaseUnavailable(_)
        | IssueError::AuthorizationFailed { .. }
        | IssueError::InvalidInput(_)
        | IssueError::ProtocolViolation(..)
        | IssueError::IdentifierKindMismatch { .. }
        | IssueError::SolverContract(_)
        | IssueError::ChainUnavailable { .. }
        | IssueError::Profile(_)
        | IssueError::Publication(_)
        | IssueError::Interaction { .. }
        | IssueError::DnsProvider(_)
        | IssueError::DnsRouting(_)
        | IssueError::DnsPropagation(_)
        | IssueError::DnsRetryAt(_)
        | IssueError::NameAlreadyExists(_)
        | IssueError::Revocation(_)
        | IssueError::CreationUncertain
        | IssueError::MutationUncertain(_)
        | IssueError::Expired
        | IssueError::PollLimit { .. }
        | IssueError::InvalidOrder { .. }
        | IssueError::Cancelled
        | IssueError::TimedOut
        | IssueError::Transport(_)
        | IssueError::Store(_)
        | IssueError::AccountStore(_)
        | IssueError::Identifier(_)
        | IssueError::Transition(_)
        | IssueError::Acknowledgement(_)
        | IssueError::State(_)
        | IssueError::Deployment(_)
        | IssueError::Challenge(_)
        | IssueError::Crypto(_) => true,
    }
}

#[test]
fn only_cancellation_lease_contention_and_key_type_conflicts_are_not_counted() {
    let samples = samples();
    // Every top-level variant has at least one sample.
    let variants = samples
        .iter()
        .filter(|(error, _)| listed(error))
        .map(|(error, _)| std::mem::discriminant(error))
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(variants.len(), 35);
    for (error, expected) in &samples {
        assert_eq!(error.attempt_outcome(), *expected, "{error}");
    }
}
