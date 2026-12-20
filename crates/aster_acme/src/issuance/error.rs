//! Issuance error contracts.
use crate::issuance::CertificateName;
use crate::storage::account::{AccountStoreError, AccountStoreErrorKind};
use crate::storage::issuance::CertStoreError;
use thiserror::Error;

/// Sanitized validation publication failure; never includes credentials or keys.
#[derive(Debug, Error)]
pub enum PublicationError {
    /// A challenge listener could not serve while challenges were outstanding.
    #[error("{kind} listener on {address} {failure}")]
    Listener {
        /// Validation method the listener serves.
        kind: ListenerKind,
        /// Configured listen address.
        address: std::net::SocketAddr,
        /// What went wrong with the listener.
        failure: ListenerFailure,
    },
    /// A challenge file under the webroot could not be written, verified or removed.
    #[error("webroot challenge file failed: {}: {detail}", path.display())]
    Webroot {
        /// File or directory under the webroot that failed.
        path: std::path::PathBuf,
        /// Sanitized cause, including any retained cleanup path.
        detail: String,
    },
    /// The solver's saved or requested configuration cannot be used.
    #[error("validation configuration {field} is invalid: {detail}")]
    Configuration {
        /// Saved or requested setting that failed, such as `solver_config.root`.
        field: &'static str,
        /// Sanitized description of the failed check.
        detail: &'static str,
    },
    /// Challenge material handed to the solver cannot be published by it,
    /// including deriving a TLS-ALPN-01 validation certificate.
    #[error("challenge material for {target} cannot be published: {detail}")]
    Material {
        /// Where the material is published: DNS record name, HTTP-01 URL or
        /// TLS-ALPN-01 identifier ([`ChallengeMaterial::target`](crate::challenge::ChallengeMaterial::target)).
        target: String,
        /// Sanitized description of the failed check.
        detail: &'static str,
    },
    /// A local runtime failure, such as generating a TLS-ALPN-01 key or
    /// configuring the TLS listener, stopped publication; the material itself
    /// is publishable and the saved request is unchanged.
    #[error("validation publication for {target} failed locally: {detail}")]
    Runtime {
        /// Identifier whose material was being prepared, or the listener address.
        target: String,
        /// Sanitized description of the failed step.
        detail: &'static str,
    },
    /// The saved DNS provider profile bound to the certificate could not be loaded.
    #[error("cannot load DNS provider profile '{profile}': {detail}")]
    Provider {
        /// Saved provider profile name.
        profile: String,
        /// Sanitized cause.
        detail: String,
    },
}

/// Validation method served by a challenge listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerKind {
    /// HTTP-01 served by a temporary standalone HTTP listener.
    Standalone,
    /// TLS-ALPN-01 served by a temporary TLS listener.
    TlsAlpn,
}

impl std::fmt::Display for ListenerKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Standalone => "HTTP-01 standalone",
            Self::TlsAlpn => "TLS-ALPN-01",
        })
    }
}

/// Why a challenge listener could not serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerFailure {
    /// The listen address could not be bound.
    Bind {
        /// Sanitized operating-system cause.
        detail: String,
    },
    /// The bound socket address could not be read back.
    Address {
        /// Sanitized operating-system cause.
        detail: String,
    },
    /// The listener task ended before cleanup.
    Stopped,
}

impl std::fmt::Display for ListenerFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bind { detail } => write!(formatter, "cannot bind: {detail}"),
            Self::Address { detail } => {
                write!(formatter, "cannot read its bound address: {detail}")
            }
            Self::Stopped => formatter.write_str("stopped unexpectedly"),
        }
    }
}

/// An explicitly requested certificate profile
/// ([draft-ietf-acme-profiles](https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles))
/// is not advertised by the CA directory, so no order was created.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub struct ProfileError {
    /// The operator's profile name.
    pub requested: String,
    /// Profile names the directory advertises, in directory order; `None` when
    /// the directory advertises no usable profile metadata at all.
    pub advertised: Option<Vec<String>>,
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.advertised {
            None => write!(
                formatter,
                "CA directory does not advertise certificate profiles; profile {:?} cannot be validated",
                self.requested
            ),
            Some(advertised) => write!(
                formatter,
                "CA directory does not advertise profile {:?}; available: {}",
                self.requested,
                advertised.join(", ")
            ),
        }
    }
}

/// CA resource whose response broke a protocol rule, reported by
/// [`IssueError::ProtocolViolation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViolationKind {
    /// The directory object.
    Directory,
    /// An order object or its creation/query response.
    Order,
    /// An authorization object.
    Authorization,
    /// A challenge object or its acknowledgement response.
    Challenge,
    /// The finalize response.
    Finalization,
    /// The certificate download or an alternate chain.
    Certificate,
    /// A renewal information (ARI) response.
    RenewalInfo,
    /// The account control proof used by dns-persist-01.
    AccountControlProof,
}

impl std::fmt::Display for ViolationKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Directory => "directory",
            Self::Order => "order",
            Self::Authorization => "authorization",
            Self::Challenge => "challenge",
            Self::Finalization => "finalize",
            Self::Certificate => "certificate",
            Self::RenewalInfo => "renewal information",
            Self::AccountControlProof => "account control proof",
        })
    }
}

/// Operator decision reported by [`IssueError::Interaction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractionPurpose {
    /// Confirmation that manually published challenge material is in place.
    ValidationConfirmation,
    /// Choice among the CA's alternate certificate chains.
    ChainSelection,
}

impl std::fmt::Display for InteractionPurpose {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ValidationConfirmation => "validation confirmation",
            Self::ChainSelection => "certificate chain selection",
        })
    }
}

/// Lease whose lock wait timed out, reported by [`IssueError::LeaseUnavailable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseKind {
    /// Per-account lease serializing account key use and mutation.
    Account,
    /// Per-certificate lease serializing issuance, renewal and revocation.
    Certificate,
    /// Resident daemon lease, one per data directory.
    Daemon,
    /// Shared DNS provider registry lease held while certificate references are created or executed.
    ProviderRegistry,
    /// Lease serializing deployment destination ownership checks across certificates.
    DeploymentConfiguration,
}

impl std::fmt::Display for LeaseKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Account => "account",
            Self::Certificate => "certificate",
            Self::Daemon => "daemon",
            Self::ProviderRegistry => "provider registry",
            Self::DeploymentConfiguration => "deployment configuration",
        })
    }
}

/// Protocol/service failures without private key material.
#[derive(Debug, Error)]
pub enum IssueError {
    /// An unexpected issuance event is an executor error, not a malformed CA reply.
    #[error(transparent)]
    Transition(aster_acme_core::issuance::IssuanceRefusal),
    /// The challenge executor attempted an out-of-order notification.
    #[error(transparent)]
    Acknowledgement(#[from] aster_acme_core::workflow::AckRefusal),
    /// The maintenance operation failed and its latest durable state could not be read.
    #[error("maintenance failed: {operation}; latest saved state could not be read: {readback}")]
    MaintenanceReadback {
        /// Original refresh failure, preserved independently of the later storage error.
        #[source]
        operation: Box<IssueError>,
        /// Failure while observing the durable result under the same lease.
        readback: Box<IssueError>,
    },
    /// Renewal policy denied another attempt; this is not a filesystem failure.
    #[error(transparent)]
    RenewalAdmission(#[from] crate::renewal::admission::AdmissionError),
    /// Another process held the named lease through the lock timeout; this is not a
    /// failed CA attempt and never advances renewal backoff.
    #[error("{0} execution lock is unavailable: lock wait timed out")]
    LeaseUnavailable(LeaseKind),
    /// Authorization or selected challenge reached a terminal failure independently of order status.
    #[error("CA authorization/challenge failed (authorization status: {status:?})")]
    AuthorizationFailed {
        /// Actual observed authorization status, never synthesized as order invalid.
        status: aster_acme_core::protocol::AuthorizationStatus,
        /// The CA's selected challenge explanation when provided.
        problem: Option<Box<aster_acme_protocol::problem::Problem>>,
    },
    /// Caller input or saved checkpoint invariant violated locally.
    #[error("{0}")]
    InvalidInput(&'static str),
    /// A CA response did not follow [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html);
    /// nothing was decided from it and the saved request is unchanged.
    /// The first field names the rejected resource response, the second is a
    /// sanitized description of the failed check.
    #[error("CA {0} response is not RFC 8555 conformant: {1}")]
    ProtocolViolation(ViolationKind, &'static str),
    /// The validation method cannot validate an identifier of this kind:
    /// [RFC 8738 §7](https://www.rfc-editor.org/rfc/rfc8738.html#section-7)
    /// allows only HTTP-01 and TLS-ALPN-01 for IP identifiers.
    #[error("{} cannot validate IP identifiers", method.as_str())]
    IdentifierKindMismatch {
        /// The method that was selected or saved.
        method: crate::challenge::ChallengeKind,
    },
    /// A challenge solver or chain selector broke its contract with the
    /// service, for example by returning an unknown receipt or candidate.
    #[error("challenge solver or chain selector contract violated: {0}")]
    SolverContract(&'static str),
    /// An explicitly selected certificate chain was not among the validated
    /// [RFC 8555 §7.4.2](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4.2)
    /// candidates; the certificate stays issued and resumable.
    #[error(
        "no unique certificate chain matches the requested chain {requested:?} among {} validated candidates",
        available.len()
    )]
    ChainUnavailable {
        /// The unmatched operator preference.
        requested: String,
        /// Every validated candidate, CA default first.
        available: Vec<crate::issuance::ChainIdentity>,
    },
    /// The requested CA certificate profile cannot be validated locally.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// Validation publication failure, typed where the solver built it.
    #[error("validation publication failed: {0}")]
    Publication(#[from] PublicationError),
    /// An operator decision requested by a challenge solver or chain selector
    /// could not be read; nothing was decided and the saved request is unchanged.
    #[error("{purpose} prompt failed: {detail}")]
    Interaction {
        /// Decision that was being requested.
        purpose: InteractionPurpose,
        /// Sanitized cause of the prompt failure.
        detail: String,
    },
    /// Structured DNS provider or external process failure.
    #[error(transparent)]
    DnsProvider(#[from] aster_acme_dns::ProviderFailure),
    /// DNS route resolution/policy failure with resolver causes preserved.
    #[error(transparent)]
    DnsRouting(#[from] aster_acme_dns::routing::RouteError),
    /// Expected TXT values were not observed under the propagation policy.
    #[error(transparent)]
    DnsPropagation(#[from] aster_acme_dns::propagation::PropagationError),
    /// A saved provider rate limit forbids another invocation before this time.
    #[error("DNS provider rate limited; retry no earlier than {0}")]
    DnsRetryAt(time::OffsetDateTime),
    /// A managed certificate already owns this name; only automatic names may be retried.
    #[error("a managed certificate named '{0}' already exists")]
    NameAlreadyExists(CertificateName),
    /// Certificate revocation failure; has no issuance recovery action.
    #[error(transparent)]
    Revocation(#[from] crate::revocation::RevocationError),
    /// Remote order creation may already have happened; never create another automatically.
    #[error(
        "order creation outcome is uncertain; no saved Location URL is available; inspect this operation before creating a new request"
    )]
    CreationUncertain,
    /// The saved mutation cannot safely be repeated.
    #[error(
        "{0}; query again later or consult the CA; this operation will not be replayed automatically"
    )]
    MutationUncertain(&'static str),
    /// Order/authorization expiry prevents further validation/finalization.
    #[error("the order or required authorization has expired; start a new issuance explicitly")]
    Expired,
    /// This invocation reached its configured order-poll budget.
    #[error("CA polling limit reached ({completed}/{limit}); resume the saved request to continue")]
    PollLimit {
        /// Order queries completed in this invocation.
        completed: u32,
        /// Configured maximum order queries per invocation.
        limit: u32,
    },
    /// The CA made this order terminal; embedded problems remain available offline.
    #[error("CA order is invalid; start a new request after correcting validation")]
    InvalidOrder {
        /// The CA's terminal problem explanation when provided.
        problem: Option<Box<aster_acme_protocol::problem::Problem>>,
    },
    /// The caller cancelled issuance; its durable checkpoint remains available.
    #[error("issuance cancelled; resume the saved certificate when ready")]
    Cancelled,
    /// The caller's monotonic operation budget expired; its durable checkpoint remains available.
    #[error("issuance execution deadline exceeded; resume the saved certificate")]
    TimedOut,
    /// Typed transport error.
    #[error(transparent)]
    Transport(#[from] crate::transport::TransportError),
    /// Certificate store failure, typed by the store where it happened.
    #[error("certificate storage failed: {0}")]
    Store(#[from] CertStoreError),
    /// Account store failure other than lease contention, which is reported as
    /// [`IssueError::LeaseUnavailable`] instead.
    #[error(transparent)]
    AccountStore(AccountStoreError),
    /// Invalid identifier.
    #[error(transparent)]
    Identifier(#[from] crate::identifier::IdentifierError),
    /// State-machine refusal.
    #[error(transparent)]
    State(#[from] aster_acme_core::machine::StateError),
    /// Deployment transition refusal, typed where the state machine rejected the event.
    #[error(transparent)]
    Deployment(#[from] crate::deployment::DeploymentRefusal),
    /// Material derivation failure.
    #[error(transparent)]
    Challenge(#[from] crate::challenge::ChallengeError),
    /// Key/signature failure.
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),
}

/// Account lease contention keeps its typed meaning; every other account-store
/// failure is carried unchanged.
impl From<AccountStoreError> for IssueError {
    fn from(error: AccountStoreError) -> Self {
        match error.kind {
            AccountStoreErrorKind::LockUnavailable => Self::LeaseUnavailable(LeaseKind::Account),
            AccountStoreErrorKind::KeyMissing | AccountStoreErrorKind::Other => {
                Self::AccountStore(error)
            }
        }
    }
}

impl From<aster_acme_core::issuance::IssuanceRefusal> for IssueError {
    fn from(refusal: aster_acme_core::issuance::IssuanceRefusal) -> Self {
        use aster_acme_core::issuance::IssuanceRefusal;
        match refusal {
            IssuanceRefusal::CreationUncertain => Self::CreationUncertain,
            IssuanceRefusal::FinalizeUncertain => {
                Self::MutationUncertain("finalize was submitted but the order is still ready")
            }
            IssuanceRefusal::Unexpected => Self::Transition(refusal),
        }
    }
}
