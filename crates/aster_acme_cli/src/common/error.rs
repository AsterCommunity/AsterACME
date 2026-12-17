//! Structured library errors translated at the process boundary.

use crate::common::output::Style;
use crate::common::output::{safe, styled};
use aster_acme::{
    account::AccountError,
    issuance::IssueError,
    revocation::RevocationError,
    transport::{RetryAfter, TransportError},
};
use std::fmt::Write as _;

pub(crate) mod problem;
mod publication;
mod store;

pub(crate) type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Operation context retains the source for diagnostics and process disposition.
#[derive(Debug)]
pub(crate) struct ContextError {
    pub(crate) context: String,
    pub(crate) source: Box<dyn std::error::Error>,
}

impl std::fmt::Display for ContextError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.context)
    }
}

impl std::error::Error for ContextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// Cancellation remains cancellation when an operation adds partial-result context.
pub(crate) fn exit_status(
    mut error: &(dyn std::error::Error + 'static),
) -> crate::common::session::ExitStatus {
    loop {
        if error.is::<crate::common::terminal::Canceled>()
            || matches!(
                error.downcast_ref::<aster_acme::issuance::IssueError>(),
                Some(aster_acme::issuance::IssueError::Cancelled)
            )
        {
            return crate::common::session::ExitStatus::Cancelled;
        }
        match error.source() {
            Some(source) => error = source,
            None => return crate::common::session::ExitStatus::Failed,
        }
    }
}

/// A command argument, or the validation configuration built from it, was
/// rejected by the CLI before any library call.
#[derive(Debug)]
pub(crate) struct InputError(pub(crate) &'static str);
impl std::fmt::Display for InputError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}
impl std::error::Error for InputError {}

/// Missing local identity, distinct from a CA rejecting an existing signing key.
#[derive(Debug)]
pub(crate) struct MissingLocalAccount {
    pub(crate) name: String,
}
impl std::fmt::Display for MissingLocalAccount {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "No local account named '{}'.", self.name)
    }
}
impl std::error::Error for MissingLocalAccount {}

/// Convert structured library failures at the CLI boundary; embedded callers retain
/// the original problem document and retry metadata for their own policy decisions.
pub(crate) fn diagnostic(error: &(dyn std::error::Error + 'static)) -> (String, Option<String>) {
    if let Some(context) = error.downcast_ref::<ContextError>() {
        let (message, hint) = diagnostic(context.source.as_ref());
        return (format!("{context}: {message}"), hint);
    }
    if let Some(missing) = error.downcast_ref::<MissingLocalAccount>() {
        return (
            missing.to_string(),
            Some(format!(
                "Check --name and --data-dir, or run account list --data-dir <PATH> to inspect saved accounts. Create one with account register --name '{}' --data-dir <PATH>.",
                missing.name
            )),
        );
    }
    if let Some(issue) = error.downcast_ref::<aster_acme::issuance::IssueError>() {
        return issue_diagnostic(issue);
    }
    if let Some(update) = error.downcast_ref::<aster_acme::account::ContactUpdateError>() {
        return contact_update_diagnostic(update);
    }

    if let Some(account) = error.downcast_ref::<AccountError>() {
        return match account {
            AccountError::Interrupted => (
                "The account operation was interrupted before its request was sent.".into(),
                Some("Nothing reached the CA; rerun the command.".into()),
            ),
            AccountError::KeyRotationUncertain => (
                "Account key rotation has an unfinished or uncertain result.".into(),
                Some("Retain both keys and rerun account rotate-key to reconcile the saved rotation.".into()),
            ),
            AccountError::DeactivationUncertain => (
                "A previous deactivation request has an uncertain remote result.".into(),
                Some("Use account show --verify to attempt reconciliation. A 401 does not prove deactivation; consult your CA if it cannot confirm the result. The saved key is retained.".into()),
            ),
            AccountError::AccountNotActive => (
                "This account is deactivated, revoked, or has an unsupported CA status.".into(),
                Some("Choose another account name. ACME does not provide account reactivation.".into()),
            ),
            AccountError::KeyChangeUnavailable => (
                "This CA does not advertise account key rotation.".into(),
                None,
            ),
            AccountError::Transport(transport) => transport_diagnostic(transport),
            AccountError::TermsRequired(url) => (
                "The CA requires your agreement to its current terms.".into(),
                Some(format!(
                    "Review {} and rerun account register with --accept-terms; an existing account can delegate future updates with account update --auto-accept-new-terms.",
                    safe(url)
                )),
            ),
            AccountError::ExternalAccountRequired => (
                "This CA requires External Account Binding (EAB).".into(),
                Some(
                    "Supply --eab-kid <ID> --eab-key-file <PATH> with credentials from your CA."
                        .into(),
                ),
            ),
            AccountError::AccountDoesNotExist => missing_account(),
            AccountError::InvalidContact => (
                "The account contact is not a valid email address.".into(),
                Some(
                    "Use --contact you@example.com. Repeat --contact for multiple addresses."
                        .into(),
                ),
            ),
            AccountError::IdentityMismatch => (
                "Saved account metadata does not match this CA and key.".into(),
                Some(
                    "Check --ca-directory, --name and --data-dir; retain the original account key."
                        .into(),
                ),
            ),
            AccountError::ExternalAccountNotConfirmed => (
                "The CA did not confirm the supplied EAB binding.".into(),
                Some("Check the EAB credentials. The saved key is retained for recovery.".into()),
            ),
            AccountError::InvalidResponse => (
                "The CA returned an incomplete or unexpected account response.".into(),
                Some("Retry account recover with the same data directory and account name.".into()),
            ),
            AccountError::Store(store) => store::account(store),
            AccountError::Crypto(_) => (
                "The account signing key could not be read or used.".into(),
                Some("Keep the original key and check its format and storage permissions.".into()),
            ),
        };
    }
    if let Some(transport) = error.downcast_ref::<TransportError>() {
        return transport_diagnostic(transport);
    }
    if let Some(storage) = error.downcast_ref::<aster_acme::storage::account::AccountStoreError>() {
        return store::account(storage);
    }
    (error.to_string(), None)
}

fn contact_update_diagnostic(
    update: &aster_acme::account::ContactUpdateError,
) -> (String, Option<String>) {
    use aster_acme::account::ContactUpdateError;
    let (context, (message, hint)) = match update {
        ContactUpdateError::NotSubmitted(source) => (
            "Contacts were not submitted to the CA; this invocation did not change CA contacts",
            diagnostic(source.as_ref()),
        ),
        ContactUpdateError::Rejected(source) => (
            "The CA explicitly rejected the contact update; contacts were not changed by this attempt",
            diagnostic(source.as_ref()),
        ),
        ContactUpdateError::Unconfirmed(source) => {
            let (message, _) = diagnostic(source.as_ref());
            let mut hint = "Inspect account show --verify before deciding whether to retry; do not automatically replay the contact mutation.".to_owned();
            if let AccountError::Transport(
                TransportError::Problem { retry_after, .. }
                | TransportError::HttpStatus { retry_after, .. },
            ) = source.as_ref()
                && let Some(retry_after) = retry_after
            {
                hint.push(' ');
                hint.push_str(&retry_hint(Some(retry_after)));
            }
            return (
                format!(
                    "The contact update result at the CA is unknown; local intent is retained and no subsequent update scopes were applied: {message}"
                ),
                Some(hint),
            );
        }
        ContactUpdateError::Persistence(source) => (
            "Contacts were updated at the CA; local persistence of the confirmed response could not be verified",
            diagnostic(source),
        ),
    };
    (format!("{context}: {message}"), hint)
}

fn issue_diagnostic(issue: &aster_acme::issuance::IssueError) -> (String, Option<String>) {
    use aster_acme::issuance::IssueError;
    match issue {
        IssueError::MaintenanceReadback { operation, readback } => (format!("maintenance failed: {}; latest saved state could not be read: {}", diagnostic(operation.as_ref()).0, diagnostic(readback.as_ref()).0), Some("Inspect certificate storage and permissions. The latest saved renewal state is unavailable; other certificates are processed independently.".into())),
        IssueError::LeaseUnavailable(..) => (issue.to_string(), Some("Let the running operation finish, then check the saved certificate state and lock permissions. Lock contention does not advance renewal backoff.".into())),
        IssueError::AuthorizationFailed { status, problem } => self::problem::authorization_failed(status, problem.as_deref()),
        IssueError::DnsProvider(failure) => dns_provider_diagnostic(issue, failure),
        IssueError::DnsRouting(_) | IssueError::DnsPropagation(_) | IssueError::DnsRetryAt(_) => (issue.to_string(), Some("Inspect provider show <PROFILE> and its private TOML configuration, allowed DNS zones, resolver diagnostic and provider error code. Retain the saved request and publication receipts; resume the same request after correcting the cause or waiting for the saved retry time. For a terminal request use provider cleanup <PROFILE>.".into())),
        IssueError::Publication(error) => (issue.to_string(), Some(publication::publication_hint(error))),
        IssueError::Interaction { purpose, .. } => (issue.to_string(), Some(publication::interaction_hint(*purpose).into())),
        IssueError::NameAlreadyExists(name)=>(issue.to_string(),Some(format!("Choose another --name, or inspect cert show '{}'. To continue its unfinished request use cert issue --resume '{}'.",name.as_str(),name.as_str()))),
        IssueError::Revocation(error) => revocation_diagnostic(issue, error),
        IssueError::Transport(error)=>transport_diagnostic(error),
        IssueError::Store(error) => (issue.to_string(), Some(store::certificate_hint(error).into())),
        IssueError::AccountStore(error) => store::account(error),
        IssueError::ProtocolViolation(..) => (issue.to_string(), Some("The CA's response broke RFC 8555; nothing was decided from it. The saved request is retained: resume it later with cert issue --resume <CERTIFICATE>, and report persistent failures to the CA.".into())),
        IssueError::IdentifierKindMismatch { method } => (format!("{} cannot validate IP identifiers.", crate::common::output::challenge_label(*method)), Some("IP identifiers need an HTTP-01 or TLS-ALPN-01 method (RFC 8738): -c webroot, standalone, manual_http or tls_alpn. No order was created for a new request.".into())),
        IssueError::SolverContract(_) => (issue.to_string(), Some("This is a defect in a validation adapter, not in your configuration. The saved request is retained; report it with the command and its output.".into())),
        IssueError::Profile(_) => (issue.to_string(), Some("Run account show --profiles to list the profiles this CA advertises, then pass the exact name with cert issue --profile or account update --profile. Let's Encrypt IP identifiers require the shortlived profile. No order was created.".into())),
        IssueError::ChainUnavailable { requested, .. } => (format!("No unique certificate chain matches {requested:?}. The CA issued the certificate, and it is awaiting publication."), Some("Run cert issue --resume <CERTIFICATE> --chain <CHAIN> to choose one available validated chain by its displayed DN or common name.".into())),
        IssueError::PollLimit { .. } => (issue.to_string(), Some("Resume the saved request, or increase --max-polls. Retry-After and the overall --operation-timeout still apply; no new order is created.".into())),
        IssueError::InvalidOrder { problem } => self::problem::invalid_order(problem.as_deref()),
        IssueError::Expired=>(issue.to_string(),Some("Use cert show <CERTIFICATE> --verify to inspect the saved request. Start a new cert issue explicitly; local readiness cannot bypass CA expiry.".into())),
        IssueError::CreationUncertain=>(issue.to_string(),Some("Use cert list to inspect the retained request. Keep its key/CSR; a missing Location cannot be reconstructed safely and no new order will be created automatically.".into())),
        IssueError::Cancelled | IssueError::TimedOut | IssueError::MutationUncertain(_)=>(issue.to_string(),Some("Use cert issue --resume <CERTIFICATE>; for several requests add --operation <ID>. Saved validation files and records remain under your control.".into())),
        IssueError::RenewalAdmission(aster_acme::renewal::admission::AdmissionError::CaBackoff) => (issue.to_string(), Some("Wait until the CA's Retry-After time shown by cert show <CERTIFICATE>; cert renew --now cannot bypass it.".into())),
        IssueError::RenewalAdmission(_) | IssueError::InvalidInput(_) | IssueError::Identifier(_) | IssueError::State(_) | IssueError::Challenge(_) | IssueError::Crypto(_)=>(issue.to_string(),Some("Inspect cert show <CERTIFICATE> for saved status and saved validation requirements. Retain the certificate key and CSR.".into())),
    }
}

fn revocation_diagnostic(issue: &IssueError, error: &RevocationError) -> (String, Option<String>) {
    match error {
        RevocationError::Interrupted => (issue.to_string(), Some("Inspect cert show <NAME>. Retry cert revoke explicitly with the same certificate and reason, selecting --sign-with certificate-key when applicable; local files are retained.".into())),
        RevocationError::Uncertain(error) => (format!("Certificate revocation outcome is unconfirmed. {}", transport_diagnostic(error).0), Some("Inspect cert show <NAME>. Rerun cert revoke <NAME> --yes with the same reason; select --sign-with certificate-key when applicable. Local files are retained.".into())),
        RevocationError::CertificateTooLarge
        | RevocationError::InvalidCertificate
        | RevocationError::TrailingCertificateData
        | RevocationError::DirectoryChanged
        | RevocationError::EndpointUnavailable
        | RevocationError::CheckpointMismatch
        | RevocationError::AccountWithoutUrl
        | RevocationError::AccountMismatch
        | RevocationError::KeyMismatch
        | RevocationError::Transition(_) => (issue.to_string(), Some("Inspect cert show <NAME>, the target certificate and explicit --sign-with selection. Certificate-key mode requires its matching private key, but no ACME account or CSR.".into())),
    }
}

fn dns_provider_diagnostic(
    issue: &aster_acme::issuance::IssueError,
    failure: &aster_acme_dns::ProviderFailure,
) -> (String, Option<String>) {
    let mut message = issue.to_string();
    if let aster_acme_dns::ProviderFailure::Provider(provider) = failure
        && let Some(code) = provider
            .provider_code
            .as_deref()
            .filter(|code| safe_provider_code(code))
    {
        let _ = write!(message, " (provider code: {code})");
    }
    (
        message,
        Some("Inspect provider show <PROFILE> and its private TOML configuration and allowed DNS zones. The error includes the API request, HTTP status and safe provider code when available. Retain the saved request and publication receipts; resume the same request after correcting the cause or waiting for the saved retry time. For a terminal request use provider cleanup <PROFILE>.".into()),
    )
}

fn safe_provider_code(code: &str) -> bool {
    (1..=128).contains(&code.len())
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn missing_account() -> (String, Option<String>) {
    ("This account key is not registered with the selected CA.".into(),Some("Run account register with the same --data-dir and --name, adding --accept-terms. Check --ca-directory if you expected an existing account.".into()))
}

/// Describe server retry guidance without implying mutations are automatically replayed.
fn retry_hint(retry_after: Option<&RetryAfter>) -> String {
    match retry_after {
        Some(RetryAfter::Delay(delay)) => format!("Wait at least {} seconds before retrying.", delay.as_secs()),
        Some(RetryAfter::At(time)) => format!("Retry after {}.", crate::common::time::timestamp(Some(time::OffsetDateTime::from(*time)))),
        None => "The CA has rate limited this request. Wait before retrying; consult its rate limit policy.".into(),
    }
}

fn transport_diagnostic(error: &TransportError) -> (String, Option<String>) {
    match error {
        TransportError::RetryPreparation { rejection, source } => {
            let (rejection, _) = transport_diagnostic(rejection);
            let (cause, hint) = transport_diagnostic(source);
            (format!("{rejection}; no replacement request was sent: {cause}"), hint)
        },
        TransportError::Problem {status,problem,retry_after} => self::problem::diagnostic(*status, problem, retry_after.as_ref()),
        TransportError::Network(network) if network.kind == aster_acme::transport::NetworkFailureKind::Timeout => ("The CA request timed out.".into(),Some("The remote result may be unknown. Retry with the same account and data directory; its saved key is retained.".into())),
        TransportError::Network(_) => ("Could not connect to the CA securely.".into(),Some("Check the directory URL, network and TLS trust. The saved account key is retained.".into())),
        TransportError::HttpStatus {status,..} => (format!("The CA returned HTTP {status} without a usable ACME response."),Some("Check the directory URL and retry later with the same account.".into())),
        other => (other.to_string(),None),
    }
}

/// Operator label for one validated candidate chain: its RFC 4514 name and the
/// fingerprint that disambiguates chains sharing a name.
fn chain_label(identity: &aster_acme::issuance::ChainIdentity) -> String {
    format!("{} — sha256:{}", identity.dn, identity.fingerprint_sha256)
}

/// One structured failure contract for ordinary errors and panic diagnostics.
#[derive(serde::Serialize)]
pub(crate) struct Diagnostic<'a> {
    pub(crate) message: &'a str,
    pub(crate) hint: Option<&'a str>,
}
#[derive(serde::Serialize)]
pub(crate) struct ErrorOutput<'a> {
    pub(crate) error: Diagnostic<'a>,
}

pub(crate) fn render(
    error: &(dyn std::error::Error + 'static),
    format: crate::common::session::Format,
) -> CliResult<String> {
    let (mut message, hint) = diagnostic(error);
    let available = std::iter::successors(Some(error), |error| error.source()).find_map(|source| {
        match source.downcast_ref::<aster_acme::issuance::IssueError>()? {
            aster_acme::issuance::IssueError::ChainUnavailable { available, .. } => {
                Some(available.iter().map(chain_label).collect::<Vec<_>>())
            }
            _ => None,
        }
    });
    if format.json {
        if let Some(available) = available {
            let _ = write!(message, " Available certificate chains: {available:?}");
        }
        Ok(serde_json::to_string(&ErrorOutput {
            error: Diagnostic {
                message: &message,
                hint: hint.as_deref(),
            },
        })?)
    } else {
        let mut text = format!(
            "{} {}",
            crate::common::output::MessageKind::Error.badge(format.color),
            safe(&message)
        );
        if let Some(available) = available {
            text.push_str("\n  Available certificate chains:");
            for (index, name) in available.iter().enumerate() {
                let suffix = if index == 0 { " (CA default)" } else { "" };
                let _ = write!(text, "\n    - {}{suffix}", safe(name));
            }
        }
        if let Some(hint) = hint {
            text.push('\n');
            text.push_str(&styled("  Hint:", Style::Yellow, format.color));
            text.push(' ');
            text.push_str(&safe(&hint));
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests;
