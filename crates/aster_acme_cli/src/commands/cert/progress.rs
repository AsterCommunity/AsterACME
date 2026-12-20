//! Timestamped human progress on stderr; JSON mode never emits human progress.
use crate::common::output::MessageKind;
use aster_acme::issuance::progress::{IssueEvent, IssueObserver};
use aster_acme_core::protocol::{AuthorizationStatus, OrderStatus};
use std::{collections::HashMap, sync::Mutex};

#[derive(Default)]
struct Observed {
    authorizations: HashMap<String, AuthorizationStatus>,
}

pub(super) struct Progress {
    pub(super) output: crate::common::session::OutputSession,
    observed: Mutex<Observed>,
}
impl Progress {
    pub(super) fn new(output: crate::common::session::OutputSession) -> Self {
        Self {
            output,
            observed: Mutex::new(Observed::default()),
        }
    }

    fn should_display(&self, event: &IssueEvent) -> bool {
        if self.output.is_json() {
            return false;
        }
        let Ok(mut observed) = self.observed.lock() else {
            return false;
        };
        match event {
            IssueEvent::AuthorizationObserved { identifier, status } => {
                observed
                    .authorizations
                    .insert(identifier.clone(), status.clone())
                    .as_ref()
                    != Some(status)
            }
            _ => true,
        }
    }
}

impl aster_acme::issuance::workflow::WorkflowObserver for Progress {
    fn discovering(&self) {
        self.output.progress(
            MessageKind::Info,
            "Discovering ACME endpoints over verified TLS",
        );
    }
    fn discovered(
        &self,
        directory: &aster_acme_protocol::directory::Directory,
        record: &aster_acme::issuance::IssueRecord,
    ) {
        for message in protocol_messages(directory, record) {
            self.output.progress(MessageKind::Info, &message);
        }
    }
}

impl IssueObserver for Progress {
    fn observe(&self, event: &IssueEvent) {
        if !self.should_display(event) {
            return;
        }
        let (level, message) = match event {
            IssueEvent::CreatingOrder { method, solver_id } => (MessageKind::Info, format!("Creating ACME order using {solver_id} ({})", crate::common::output::challenge_label(*method))),
            IssueEvent::OrderCreated { url } => (
                MessageKind::Success,
                format!("Order created: {}", url.as_str()),
            ),
            IssueEvent::OrderObserved { status } => match status {
                OrderStatus::Pending => (
                    MessageKind::Wait,
                    "CA order is pending domain validation".into(),
                ),
                OrderStatus::Ready => (
                    MessageKind::Success,
                    "Domain validation finished; order is ready for signing".into(),
                ),
                OrderStatus::Processing => (
                    MessageKind::Wait,
                    "CA is processing certificate issuance".into(),
                ),
                OrderStatus::Valid => {
                    (MessageKind::Success, "CA has issued the certificate".into())
                }
                OrderStatus::Invalid => {
                    (MessageKind::Warning, "CA marked this order invalid".into())
                }
                OrderStatus::Unknown(value) => (
                    MessageKind::Warning,
                    format!("CA returned unsupported order status: {value}"),
                ),
            },
            IssueEvent::AuthorizationObserved { identifier, status } => (
                if matches!(status, AuthorizationStatus::Valid) {
                    MessageKind::Success
                } else {
                    MessageKind::Info
                },
format!("Authorization {identifier}: {status}"),
            ),
            IssueEvent::PublicationRequired { count, method } => (
                MessageKind::Info,
                format!("Prepared {count} {} requirement(s)", match method { aster_acme::challenge::ChallengeKind::Dns01 => "DNS TXT", aster_acme::challenge::ChallengeKind::DnsPersist01 => "persistent DNS TXT", aster_acme::challenge::ChallengeKind::Http01 => "HTTP file", aster_acme::challenge::ChallengeKind::TlsAlpn01 => "TLS-ALPN" }),
            ),
            IssueEvent::PublicationReady { method } => (
                MessageKind::Info,
                format!("{} publication ready; the CA will verify domain control", crate::common::output::challenge_label(*method)),
            ),
            IssueEvent::CleanupPending => (MessageKind::Warning, "Validation cleanup remains pending. The saved CA outcome is retained; inspect the publication files.".into()),
            IssueEvent::ValidationSubmitted { identifier } => (
                MessageKind::Info,
                format!("CA validation requested for {identifier}"),
            ),
            IssueEvent::Polling { attempt, limit } => (MessageKind::Wait, format!("Querying CA order ({attempt}/{limit})")),
            IssueEvent::Waiting { delay, attempt, limit, source } => (
                MessageKind::Wait,
                format!(
                    "Waiting {:.1}s before CA poll ({attempt}/{limit}; {})",
                    delay.as_secs_f64(), match source { aster_acme::issuance::PollWaitSource::RetryAfter => "Retry-After", aster_acme::issuance::PollWaitSource::LocalInterval => "local polling interval" }
                ),
            ),
            IssueEvent::Finalizing => (
                MessageKind::Info,
                "Submitting the saved CSR to finalize the order".into(),
            ),
            IssueEvent::Downloading => (
                MessageKind::Info,
                "Downloading and checking the issued certificate chain".into(),
            ),
            IssueEvent::ChainCandidatesObserved { .. } => return,
            IssueEvent::ChainSelectionUnavailable {
                requested,
                using,
                reason,
            } => (
                MessageKind::Warning,
                match reason {
                    aster_acme::issuance::ChainFallbackReason::Ambiguous => format!("Preferred certificate chain is ambiguous: {requested}; using CA default {using}"),
                    aster_acme::issuance::ChainFallbackReason::Unavailable => format!("Preferred certificate chain unavailable: {requested}; using CA default {using}"),
                },
            ),
            IssueEvent::ChainSelected { chain } => (
                MessageKind::Success,
                format!("Certificate chain: {chain}"),
            ),
            IssueEvent::CertificateSaved { name } => (
                MessageKind::Success,
                format!("Certificate {name} verified and saved"),
            ),
        };
        self.output.progress(level, &message);
    }
}

fn protocol_messages(
    directory: &aster_acme_protocol::directory::Directory,
    record: &aster_acme::issuance::IssueRecord,
) -> Vec<String> {
    let mut capabilities = vec!["RFC 8555 account/nonce"];
    for (available, name) in [
        (directory.new_order.is_some(), "RFC 8555 orders"),
        (directory.key_change.is_some(), "RFC 8555 keyChange"),
        (directory.revoke_cert.is_some(), "RFC 8555 revokeCert"),
        (directory.renewal_info.is_some(), "RFC 9773 ARI"),
    ] {
        if available {
            capabilities.push(name);
        }
    }
    let strategy = match (
        &record.renewal_of,
        !matches!(
            record.lifecycle,
            aster_acme::issuance::IssueLifecycle::Planned
        ),
        record.submitted_replaces.as_ref(),
        directory.renewal_info.as_ref(),
    ) {
        (None, _, _, _) => "Issuance strategy: RFC 8555 newOrder/finalize",
        (Some(_), true, Some(_), _) => {
            "Renewal strategy: resume RFC 8555 order with saved RFC 9773 replaces"
        }
        (Some(_), true, None, _) => {
            "Renewal strategy: resume saved RFC 8555 order without replaces"
        }
        (Some(previous), false, _, Some(_)) if previous.certificate_id.is_some() => {
            "Renewal strategy: RFC 8555 issuance with RFC 9773 replaces"
        }
        (Some(_), false, _, Some(_)) => {
            "Renewal strategy: RFC 8555 issuance; no usable certificate identifier for RFC 9773 replaces"
        }
        (Some(_), false, _, None) => {
            "Renewal strategy: RFC 8555 issuance; CA does not advertise RFC 9773 ARI/replaces"
        }
    };
    let timing = match directory.renewal_info {
        Some(_) => {
            "Renewal timing: RFC 9773 ARI when available; fallback randomizes the day before the validity threshold and uses half for certificates shorter than 10 days"
        }
        None => {
            "Renewal timing: randomized local fallback before 2/3 validity (half for certificates shorter than 10 days; no advertised RFC 9773 ARI)"
        }
    };
    let mut lines = vec![format!(
        "CA capabilities (advertised): {}",
        capabilities.join(", ")
    )];
    // Draft-ietf-acme-profiles §3 (https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles):
    // surface advertised profiles so operators
    // can pass the exact name to --profile without a separate lookup.
    if let Some(profiles) = &directory.meta.profiles {
        lines.push(format!(
            "CA certificate profiles (advertised): {}",
            profiles.keys().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if let Some(profile) = &record.profile {
        lines.push(format!("Certificate profile: {profile}"));
    }
    // RFC 8555 §7.4.2 (https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4.2):
    // surface the saved chain preference and the actually published chain so
    // operators can pass the exact name to --preferred-chain.
    if let Some(selection) = &record.chain_selection {
        let description = match selection {
            aster_acme::issuance::ChainSelection::Default => "CA default".to_owned(),
            aster_acme::issuance::ChainSelection::Named {
                chain, remember, ..
            } => {
                if *remember {
                    format!("soft preferred {}", chain.as_str())
                } else {
                    format!("one-time {}", chain.as_str())
                }
            }
        };
        lines.push(format!("Preferred certificate chain: {description}"));
    }
    if let Some(chain) = &record.selected_chain {
        lines.push(format!(
            "Certificate chain: {} (sha256:{})",
            chain.dn, chain.fingerprint_sha256
        ));
    }
    lines.push(strategy.into());
    lines.push(timing.into());
    lines
}

#[cfg(test)]
mod tests;
