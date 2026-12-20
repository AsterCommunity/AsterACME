//! Typed CLI JSON contracts, distinct from the CA's wire protocol and local storage schema.
use crate::commands::account::report::AccountReport;
use crate::commands::account::report::{Deactivation, LocalState};
use aster_acme::account::AcmeAccount;
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme_core::protocol::AccountStatus;
use aster_acme_protocol::url::AcmeUrl;
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Output<'a> {
    KeyRotated {
        key_algorithm: KeyAlgorithm,
        name: &'a str,
        account_url: Option<&'a AcmeUrl>,
        key_thumbprint: &'a str,
        rotated: bool,
    },
    Local(SavedAccount<'a>),
    Remote(Remote<'a>),
    List(List<'a>),
    Deactivated(Deactivated<'a>),
    Removed {
        name: &'a str,
        directory: &'a AcmeUrl,
        removed_locally: bool,
        ca_request_performed: bool,
    },
    Switched {
        default_account: &'a str,
        directory: &'a AcmeUrl,
    },
    /// Draft-ietf-acme-profiles listing
    /// (<https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles>).
    Profiles {
        directory: &'a AcmeUrl,
        profiles: &'a Option<std::collections::BTreeMap<String, String>>,
    },
    /// One `account update` invocation; each applied scope reports its own outcome.
    Updated(Updated<'a>),
}

#[derive(Serialize)]
pub(super) struct Updated<'a> {
    name: &'a str,
    /// Contacts committed at the CA; the echoed account state is remote-verified.
    contacts: Option<ContactsUpdated<'a>>,
    profile: Option<ProfileUpdated<'a>>,
    terms: Option<TermsUpdated<'a>>,
}

#[derive(Serialize)]
pub(super) struct ContactsUpdated<'a> {
    #[serde(flatten)]
    identity: Identity<'a>,
}

#[derive(Serialize)]
pub(super) struct ProfileUpdated<'a> {
    previous: &'a Option<String>,
    current: &'a Option<String>,
}

/// Future terms delegation: local metadata, never a CA account update.
#[derive(Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Fixed JSON contract: before/after states, directory evidence and the CA-write flag are independent facts"
)]
pub(super) struct TermsUpdated<'a> {
    auto_accept_terms_updates: bool,
    previous_auto_accept_terms_updates: bool,
    accepted_terms_url: Option<&'a String>,
    advertised_terms_url: Option<&'a String>,
    directory_checked: bool,
    ca_account_update_sent: bool,
}

#[derive(Serialize)]
pub(super) struct SavedAccount<'a> {
    key_algorithm: Option<KeyAlgorithm>,
    /// Draft-ietf-acme-profiles account default, when the operator set one.
    preferred_profile: Option<&'a str>,
    user_agent: Option<&'a str>,
    key_rotation: Option<&'a aster_acme_core::account::KeyRotation>,
    #[serde(flatten)]
    times: aster_acme::account::AccountTimes,
    name: &'a str,
    ca_query: AccountQuery,
    directory: &'a AcmeUrl,
    key_thumbprint: &'a str,
    account_id: Option<&'a str>,
    account_url: Option<&'a AcmeUrl>,
    local_state: Option<LocalState>,
    status: Option<AccountStatus>,
    last_status: Option<&'a AccountStatus>,
    deactivation: Option<Deactivation>,
    contacts: &'a [String],
    server_contacts: Option<&'a [String]>,
    accepted_terms_url: Option<&'a String>,
    auto_accept_terms_updates: bool,
}

#[derive(Serialize)]
struct AccountQuery {
    account_refreshed: bool,
}

#[derive(Serialize)]
struct Identity<'a> {
    key_algorithm: KeyAlgorithm,
    #[serde(flatten)]
    times: aster_acme::account::AccountTimes,
    name: &'a str,
    source: &'static str,
    verified: bool,
    account_id: &'a str,
    directory: &'a AcmeUrl,
    account_url: &'a AcmeUrl,
    status: &'a AccountStatus,
    contacts: &'a [String],
}

impl<'a> Identity<'a> {
    fn new(name: &'a str, account: &'a AcmeAccount, verified: bool) -> Self {
        Self {
            key_algorithm: account.key_algorithm,
            times: account.times,
            name,
            source: if verified { "remote" } else { "local" },
            verified,
            account_id: &account.account_id,
            directory: &account.directory_url,
            account_url: &account.account_url,
            status: &account.status,
            contacts: &account.contacts,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Remote<'a> {
    #[serde(flatten)]
    identity: Identity<'a>,
    action: crate::commands::account::report::RemoteAction,
    recovered: bool,
    reused: bool,
    auto_accepted_terms: bool,
}

#[derive(Serialize)]
pub(super) struct Deactivated<'a> {
    #[serde(flatten)]
    identity: Identity<'a>,
    deactivated: bool,
}

#[derive(Serialize)]
pub(super) struct List<'a> {
    ca_query: AccountListQuery,
    default_account: &'a str,
    verification: Option<&'a [crate::commands::account::report::AccountVerification]>,
    accounts: Vec<ListEntry<'a>>,
}

/// Counts describe successful resource refreshes without marking local fields remote.
#[derive(Serialize)]
struct AccountListQuery {
    requested: bool,
    refreshed: usize,
    failed: usize,
}

impl AccountListQuery {
    fn from_results(
        results: Option<&[crate::commands::account::report::AccountVerification]>,
    ) -> Self {
        let (refreshed, failed) =
            results
                .unwrap_or_default()
                .iter()
                .fold((0, 0), |(ok, failed), result| {
                    match (&result.status, &result.error) {
                        (Some(_), None) => (ok + 1, failed),
                        (_, Some(_)) | (None, None) => (ok, failed + 1),
                    }
                });
        Self {
            requested: results.is_some(),
            refreshed,
            failed,
        }
    }
}

#[derive(Serialize)]
struct ListEntry<'a> {
    key_algorithm: KeyAlgorithm,
    key_rotation: Option<&'a aster_acme_core::account::KeyRotation>,
    #[serde(flatten)]
    times: aster_acme::account::AccountTimes,
    name: &'a str,
    directory: &'a AcmeUrl,
    local_state: LocalState,
    last_status: Option<&'a AccountStatus>,
    deactivation: Deactivation,
    usable_locally: bool,
    is_default: bool,
}

/// Project one saved account row into its JSON view; verified-only CA status.
fn saved_account(local: &crate::commands::account::report::LocalAccountReport) -> SavedAccount<'_> {
    let record = local.record.as_ref();
    SavedAccount {
        key_algorithm: record.map(|record| record.key_algorithm),
        preferred_profile: record.and_then(|record| record.preferred_profile.as_deref()),
        user_agent: record.and_then(|record| record.user_agent.as_deref()),
        key_rotation: record.and_then(|record| record.lifecycle.rotation()),
        times: record.map_or_else(aster_acme::account::AccountTimes::default, |record| {
            record.times
        }),
        name: &local.name,
        ca_query: AccountQuery {
            account_refreshed: local.verified,
        },
        directory: &local.directory,
        key_thumbprint: &local.key_thumbprint,
        account_id: record.map(|record| record.account_id.as_str()),
        account_url: record.and_then(|record| record.lifecycle.url()),
        local_state: record.map(|record| LocalState::from(&record.lifecycle)),
        status: if local.verified {
            record.and_then(|record| record.last_status.clone())
        } else {
            None
        },
        last_status: record.and_then(|record| record.last_status.as_ref()),
        deactivation: record.map(|record| Deactivation::from(&record.lifecycle)),
        contacts: record.map_or(&[], |record| record.contacts.as_slice()),
        server_contacts: record.and_then(|record| record.server_contacts.as_deref()),
        accepted_terms_url: record.and_then(|record| record.accepted_terms_url.as_ref()),
        auto_accept_terms_updates: record.is_some_and(|record| record.auto_accept_terms_updates),
    }
}

impl<'a> From<&'a AccountReport> for Output<'a> {
    fn from(report: &'a AccountReport) -> Self {
        match report {
            AccountReport::KeyRotated { name, record } => Self::KeyRotated {
                key_algorithm: record.key_algorithm,
                name,
                account_url: record.lifecycle.url(),
                key_thumbprint: &record.key_thumbprint,
                rotated: true,
            },
            AccountReport::Removed { name, directory } => Self::Removed {
                name,
                directory,
                removed_locally: true,
                ca_request_performed: false,
            },
            AccountReport::Local(local) => Self::Local(saved_account(local)),
            AccountReport::Remote {
                action,
                name,
                account,
                auto_accepted_terms,
                reused,
            } => Self::Remote(Remote {
                action: *action,
                identity: Identity::new(name, account, true),
                recovered: account.recovery == aster_acme::account::Recovery::Recovered,
                reused: *reused,
                auto_accepted_terms: *auto_accepted_terms,
            }),
            AccountReport::Deactivated {
                name,
                account,
                verified,
            } => Self::Deactivated(Deactivated {
                identity: Identity::new(name, account, *verified),
                deactivated: true,
            }),
            AccountReport::Switched { name, directory } => Self::Switched {
                default_account: name,
                directory,
            },
            AccountReport::Profiles {
                directory,
                profiles,
            } => Self::Profiles {
                directory,
                profiles,
            },
            AccountReport::Updated(outcome) => Self::Updated(Updated {
                name: &outcome.name,
                contacts: outcome.contacts.as_ref().map(|contacts| ContactsUpdated {
                    // The CA's echoed account response is remote-verified by definition.
                    identity: Identity::new(&outcome.name, &contacts.account, true),
                }),
                profile: outcome.profile.as_ref().map(|profile| ProfileUpdated {
                    previous: &profile.previous,
                    current: &profile.current,
                }),
                terms: outcome.terms.as_ref().map(|terms| TermsUpdated {
                    auto_accept_terms_updates: terms.current,
                    previous_auto_accept_terms_updates: terms.previous,
                    accepted_terms_url: terms.accepted_terms_url.as_ref(),
                    advertised_terms_url: terms.advertised_terms_url.as_ref(),
                    directory_checked: terms.directory_checked,
                    // Enabling reads the directory but never mutates the CA account.
                    ca_account_update_sent: false,
                }),
            }),
            AccountReport::List {
                accounts,
                default,
                verification,
            } => Self::List(List {
                ca_query: AccountListQuery::from_results(verification.as_deref()),
                default_account: default,
                verification: verification.as_deref(),
                accounts: accounts
                    .iter()
                    .map(|account| ListEntry {
                        key_algorithm: account.key_algorithm,
                        key_rotation: account.lifecycle.rotation(),
                        times: account.times,
                        name: &account.name,
                        directory: &account.directory,
                        local_state: LocalState::from(&account.lifecycle),
                        last_status: account.last_status.as_ref(),
                        deactivation: Deactivation::from(&account.lifecycle),
                        usable_locally: account.usable,
                        is_default: account.name == *default,
                    })
                    .collect(),
            }),
        }
    }
}
