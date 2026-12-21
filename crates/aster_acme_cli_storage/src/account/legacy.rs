//! Read-only conversion of the alpha.4 account table. Never write this shape.

use crate::account::{AccountRecord, AccountStoreError, AcmeUrl, corrupt_account};
use aster_acme_core::account::{AccountLifecycle, KeyRotation};
use serde::Deserialize;

#[derive(Deserialize)]
struct V1Account {
    state: String,
    account_url: Option<AcmeUrl>,
    deactivation: String,
    key_rotation: Option<KeyRotation>,
    #[serde(flatten)]
    rest: toml::Table,
}

// TODO(v0.1.0-beta.1): remove the alpha.4 reader and its comparison fixtures.
pub(super) fn account_v1(table: toml::Table) -> Result<AccountRecord, AccountStoreError> {
    let V1Account {
        state,
        account_url,
        deactivation,
        key_rotation,
        mut rest,
    } = table.try_into().map_err(|_| corrupt_account())?;
    let lifecycle = match (
        state.as_str(),
        account_url,
        key_rotation,
        deactivation.as_str(),
    ) {
        ("registration_pending", _, _, "not_requested" | "pending" | "confirmed") => {
            AccountLifecycle::RegistrationPending
        }
        // An outstanding proposal takes precedence even if the file also claims deactivation.
        ("registered", Some(url), Some(rotation), "not_requested" | "pending" | "confirmed") => {
            AccountLifecycle::Rotating { url, rotation }
        }
        ("registered", Some(url), None, "pending") => AccountLifecycle::Deactivating { url },
        ("registered", Some(url), None, "confirmed") => AccountLifecycle::Deactivated { url },
        ("registered", Some(url), None, "not_requested") => AccountLifecycle::Active { url },
        _ => return Err(corrupt_account()),
    };
    let value = toml::Value::try_from(lifecycle).map_err(|_| corrupt_account())?;
    if rest.insert("lifecycle".into(), value).is_some() {
        return Err(corrupt_account());
    }
    rest.try_into().map_err(|_| corrupt_account())
}
