//! Recovery hints for certificate and account store failures, chosen by the
//! error's type. Storage never names commands or flags; this module does.
use aster_acme::storage::{
    account::{AccountStoreError, AccountStoreErrorKind},
    issuance::{CertStoreError, StoreEntry, StoreLimit},
};

const CHECK_STORAGE: &str = "Check --data-dir, managed files and permissions. Retain any .removing marker and remaining files for inspection.";

pub(super) fn certificate_hint(error: &CertStoreError) -> &'static str {
    match error {
        CertStoreError::Stale(_) => {
            "Another operation changed this certificate while this one ran; nothing was replaced. Inspect cert show <CERTIFICATE>, then retry."
        }
        CertStoreError::InactiveAccount => {
            "Inspect the account with account show --verify. ACME does not reactivate accounts; issue with an active account instead."
        }
        CertStoreError::CleanupPending => {
            "Run provider cleanup <PROFILE> to remove the request's external DNS records, then remove it again."
        }
        CertStoreError::Limit(StoreLimit::Generations) => {
            "Remove old versions with cert remove <CERTIFICATE> --history, or failed requests with --failed, then retry."
        }
        CertStoreError::Limit(StoreLimit::Deployments) => {
            "Remove an unused binding with cert deploy remove <CERTIFICATE> --name <DEPLOY_NAME>, then add the new one."
        }
        CertStoreError::Limit(StoreLimit::Scan | StoreLimit::NameAllocation) => {
            "Inspect --data-dir for unexpected entries; managed directories have fixed bounds."
        }
        CertStoreError::NotFound(StoreEntry::Request) => {
            "Run cert show <CERTIFICATE> to list its saved requests, then pass an exact --operation <ID>."
        }
        CertStoreError::NotFound(StoreEntry::Deployment) => {
            "Run cert deploy list <CERTIFICATE> to see its deployment names."
        }
        CertStoreError::NotFound(StoreEntry::InUse) => {
            "This certificate has no in_use version. Select an exact request with --operation <ID>, or use --all."
        }
        CertStoreError::Unsafe { .. } => {
            "Managed files must be regular, single-linked and private to this user (directories 0700, files 0600). Fix ownership and permissions under --data-dir; nothing was replaced."
        }
        CertStoreError::NullPublicationTtl => {
            "Edit certs/<CERTIFICATE>/<generation>/operation.toml and set each null ttl_seconds to an integer TTL in seconds (0 = DNS service default). Releases never write null."
        }
        CertStoreError::RemovalIncomplete => {
            "Inspect the .removing marker and remaining files under certs/<CERTIFICATE> in --data-dir, then rerun cert remove to finish."
        }
        CertStoreError::InvalidDeployment(_) => {
            "Correct the deployment with cert deploy update <CERTIFICATE> --name <DEPLOY_NAME>, or add it again with cert deploy add. Nothing was published."
        }
        CertStoreError::Pkcs12Password { .. } => {
            "Make the password available to this process (set the variable for the daemon too), or configure one with cert deploy update --p12-password-env <ENV_VAR> or --p12-password-file <PATH>."
        }
        CertStoreError::Destination { .. } => {
            "Check the deployment destination, its parent directory and permissions. The saved certificate is unchanged; rerun cert deploy run after fixing it."
        }
        CertStoreError::PartialDeployment { .. } => {
            "Destinations may hold a partial or changed set, so no reload command was run. Fix the cause and rerun cert deploy run to publish the complete set."
        }
        CertStoreError::Missing { .. }
        | CertStoreError::Corrupt { .. }
        | CertStoreError::Io { .. }
        | CertStoreError::Pkcs12Encoding { .. }
        | CertStoreError::Worker => CHECK_STORAGE,
    }
}

pub(super) fn account(error: &AccountStoreError) -> (String, Option<String>) {
    match error.kind {
        AccountStoreErrorKind::KeyMissing => (
            "No local key exists for the selected account and CA.".into(),
            Some("Check --name / --ca-directory / --data-dir, or create an account with account register --accept-terms.".into()),
        ),
        AccountStoreErrorKind::LockUnavailable => (
            "Another operation holds this account's lock.".into(),
            Some("Let the running operation finish, then retry.".into()),
        ),
        AccountStoreErrorKind::Other => (
            format!("Could not access account storage: {}", error.message),
            Some("Check the data directory and permissions; do not delete or replace the saved account key.".into()),
        ),
    }
}

#[cfg(test)]
mod tests;
