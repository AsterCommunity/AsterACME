//! Recovery hints for certificate and account store failures, chosen by the
//! error's type. Storage never names commands or flags; this module does.
use aster_acme::storage::{
    account::{AccountStoreError, AccountStoreErrorKind},
    issuance::{CertStoreError, RemovalMarker, StoreEntry, StoreLimit},
};

const CHECK_STORAGE: &str = "Check --data-dir, managed files and permissions. Retain any .removing marker and remaining files for inspection.";

/// Next step for a certificate store failure. The message already names the
/// path, account or deployment; the hint repeats it where the step acts on it.
pub(super) fn certificate_hint(error: &CertStoreError) -> String {
    match error {
        CertStoreError::Stale { .. } => {
            "Another operation changed this certificate while this one ran. Inspect cert show <CERTIFICATE>, then retry.".into()
        }
        CertStoreError::InactiveAccount { account } => format!(
            "Inspect the account with account show {account} --verify. ACME does not reactivate accounts; issue with an active account instead."
        ),
        CertStoreError::CleanupPending { path } => format!(
            "Run provider cleanup <PROFILE> to remove the external DNS records still owned by {}, then remove it again.",
            path.display()
        ),
        CertStoreError::Limit {
            limit: StoreLimit::Generations,
            ..
        } => "Remove old versions with cert remove <CERTIFICATE> --history, or failed requests with --failed, then retry.".into(),
        CertStoreError::Limit {
            limit: StoreLimit::Deployments,
            ..
        } => "Remove an unused binding with cert deploy remove <CERTIFICATE> --name <DEPLOY_NAME>, then add the new one.".into(),
        CertStoreError::Limit {
            limit: StoreLimit::Scan | StoreLimit::NameAllocation,
            path,
        } => format!(
            "Inspect {} for unexpected entries; managed directories have fixed bounds.",
            path.display()
        ),
        CertStoreError::NotFound {
            entry: StoreEntry::Request(_),
            ..
        } => "Run cert show <CERTIFICATE> to list its saved requests, then pass an exact --operation <ID>.".into(),
        CertStoreError::NotFound {
            entry: StoreEntry::Deployment(_),
            ..
        } => "Run cert deploy list <CERTIFICATE> to see its deployment names.".into(),
        CertStoreError::NotFound {
            entry: StoreEntry::InUse,
            ..
        } => "This certificate has no in_use version. Select an exact request with --operation <ID>, or use --all.".into(),
        CertStoreError::InUseMissing { path, operation } => format!(
            "{} selects generation {operation}, but its directory is gone. Restore that generation directory beside it from a backup of --data-dir; until then the certificate cannot be renewed, deployed or removed.",
            path.display()
        ),
        CertStoreError::Unsafe { path, .. } => format!(
            "Managed files must be regular, single-linked and private to this user (directories 0700, files 0600). Fix ownership and permissions of {}; nothing was replaced.",
            path.display()
        ),
        CertStoreError::NullPublicationTtl { path } => format!(
            "Edit {} and set each null ttl_seconds to an integer TTL in seconds (0 = DNS service default). Releases never write null.",
            path.display()
        ),
        CertStoreError::RemovalIncomplete { path, marker } => match marker {
            RemovalMarker::All => format!(
                "A previous cert remove --all stopped part-way. Rerun the same cert remove <CERTIFICATE> --all command to finish it; {} is retained until then.",
                path.display()
            ),
            RemovalMarker::Other => format!(
                "A previous removal stopped part-way. Inspect {} and the remaining files beside it; delete the .removing marker after checking them, then rerun cert remove.",
                path.display()
            ),
        },
        CertStoreError::InvalidDeployment { deployment, .. } => format!(
            "Correct the deployment with cert deploy update <CERTIFICATE> --name {deployment}, or add it again with cert deploy add. Nothing was published."
        ),
        CertStoreError::NotDeployable { .. } => {
            "Finish the request with cert issue --resume <CERTIFICATE> or issue a new certificate; a revoked certificate cannot be deployed.".into()
        }
        CertStoreError::Pkcs12Password { deployment, .. } => format!(
            "Make the password available to this process (set the variable for the daemon too), or configure one with cert deploy update <CERTIFICATE> --name {deployment} --p12-password-env <ENV_VAR> or --p12-password-file <PATH>."
        ),
        CertStoreError::Destination { path, .. } => format!(
            "Check {}, its parent directory and permissions. The saved certificate is unchanged; rerun cert deploy run after fixing it.",
            path.display()
        ),
        CertStoreError::PartialDeployment { .. } => {
            "Destinations may hold a partial or changed set, so no reload command was run. Fix the cause and rerun cert deploy run to publish the complete set.".into()
        }
        CertStoreError::Missing { .. }
        | CertStoreError::Corrupt { .. }
        | CertStoreError::Io { .. }
        | CertStoreError::Pkcs12Encoding { .. }
        | CertStoreError::Worker { .. } => CHECK_STORAGE.into(),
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
