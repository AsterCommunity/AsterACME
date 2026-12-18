//! Every store failure names where it happened and gets its own next step; only
//! operational faults point at the data directory.
use crate::common::error::diagnostic;
use aster_acme::issuance::IssueError;
use aster_acme::storage::account::{AccountKeyStore as _, KeyAccess};
use aster_acme::storage::issuance::{
    CertStoreError, DeploymentStage, RemovalMarker, StaleState, StoreEntry, StoreFile, StoreLimit,
};
use aster_acme_cli_storage::account::CliAccountStore;
use aster_acme_protocol::url::AcmeUrl;

#[tokio::test]
async fn a_missing_account_key_from_the_file_store_gets_the_register_hint() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "default").unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let error = store
        .signer(&directory, "default", KeyAccess::Existing)
        .await
        .err()
        .unwrap();
    let (message, hint) = diagnostic(&IssueError::from(error));
    assert_eq!(
        message,
        "No local key exists for the selected account and CA."
    );
    assert!(hint.unwrap().contains("account register --accept-terms"));
}

/// One row per variant: the pattern it covers, a failure, the location its
/// message must name, and the next step its hint must give. The macro builds
/// an exhaustive `match` from the patterns, so a new variant does not compile
/// until it has a row here, and each sample must match its own row.
macro_rules! store_rows {
    ($($pattern:pat => ($sample:expr, $location:expr, $step:expr $(,)?);)*) => {
        fn expected(error: &CertStoreError) -> (&'static str, &'static str) {
            match error {
                $($pattern => ($location, $step),)*
            }
        }

        fn samples() -> Vec<CertStoreError> {
            let samples = vec![$($sample),*];
            let mut rows = samples.iter();
            $(assert!(
                matches!(rows.next(), Some($pattern)),
                "a row's sample must match its own pattern: {}",
                stringify!($pattern)
            );)*
            samples
        }
    };
}

store_rows! {
    CertStoreError::Stale { .. } => (
        CertStoreError::Stale {
            state: StaleState::InUse,
            path: "certs/web/cert.toml".into(),
        },
        "certs/web/cert.toml",
        "then retry",
    );
    CertStoreError::InactiveAccount { .. } => (
        CertStoreError::InactiveAccount {
            account: "ops".into(),
        },
        "'ops'",
        "account show ops --verify",
    );
    CertStoreError::CleanupPending { .. } => (
        CertStoreError::CleanupPending {
            path: "certs/web/20261217T000000Z-abcdefgh".into(),
        },
        "certs/web/20261217T000000Z-abcdefgh",
        "provider cleanup <PROFILE>",
    );
    CertStoreError::Limit { limit: StoreLimit::Generations, .. } => (
        CertStoreError::Limit {
            limit: StoreLimit::Generations,
            path: "certs/web".into(),
        },
        "certs/web",
        "--history",
    );
    CertStoreError::Limit { limit: StoreLimit::Deployments, .. } => (
        CertStoreError::Limit {
            limit: StoreLimit::Deployments,
            path: "certs/web/cert.toml".into(),
        },
        "certs/web/cert.toml",
        "cert deploy remove",
    );
    CertStoreError::Limit { limit: StoreLimit::Scan, .. } => (
        CertStoreError::Limit {
            limit: StoreLimit::Scan,
            path: "certs".into(),
        },
        "certs",
        "Inspect certs for unexpected entries",
    );
    CertStoreError::Limit { limit: StoreLimit::NameAllocation, .. } => (
        CertStoreError::Limit {
            limit: StoreLimit::NameAllocation,
            path: "certs/web/cert.toml".into(),
        },
        "certs/web/cert.toml",
        "fixed bounds",
    );
    CertStoreError::NotFound { entry: StoreEntry::Request(_), .. } => (
        CertStoreError::NotFound {
            entry: StoreEntry::Request("op-1".into()),
            path: "certs/web".into(),
        },
        "'op-1' not found in certs/web",
        "--operation <ID>",
    );
    CertStoreError::NotFound { entry: StoreEntry::Deployment(_), .. } => (
        CertStoreError::NotFound {
            entry: StoreEntry::Deployment("nginx".into()),
            path: "certs/web/cert.toml".into(),
        },
        "'nginx' not found",
        "cert deploy list",
    );
    CertStoreError::NotFound { entry: StoreEntry::InUse, .. } => (
        CertStoreError::NotFound {
            entry: StoreEntry::InUse,
            path: "certs/web/cert.toml".into(),
        },
        "certs/web/cert.toml",
        "--all",
    );
    CertStoreError::Missing { .. } => (
        CertStoreError::Missing {
            file: StoreFile::Csr,
            path: "certs/web/g/request.der".into(),
        },
        "certs/web/g/request.der",
        "Check --data-dir",
    );
    CertStoreError::InUseMissing { .. } => (
        CertStoreError::InUseMissing {
            path: "certs/web/cert.toml".into(),
            operation: "op-1".into(),
        },
        "certs/web/cert.toml selects generation op-1, which is missing",
        "Restore that generation directory",
    );
    CertStoreError::Unsafe { .. } => (
        CertStoreError::Unsafe {
            file: StoreFile::Journal,
            path: "certs/web/g/operation.toml".into(),
        },
        "certs/web/g/operation.toml",
        "Fix ownership and permissions of certs/web/g/operation.toml",
    );
    CertStoreError::Corrupt { .. } => (
        CertStoreError::Corrupt {
            file: StoreFile::Journal,
            path: "certs/web/g/operation.toml".into(),
            detail: "cannot be parsed",
        },
        "certs/web/g/operation.toml",
        "Check --data-dir",
    );
    CertStoreError::NullPublicationTtl { .. } => (
        CertStoreError::NullPublicationTtl {
            path: "certs/web/g/operation.toml".into(),
        },
        "certs/web/g/operation.toml",
        "Edit certs/web/g/operation.toml and set each null ttl_seconds",
    );
    CertStoreError::RemovalIncomplete { .. } => (
        CertStoreError::RemovalIncomplete {
            path: "certs/web/.removing".into(),
            marker: aster_acme::storage::issuance::RemovalMarker::Other,
        },
        "certs/web/.removing",
        "delete the .removing marker after checking them, then rerun cert remove",
    );
    CertStoreError::Io { .. } => (
        CertStoreError::Io {
            file: StoreFile::View,
            path: "certs/web/in_use".into(),
            detail: "cannot publish the link",
        },
        "certs/web/in_use",
        "Check --data-dir",
    );
    CertStoreError::InvalidDeployment { .. } => (
        CertStoreError::InvalidDeployment {
            deployment: "nginx".into(),
            detail: "reload command must contain a program and bounded arguments".into(),
        },
        "'nginx'",
        "cert deploy update <CERTIFICATE> --name nginx",
    );
    CertStoreError::NotDeployable { .. } => (
        CertStoreError::NotDeployable { path: "certs/web".into() },
        "certs/web",
        "cert issue --resume <CERTIFICATE>",
    );
    CertStoreError::Pkcs12Password { .. } => (
        CertStoreError::Pkcs12Password {
            deployment: "nginx".into(),
            detail: "PKCS#12 password file is missing or unreadable".into(),
        },
        "'nginx'",
        "--name nginx --p12-password-env",
    );
    CertStoreError::Pkcs12Encoding { .. } => (
        CertStoreError::Pkcs12Encoding {
            deployment: "nginx".into(),
            detail: "cannot obtain randomness for PKCS#12 bundle",
        },
        "'nginx'",
        "Check --data-dir",
    );
    CertStoreError::Destination { .. } => (
        CertStoreError::Destination {
            path: "/srv/tls/cert.pem".into(),
            stage: DeploymentStage::Replace,
            detail: "permission denied".into(),
        },
        "/srv/tls/cert.pem",
        "Check /srv/tls/cert.pem, its parent directory",
    );
    CertStoreError::PartialDeployment { .. } => (
        CertStoreError::PartialDeployment {
            completed: vec!["/srv/tls/cert.pem".into()],
            cause: Box::new(CertStoreError::Destination {
                path: "/srv/tls/key.pem".into(),
                stage: DeploymentStage::Replace,
                detail: "permission denied".into(),
            }),
        },
        "/srv/tls/key.pem",
        "no reload command was run",
    );
    CertStoreError::Worker { .. } => (
        CertStoreError::Worker { path: "certs/web".into() },
        "certs/web",
        "Check --data-dir",
    );
}

#[test]
fn every_store_failure_names_its_location_and_the_next_step() {
    for error in samples() {
        let (location, step) = expected(&error);
        let (message, hint) = diagnostic(&IssueError::Store(error));
        let hint = hint.unwrap();
        assert!(message.contains(location), "{message}");
        assert!(hint.contains(step), "{message}: {hint}");
        let operational = step == "Check --data-dir";
        assert_eq!(hint.starts_with("Check --data-dir"), operational, "{hint}");
    }
}

#[test]
fn unfinished_all_removal_hint_reruns_the_same_command() {
    let error = CertStoreError::RemovalIncomplete {
        path: "certs/web/.removing".into(),
        marker: RemovalMarker::All,
    };
    let (message, hint) = diagnostic(&IssueError::Store(error));
    assert!(message.contains("certs/web/.removing"), "{message}");
    let hint = hint.unwrap();
    assert!(
        hint.contains("Rerun the same cert remove <CERTIFICATE> --all"),
        "{hint}"
    );
    assert!(hint.contains("certs/web/.removing"), "{hint}");
}
