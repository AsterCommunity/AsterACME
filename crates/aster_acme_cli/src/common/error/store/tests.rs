//! Every store failure names where it happened and gets its own next step; only
//! operational faults point at the data directory.
use crate::common::error::diagnostic;
use aster_acme::issuance::IssueError;
use aster_acme::storage::account::{AccountKeyStore as _, KeyAccess};
use aster_acme::storage::issuance::{
    CertStoreError, DeploymentStage, StaleState, StoreEntry, StoreFile, StoreLimit,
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

/// One row per variant: the failure, the location its message must name, and
/// the next step its hint must give.
type Row = (CertStoreError, &'static str, &'static str);

fn rows() -> Vec<Row> {
    let mut rows = selection_rows("/data/certs/web");
    rows.extend(file_rows("/data/certs/web"));
    rows.extend(deployment_rows("/data/certs/web"));
    rows
}

/// Selection, account and bound failures.
fn selection_rows(slot: &'static str) -> Vec<Row> {
    vec![
        (
            CertStoreError::Stale {
                state: StaleState::InUse,
                path: format!("{slot}/cert.toml").into(),
            },
            "/data/certs/web/cert.toml",
            "then retry",
        ),
        (
            CertStoreError::InactiveAccount {
                account: "ops".into(),
            },
            "'ops'",
            "account show ops --verify",
        ),
        (
            CertStoreError::CleanupPending {
                path: format!("{slot}/20261217T000000Z-abcdefgh").into(),
            },
            "/data/certs/web/20261217T000000Z-abcdefgh",
            "provider cleanup <PROFILE>",
        ),
        (
            CertStoreError::Limit {
                limit: StoreLimit::Generations,
                path: slot.into(),
            },
            slot,
            "--history",
        ),
        (
            CertStoreError::Limit {
                limit: StoreLimit::Deployments,
                path: format!("{slot}/cert.toml").into(),
            },
            "/data/certs/web/cert.toml",
            "cert deploy remove",
        ),
        (
            CertStoreError::Limit {
                limit: StoreLimit::Scan,
                path: "/data/certs".into(),
            },
            "/data/certs",
            "Inspect /data/certs for unexpected entries",
        ),
        (
            CertStoreError::Limit {
                limit: StoreLimit::NameAllocation,
                path: format!("{slot}/cert.toml").into(),
            },
            "/data/certs/web/cert.toml",
            "fixed bounds",
        ),
        (
            CertStoreError::NotFound {
                entry: StoreEntry::Request("op-1".into()),
                path: slot.into(),
            },
            "'op-1' not found in /data/certs/web",
            "--operation <ID>",
        ),
        (
            CertStoreError::NotFound {
                entry: StoreEntry::Deployment("nginx".into()),
                path: format!("{slot}/cert.toml").into(),
            },
            "'nginx' not found",
            "cert deploy list",
        ),
        (
            CertStoreError::NotFound {
                entry: StoreEntry::InUse,
                path: format!("{slot}/cert.toml").into(),
            },
            "/data/certs/web/cert.toml",
            "--all",
        ),
    ]
}

/// Managed file failures.
fn file_rows(slot: &'static str) -> Vec<Row> {
    vec![
        (
            CertStoreError::Missing {
                file: StoreFile::Csr,
                path: format!("{slot}/g/request.der").into(),
            },
            "/data/certs/web/g/request.der",
            "Check --data-dir",
        ),
        (
            CertStoreError::Unsafe {
                file: StoreFile::Journal,
                path: format!("{slot}/g/operation.toml").into(),
            },
            "/data/certs/web/g/operation.toml",
            "Fix ownership and permissions of /data/certs/web/g/operation.toml",
        ),
        (
            CertStoreError::Corrupt {
                file: StoreFile::Journal,
                path: format!("{slot}/g/operation.toml").into(),
                detail: "cannot be parsed",
            },
            "/data/certs/web/g/operation.toml",
            "Check --data-dir",
        ),
        (
            CertStoreError::NullPublicationTtl {
                path: format!("{slot}/g/operation.toml").into(),
            },
            "/data/certs/web/g/operation.toml",
            "Edit /data/certs/web/g/operation.toml and set each null ttl_seconds",
        ),
        (
            CertStoreError::RemovalIncomplete {
                path: format!("{slot}/.removing").into(),
            },
            "/data/certs/web/.removing",
            "delete the .removing marker after checking them, then rerun cert remove",
        ),
        (
            CertStoreError::Io {
                file: StoreFile::View,
                path: format!("{slot}/in_use").into(),
                detail: "cannot publish the link",
            },
            "/data/certs/web/in_use",
            "Check --data-dir",
        ),
    ]
}

/// Deployment and storage task failures.
fn deployment_rows(slot: &'static str) -> Vec<Row> {
    vec![
        (
            CertStoreError::InvalidDeployment {
                deployment: "nginx".into(),
                detail: "reload command must contain a program and bounded arguments".into(),
            },
            "'nginx'",
            "cert deploy update <CERTIFICATE> --name nginx",
        ),
        (
            CertStoreError::NotDeployable { path: slot.into() },
            "/data/certs/web",
            "cert issue --resume <CERTIFICATE>",
        ),
        (
            CertStoreError::Pkcs12Password {
                deployment: "nginx".into(),
                detail: "PKCS#12 password file is missing or unreadable".into(),
            },
            "'nginx'",
            "--name nginx --p12-password-env",
        ),
        (
            CertStoreError::Pkcs12Encoding {
                deployment: "nginx".into(),
                detail: "cannot obtain randomness for PKCS#12 bundle",
            },
            "'nginx'",
            "Check --data-dir",
        ),
        (
            CertStoreError::Destination {
                path: "/srv/tls/cert.pem".into(),
                stage: DeploymentStage::Replace,
                detail: "permission denied".into(),
            },
            "/srv/tls/cert.pem",
            "Check /srv/tls/cert.pem, its parent directory",
        ),
        (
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
        ),
        (
            CertStoreError::Worker { path: slot.into() },
            "/data/certs/web",
            "Check --data-dir",
        ),
    ]
}

/// Exhaustive: a new variant does not compile until it gets a name here, and
/// the table test then requires a row for it.
fn variant(error: &CertStoreError) -> &'static str {
    match error {
        CertStoreError::Stale { .. } => "Stale",
        CertStoreError::InactiveAccount { .. } => "InactiveAccount",
        CertStoreError::CleanupPending { .. } => "CleanupPending",
        CertStoreError::Limit { .. } => "Limit",
        CertStoreError::NotFound { .. } => "NotFound",
        CertStoreError::Missing { .. } => "Missing",
        CertStoreError::Unsafe { .. } => "Unsafe",
        CertStoreError::Corrupt { .. } => "Corrupt",
        CertStoreError::NullPublicationTtl { .. } => "NullPublicationTtl",
        CertStoreError::RemovalIncomplete { .. } => "RemovalIncomplete",
        CertStoreError::Io { .. } => "Io",
        CertStoreError::InvalidDeployment { .. } => "InvalidDeployment",
        CertStoreError::NotDeployable { .. } => "NotDeployable",
        CertStoreError::Pkcs12Password { .. } => "Pkcs12Password",
        CertStoreError::Pkcs12Encoding { .. } => "Pkcs12Encoding",
        CertStoreError::Destination { .. } => "Destination",
        CertStoreError::PartialDeployment { .. } => "PartialDeployment",
        CertStoreError::Worker { .. } => "Worker",
    }
}

#[test]
fn every_store_failure_names_its_location_and_the_next_step() {
    let rows = rows();
    let covered: std::collections::HashSet<_> =
        rows.iter().map(|(error, _, _)| variant(error)).collect();
    assert_eq!(covered.len(), 18, "{covered:?}");
    for (error, location, step) in rows {
        let (message, hint) = diagnostic(&IssueError::Store(error));
        let hint = hint.unwrap();
        assert!(message.contains(location), "{message}");
        assert!(hint.contains(step), "{message}: {hint}");
        let operational = step == "Check --data-dir";
        assert_eq!(hint.starts_with("Check --data-dir"), operational, "{hint}");
    }
}
