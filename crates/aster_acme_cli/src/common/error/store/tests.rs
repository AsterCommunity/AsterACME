//! Each store failure kind gets its own guidance; only operational faults point
//! at the data directory.
use crate::common::error::diagnostic;
use aster_acme::issuance::IssueError;
use aster_acme::storage::account::{AccountKeyStore as _, KeyAccess};
use aster_acme::storage::issuance::{
    CertStoreError, DeploymentStage, StaleState, StoreEntry, StoreFile, StoreLimit,
};
use aster_acme_cli_storage::account::CliAccountStore;
use aster_acme_protocol::url::AcmeUrl;

fn hint(error: CertStoreError) -> String {
    diagnostic(&IssueError::Store(error)).1.unwrap()
}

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

#[test]
fn semantic_store_failures_never_send_the_operator_to_the_data_directory() {
    let cases = [
        (CertStoreError::Stale(StaleState::InUse), "then retry"),
        (CertStoreError::InactiveAccount, "account show --verify"),
        (CertStoreError::CleanupPending, "provider cleanup <PROFILE>"),
        (CertStoreError::Limit(StoreLimit::Generations), "--history"),
        (
            CertStoreError::Limit(StoreLimit::Deployments),
            "cert deploy remove",
        ),
        (
            CertStoreError::NotFound(StoreEntry::Request),
            "--operation <ID>",
        ),
        (
            CertStoreError::NotFound(StoreEntry::Deployment),
            "cert deploy list",
        ),
        (CertStoreError::NotFound(StoreEntry::InUse), "--all"),
        (CertStoreError::NullPublicationTtl, "ttl_seconds"),
        (CertStoreError::RemovalIncomplete, ".removing marker"),
        (
            CertStoreError::InvalidDeployment("x".into()),
            "cert deploy update",
        ),
        (
            CertStoreError::Pkcs12Password { detail: "x".into() },
            "--p12-password-env",
        ),
        (
            CertStoreError::Destination {
                path: "/srv/cert.pem".into(),
                stage: DeploymentStage::Replace,
                detail: "x".into(),
            },
            "deployment destination",
        ),
        (
            CertStoreError::PartialDeployment {
                completed: Vec::new(),
                cause: Box::new(IssueError::Store(CertStoreError::Worker)),
            },
            "no reload command was run",
        ),
        (
            CertStoreError::Unsafe {
                file: StoreFile::Journal,
            },
            "private to this user",
        ),
    ];
    for (error, expected) in cases {
        let rendered = format!("{error:?}");
        let hint = hint(error);
        assert!(hint.contains(expected), "{rendered}: {hint}");
        assert!(!hint.contains("Check --data-dir"), "{rendered}: {hint}");
    }
}

#[test]
fn operational_store_faults_point_at_the_data_directory() {
    for error in [
        CertStoreError::Missing {
            file: StoreFile::Csr,
        },
        CertStoreError::Corrupt {
            file: StoreFile::Journal,
            detail: "x",
        },
        CertStoreError::Io {
            file: StoreFile::View,
            detail: "x",
        },
        CertStoreError::Pkcs12Encoding { detail: "x" },
        CertStoreError::Worker,
    ] {
        assert!(hint(error).starts_with("Check --data-dir"));
    }
}
