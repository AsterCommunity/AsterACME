//! Publication receipts written by v0.1.0-alpha.4 repeat the plan's route; reading checks
//! the copy against the plan and drops it.
use crate::issuance::tests::{fixture, request};
use crate::issuance::{JOURNAL_VERSION, Journal, read_journal, write_journal};
use aster_acme::issuance::IssueError;
use aster_acme::storage::issuance::{CertStoreError, IssueStore as _, StoreFile};
use aster_acme_dns::{PublicationReceipt, RecordOwnership};

// Authorization snapshot as v0.1.0-alpha.4 wrote it, for a CNAME-delegated target.
fn alpha4_authorizations(receipt_name: &str, receipt_chain: &str) -> String {
    format!(
        r#"[{{"url":"https://ca.example/auth/1","resource":{{"identifier":{{"type":"dns","value":"example.com"}},"status":"pending","challenges":[]}},"challenge_url":null,"validation_requirement":{{"method":"dns-01","name":"_acme-challenge.example.com","value":"expected"}},"publication_id":"publication-1","publication_plan":{{"publication_id":"publication-1","challenge_name":"_acme-challenge.example.com.","cname_chain":["_acme-challenge.example.com.","target.example.net."],"name":"target.example.net.","value":"expected","ttl_seconds":120}},"publication_receipt":{{"record_id":"receipt-1","effective_ttl_seconds":120,"ownership":"created","record_name":"{receipt_name}","cname_chain":{receipt_chain}}},"cleanup_pending":true,"acknowledgement":"not_submitted"}}]"#
    )
}

async fn alpha4_journal(
    receipt_name: &str,
    receipt_chain: &str,
) -> (crate::issuance::tests::Fixture, std::path::PathBuf) {
    let f = fixture().await;
    let session = f.store.create(&request(), &f.account).await.unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let path = f
        .temp
        .path()
        .join("certs/example.com")
        .join(record.generation_name())
        .join("operation.toml");
    let text = toml::to_string_pretty(&Journal {
        version: JOURNAL_VERSION,
        operation: &record,
        order_json: None,
        authorizations_json: Some(alpha4_authorizations(receipt_name, receipt_chain)),
    })
    .unwrap();
    std::fs::write(&path, text).unwrap();
    (f, path)
}

const CHAIN: &str = r#"["_acme-challenge.example.com.","target.example.net."]"#;

#[tokio::test]
async fn alpha4_receipt_route_matching_the_plan_is_dropped_and_rewritten_without_it() {
    let (_f, path) = alpha4_journal("target.example.net.", CHAIN).await;
    let record = read_journal(&path).unwrap();
    let expected = PublicationReceipt {
        record_id: "receipt-1".into(),
        effective_ttl_seconds: Some(120),
        ownership: RecordOwnership::Created,
    };
    assert_eq!(
        record.authorizations[0].publication_receipt.as_ref(),
        Some(&expected)
    );
    write_journal(&path, &record).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("record_name"));
    let rewritten = read_journal(&path).unwrap();
    assert_eq!(
        rewritten.authorizations[0].publication_receipt.as_ref(),
        Some(&expected)
    );
}

#[tokio::test]
async fn alpha4_receipt_route_that_differs_from_the_plan_is_refused() {
    for (name, chain) in [
        ("other.example.net.", CHAIN),
        ("target.example.net.", r#"["target.example.net."]"#),
    ] {
        let (f, path) = alpha4_journal(name, chain).await;
        let error = read_journal(&path).unwrap_err();
        assert!(
            matches!(
                &error,
                IssueError::Store(CertStoreError::Corrupt {
                    file: StoreFile::Journal,
                    path: shown,
                    ..
                }) if f.temp.path().join(shown) == path && shown.is_relative()
            ),
            "{error:?}"
        );
    }
}
