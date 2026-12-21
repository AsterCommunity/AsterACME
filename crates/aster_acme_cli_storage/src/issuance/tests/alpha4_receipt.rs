//! Publication receipts written by v0.1.0-alpha.4 repeat the plan's route; reading checks
//! the copy against the plan and drops it.
use crate::issuance::tests::alpha4_snapshot;
use crate::issuance::{read_journal, write_journal};
use aster_acme::issuance::IssueError;
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use aster_acme_dns::{PublicationReceipt, RecordOwnership};

// Authorization snapshot as v0.1.0-alpha.4 wrote it, for a CNAME-delegated target.
fn alpha4_authorizations(receipt_name: &str, receipt_chain: &str) -> String {
    format!(
        r#"[{{"url":"https://ca.example/auth/1","resource":{{"identifier":{{"type":"dns","value":"example.com"}},"status":"pending","challenges":[]}},"challenge_url":null,"validation_requirement":{{"method":"dns-01","name":"_acme-challenge.example.com","value":"expected"}},"publication_id":"publication-1","publication_plan":{{"publication_id":"publication-1","challenge_name":"_acme-challenge.example.com.","cname_chain":["_acme-challenge.example.com.","target.example.net."],"name":"target.example.net.","value":"expected","ttl_seconds":120}},"publication_receipt":{{"record_id":"receipt-1","effective_ttl_seconds":120,"ownership":"created","record_name":"{receipt_name}","cname_chain":{receipt_chain}}},"cleanup_pending":true,"acknowledgement":"not_submitted"}}]"#
    )
}

const CHAIN: &str = r#"["_acme-challenge.example.com.","target.example.net."]"#;

#[test]
fn alpha4_receipt_route_matching_the_plan_is_dropped_and_rewritten_without_it() {
    let (_f, path) = alpha4_snapshot(&alpha4_authorizations("target.example.net.", CHAIN));
    let record = read_journal(&path).unwrap();
    let expected = PublicationReceipt {
        record_id: "receipt-1".into(),
        effective_ttl_seconds: Some(120),
        ownership: RecordOwnership::Created,
    };
    assert_eq!(
        record.authorizations[0].publication.receipt(),
        Some(&expected)
    );
    write_journal(&path, &record).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("record_name"));
    let rewritten = read_journal(&path).unwrap();
    assert_eq!(
        rewritten.authorizations[0].publication.receipt(),
        Some(&expected)
    );
}

#[test]
fn alpha4_receipt_route_that_differs_from_the_plan_is_refused() {
    for (name, chain) in [
        ("other.example.net.", CHAIN),
        ("target.example.net.", r#"["target.example.net."]"#),
    ] {
        let (f, path) = alpha4_snapshot(&alpha4_authorizations(name, chain));
        let error = read_journal(&path).unwrap_err();
        assert!(
            matches!(
                &error,
                IssueError::Store(CertStoreError::Corrupt {
                    file: StoreFile::Journal,
                    path: shown,
                    ..
                }) if f.path().join(shown) == path && shown.is_relative()
            ),
            "{error:?}"
        );
    }
}
