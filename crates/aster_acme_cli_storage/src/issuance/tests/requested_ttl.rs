//! Plan TTLs saved by released versions read by type definition, without conversion.
use crate::issuance::tests::{fixture, request};
use crate::issuance::{JOURNAL_VERSION, Journal, read_journal, write_journal};
use aster_acme::storage::issuance::IssueStore as _;
use aster_acme_dns::RequestedTtl;

// Authorization snapshot exactly as v0.1.0-alpha.2 through alpha.4 wrote it.
fn released_authorizations(ttl: &str) -> String {
    format!(
        r#"[{{"url":"https://ca.example/auth/1","resource":{{"identifier":{{"type":"dns","value":"example.com"}},"status":"pending","challenges":[]}},"challenge_url":null,"validation_requirement":{{"method":"dns-01","name":"_acme-challenge.example.com","value":"expected"}},"publication_id":"publication-1","publication_plan":{{"publication_id":"publication-1","challenge_name":"_acme-challenge.example.com.","cname_chain":["_acme-challenge.example.com."],"name":"_acme-challenge.example.com.","value":"expected","ttl_seconds":{ttl}}},"publication_receipt":{{"record_id":"receipt-1","ownership":"created","record_name":"_acme-challenge.example.com.","cname_chain":["_acme-challenge.example.com."]}},"cleanup_pending":true,"acknowledgement":"not_submitted"}}]"#
    )
}

async fn released_journal(ttl: &str) -> (crate::issuance::tests::Fixture, std::path::PathBuf) {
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
        authorizations_json: Some(released_authorizations(ttl)),
    })
    .unwrap();
    std::fs::write(&path, text).unwrap();
    (f, path)
}

#[tokio::test]
async fn released_plan_ttls_read_as_service_default_or_seconds_and_keep_their_integer() {
    for (saved, expected) in [
        ("0", RequestedTtl::ServiceDefault),
        ("120", RequestedTtl::from(120)),
    ] {
        let (_f, path) = released_journal(saved).await;
        let record = read_journal(&path).unwrap();
        let plan = record.authorizations[0].publication_plan.as_ref().unwrap();
        assert_eq!(plan.ttl_seconds, expected);
        write_journal(&path, &record).unwrap();
        let rewritten = read_journal(&path).unwrap();
        let plan = rewritten.authorizations[0]
            .publication_plan
            .as_ref()
            .unwrap();
        assert_eq!(
            serde_json::to_value(plan).unwrap()["ttl_seconds"],
            serde_json::Value::from(saved.parse::<u32>().unwrap())
        );
    }
}

#[tokio::test]
async fn null_plan_ttl_is_rejected_with_the_journal_field_named() {
    let (f, path) = released_journal("null").await;
    let error = read_journal(&path).unwrap_err();
    assert!(
        matches!(
            &error,
            aster_acme::issuance::IssueError::Store(
                aster_acme::storage::issuance::CertStoreError::NullPublicationTtl { path: saved }
            ) if *saved == crate::issuance::tests::shown(&f, &path)
        ),
        "{error:?}"
    );
    assert!(
        error
            .to_string()
            .contains("authorizations_json[].publication_plan.ttl_seconds is null")
    );
}
