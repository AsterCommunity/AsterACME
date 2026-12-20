//! Real journals + unsigned loopback ARI; no foreground issuance or account access.
mod ari;
mod isolation;
mod renew_due;
mod renewal_retry;
use crate::issuance::CliIssueStore;
use crate::issuance::tests::{Fixture, fixture, leaf_for, request};
use crate::issuance::tests::{order_url, promoting};
use crate::issuance::tests::{renewal, run_maintenance};
use aster_acme::issuance::IssueLifecycle;
use aster_acme::storage::account::AccountStore;
use aster_acme::storage::issuance::RenewalPreparation;
use aster_acme::{
    issuance::{CertificateName, IssueError, IssueRecord},
    maintenance::{self, Options, Outcome, Report},
    storage::{issuance::IssueStore, query::IssueQuery},
    transport::{HttpPool, TransportOptions},
};
use aster_acme_core::revocation::RevocationState;
use std::{fs, time::Duration};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path},
};

fn options() -> Options {
    Options {
        transport: TransportOptions {
            allow_loopback_http: true,
            ..TransportOptions::default()
        },
        certificate_timeout: Duration::from_secs(10),
    }
}
async fn cycle(f: &Fixture) -> Report {
    run_maintenance(
        &f.store,
        &HttpPool::default(),
        &options(),
        &CancellationToken::new(),
        None,
    )
    .await
    .unwrap()
}
async fn completed(f: &Fixture, name: &str) -> IssueRecord {
    let mut req = request();
    req.name = CertificateName::new(name).unwrap();
    let session = f.store.create(&req, &f.account).await.unwrap();
    let mut record = session.generation().await.unwrap().record;
    let generation = f.store.slot(&record.name).join(record.generation_name());
    let chain = leaf_for(&generation, &record.identifiers);
    record.lifecycle = promoting();
    session.complete(&record, chain.as_bytes()).await.unwrap()
}
async fn save(f: &Fixture, record: &IssueRecord) {
    f.store
        .observe(&record.name, &record.operation_id)
        .await
        .unwrap()
        .save(record)
        .await
        .unwrap();
}
async fn read(f: &Fixture, record: &IssueRecord) -> IssueRecord {
    f.store
        .observe(&record.name, &record.operation_id)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record
}
fn in_use(record: IssueRecord) -> aster_acme::issuance::Generation {
    aster_acme::issuance::Generation {
        record,
        selection: aster_acme::issuance::Selection::InUse,
        deployments: 0,
    }
}
fn historical(record: IssueRecord) -> aster_acme::issuance::Generation {
    aster_acme::issuance::Generation {
        selection: aster_acme::issuance::Selection::Historical,
        ..in_use(record)
    }
}
async fn directory(f: &Fixture, ari: bool) {
    Mock::given(method("GET")).and(path("/directory")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "newNonce":format!("{}/nonce",f.server.uri()),"newAccount":format!("{}/unused",f.server.uri()),
        "keyChange":format!("{}/key-change",f.server.uri()),
        "renewalInfo":ari.then(||format!("{}/ari",f.server.uri()))
    }))).with_priority(2).mount(&f.server).await;
}
fn response() -> ResponseTemplate {
    let now = OffsetDateTime::now_utc();
    ResponseTemplate::new(200).insert_header("Retry-After", "120").set_body_json(serde_json::json!({"suggestedWindow": {
        "start": (now + time::Duration::days(1)).format(&time::format_description::well_known::Rfc3339).unwrap(),
        "end": (now + time::Duration::days(2)).format(&time::format_description::well_known::Rfc3339).unwrap()
    }}))
}
async fn ari(f: &Fixture, record: &IssueRecord, response: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/ari/{}",
            record
                .renewal
                .as_ref()
                .unwrap()
                .certificate_id
                .as_ref()
                .unwrap()
        )))
        .respond_with(response)
        .mount(&f.server)
        .await;
}
async fn count(f: &Fixture, prefix: &str) -> usize {
    f.server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().starts_with(prefix))
        .count()
}
