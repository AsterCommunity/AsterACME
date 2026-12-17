//! CA responses that break RFC 8555 are typed by the resource they came from.
use crate::issuance::ViolationKind;
use crate::issuance::workflow::tests::*;

async fn violation(f: &mut Fixture) -> (ViolationKind, &'static str) {
    let solver = Solver::default();
    let error = f
        .workflow()
        .run(f.identity(), &mut f.session, &solver, &execution(), None)
        .await
        .err()
        .expect("a nonconforming CA response must fail the run");
    match error {
        IssueError::ProtocolViolation(kind, detail) => (kind, detail),
        other => panic!("expected a protocol violation, got {other:?}"),
    }
}

fn order(f: &Fixture) -> serde_json::Value {
    let url = |suffix: &str| format!("{}{suffix}", f.server.uri());
    serde_json::json!({
        "status":"pending","expires":"2099-01-01T00:00:00Z",
        "identifiers":[{"type":"dns","value":"example.com"}],
        "authorizations":[url("/auth")],"finalize":url("/finalize")
    })
}

#[tokio::test]
async fn a_new_order_answered_with_200_is_an_order_violation() {
    let mut f = Fixture::new().await;
    Mock::given(method("POST"))
        .and(path("/create"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Location", format!("{}/order", f.server.uri()))
                .set_body_json(order(&f)),
        )
        .with_priority(1)
        .mount(&f.server)
        .await;
    assert_eq!(violation(&mut f).await.0, ViolationKind::Order);
}

#[tokio::test]
async fn a_malformed_order_body_is_an_order_violation() {
    let mut f = Fixture::new().await;
    Mock::given(method("POST"))
        .and(path("/create"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("Location", format!("{}/order", f.server.uri()))
                .set_body_json(serde_json::json!({"status":"pending"})),
        )
        .with_priority(1)
        .mount(&f.server)
        .await;
    assert_eq!(violation(&mut f).await.0, ViolationKind::Order);
}

#[tokio::test]
async fn an_authorization_answered_with_202_is_an_authorization_violation() {
    let mut f = Fixture::new().await;
    Mock::given(method("POST"))
        .and(path("/auth"))
        .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({})))
        .with_priority(1)
        .mount(&f.server)
        .await;
    assert_eq!(violation(&mut f).await.0, ViolationKind::Authorization);
}

#[tokio::test]
async fn a_downloaded_chain_that_fails_its_checks_is_a_certificate_violation() {
    let mut f = Fixture::new().await;
    f.issued_chain = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec();
    mount_complete_ca(&f).await;
    let solver = Solver(AtomicUsize::new(0), true);
    let mut context = execution();
    context.context.deadline =
        crate::solver::Deadline::At(Instant::now() + Duration::from_secs(30));
    let error = f
        .workflow()
        .run(f.identity(), &mut f.session, &solver, &context, None)
        .await
        .err()
        .expect("an invalid chain must not be published");
    assert!(
        matches!(
            error,
            IssueError::ProtocolViolation(ViolationKind::Certificate, _)
        ),
        "{error:?}"
    );
}
