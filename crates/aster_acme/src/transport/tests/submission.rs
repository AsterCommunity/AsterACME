//! The one classification table and the `submit` send boundary.
use crate::crypto::key::SoftwareSigningKey;
use crate::crypto::key_algorithm::KeyAlgorithm;
use crate::transport::tests::{local_options, server};
use crate::transport::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path},
};

fn problem_body(kind: &str) -> serde_json::Value {
    serde_json::json!({"type": format!("urn:ietf:params:acme:error:{kind}"), "detail": "test"})
}

/// Expected class for each (status, problem document present) row.
const TABLE: [(u16, bool, ResponseClass); 22] = [
    (200, false, ResponseClass::Accepted),
    (201, true, ResponseClass::Accepted),
    (204, false, ResponseClass::Accepted),
    (302, false, ResponseClass::Unknown),
    (302, true, ResponseClass::Unknown),
    (400, true, ResponseClass::Rejected),
    (400, false, ResponseClass::Unknown),
    (403, true, ResponseClass::Rejected),
    (403, false, ResponseClass::Unknown),
    (404, true, ResponseClass::Rejected),
    (404, false, ResponseClass::Unknown),
    (408, true, ResponseClass::Deferred),
    (408, false, ResponseClass::Deferred),
    (409, true, ResponseClass::Rejected),
    (409, false, ResponseClass::Unknown),
    (429, true, ResponseClass::Deferred),
    (429, false, ResponseClass::Deferred),
    (499, true, ResponseClass::Rejected),
    (500, true, ResponseClass::Unknown),
    (500, false, ResponseClass::Unknown),
    (503, true, ResponseClass::Unknown),
    (503, false, ResponseClass::Unknown),
];

#[test]
fn one_table_classifies_status_and_problem_presence() {
    let problem: aster_acme_protocol::problem::Problem =
        serde_json::from_value(problem_body("unauthorized")).unwrap();
    for (status, has_problem, expected) in TABLE {
        assert_eq!(
            ResponseClass::of(status, has_problem.then_some(&problem)),
            expected,
            "{status} problem={has_problem}"
        );
    }
}

fn class_of(outcome: &SubmissionOutcome<std::convert::Infallible>) -> Option<ResponseClass> {
    match outcome {
        SubmissionOutcome::Accepted(_) => Some(ResponseClass::Accepted),
        SubmissionOutcome::Rejected(_) => Some(ResponseClass::Rejected),
        SubmissionOutcome::Deferred(_) => Some(ResponseClass::Deferred),
        SubmissionOutcome::Unknown(_) => Some(ResponseClass::Unknown),
        SubmissionOutcome::NotSent(_) => None,
    }
}

#[tokio::test]
async fn live_responses_follow_the_table_after_persisting_intent_once() {
    let key = SoftwareSigningKey::generate(KeyAlgorithm::EcdsaP256).unwrap();
    for (status, has_problem, expected) in TABLE {
        let (server, client) = server(local_options()).await;
        let mut response = ResponseTemplate::new(status).insert_header("Replay-Nonce", "next");
        if has_problem {
            response = response.set_body_json(problem_body("unauthorized"));
        }
        Mock::given(method("POST"))
            .and(path("/account"))
            .respond_with(response)
            .mount(&server)
            .await;
        let intents = AtomicUsize::new(0);
        let outcome = client
            .submit(&client.directory.new_account, &key, None, b"{}", || {
                intents.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Ok::<(), std::convert::Infallible>(()))
            })
            .await;
        assert_eq!(
            class_of(&outcome),
            Some(expected),
            "{status} problem={has_problem}"
        );
        assert_eq!(intents.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn failures_before_sending_are_not_sent_and_say_whether_intent_ran() {
    let key = SoftwareSigningKey::generate(KeyAlgorithm::EcdsaP256).unwrap();
    // A nonce failure happens before the intent hook.
    let (mock, client) = server(local_options()).await;
    Mock::given(method("HEAD"))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(500))
        .with_priority(1)
        .mount(&mock)
        .await;
    let intents = AtomicUsize::new(0);
    let outcome = client
        .submit(&client.directory.new_account, &key, None, b"{}", || {
            intents.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok::<(), &str>(()))
        })
        .await;
    assert!(matches!(
        outcome,
        SubmissionOutcome::NotSent(NotSent::Preparation(_))
    ));
    assert_eq!(intents.load(Ordering::SeqCst), 0);
    // A failed intent hook keeps its own error type and sends nothing.
    let (server, client) = server(local_options()).await;
    let outcome = client
        .submit(&client.directory.new_account, &key, None, b"{}", || {
            std::future::ready(Err::<(), _>("intent write failed"))
        })
        .await;
    assert!(matches!(
        outcome,
        SubmissionOutcome::NotSent(NotSent::Intent("intent write failed"))
    ));
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| request.method != "POST")
    );
}

#[tokio::test]
async fn a_connection_lost_after_sending_is_unknown() {
    let key = SoftwareSigningKey::generate(KeyAlgorithm::EcdsaP256).unwrap();
    let (server, client) = server(TransportOptions {
        request_timeout: Duration::from_millis(100),
        ..local_options()
    })
    .await;
    Mock::given(method("POST"))
        .and(path("/account"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(2)))
        .mount(&server)
        .await;
    let outcome = client
        .submit(&client.directory.new_account, &key, None, b"{}", || {
            std::future::ready(Ok::<(), std::convert::Infallible>(()))
        })
        .await;
    assert!(matches!(
        outcome,
        SubmissionOutcome::Unknown(TransportError::Network(_))
    ));
}

#[test]
fn saved_failures_reuse_the_live_table() {
    let problem: aster_acme_protocol::problem::Problem =
        serde_json::from_value(problem_body("unauthorized")).unwrap();
    for (status, has_problem, expected) in TABLE {
        let failure = crate::issuance::RequestFailure {
            status,
            problem: has_problem.then(|| problem.clone()),
            retry_at: None,
        };
        assert_eq!(
            failure.outcome(),
            expected,
            "{status} problem={has_problem}"
        );
    }
}
