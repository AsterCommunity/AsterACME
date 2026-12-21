//! A renewal tells the operator when an earlier key change was never completed,
//! in `cert renew` and in the daemon alike.
use crate::commands::cert::renewal::tests::LocalFixture;
use crate::commands::cert::validation::ValidationMethod;
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme::renewal::admission::RenewalRequest;
use aster_acme::storage::issuance::{IssueStore as _, RenewalPreparation};
use aster_acme_core::renewal::RenewalTiming;

/// How the earlier renewal ended.
#[derive(Clone, Copy)]
enum Earlier {
    /// Interrupted, still resumable.
    Interrupted,
    /// The order expired.
    Expired,
    /// The CA answered newOrder with 429 and the deadline has passed.
    Deferred,
}

fn notice(reason: &str) -> String {
    format!(
        "web: key change to ecdsa-p384 was not completed ({reason}); renewing with ecdsa-p256. Run 'cert renew web -k ecdsa-p384' to retry."
    )
}

/// The progress text of one renewal of a due certificate that has the given
/// earlier unfinished renewal.
async fn progress(daemon: bool, earlier: Option<(KeyAlgorithm, Earlier)>) -> String {
    let mut fixture = LocalFixture::create().await;
    let (output, _, stderr) = crate::common::session::tests::session(false);
    fixture.cli.output = output;
    let current = fixture
        .seed_with_validation("web", true, ValidationMethod::Webroot)
        .await;
    if let Some((key_algorithm, end)) = earlier {
        let request = RenewalRequest {
            expected_in_use: current.operation_id.clone(),
            timing: RenewalTiming::Now,
            key_algorithm: Some(key_algorithm),
        };
        let RenewalPreparation::Ready { session, .. } = fixture
            .store
            .renew(&current.name, &request, &fixture.account)
            .await
            .unwrap()
        else {
            panic!("the earlier renewal must start");
        };
        let mut record = session.generation().await.unwrap().record;
        match end {
            Earlier::Interrupted => {}
            Earlier::Expired => {
                record.lifecycle = aster_acme::issuance::IssueLifecycle::Authorizing {
                    order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order/1")
                        .unwrap(),
                };
                record.order = Some(
                    serde_json::from_value(serde_json::json!({
                        "status": "pending",
                        "expires": "2000-01-01T00:00:00Z",
                        "identifiers": [{"type": "dns", "value": "example.com"}],
                        "authorizations": [],
                        "finalize": "https://ca.example/finalize"
                    }))
                    .unwrap(),
                );
            }
            Earlier::Deferred => {
                record.lifecycle = aster_acme::issuance::IssueLifecycle::CreationFailed {
                    failure: aster_acme::issuance::RequestFailure {
                        status: 429,
                        problem: None,
                        retry_at: Some(time::OffsetDateTime::UNIX_EPOCH),
                    },
                };
            }
        }
        session.save(&record).await.unwrap();
    }
    fixture.make_due(&current).await;
    // The CA is unreachable: only the lines printed before any request matter.
    if daemon {
        fixture.daemon_run_once().await;
    } else {
        assert!(fixture.renew_command(&["web"]).await.is_err());
    }
    stderr.text()
}

#[tokio::test]
async fn a_key_change_that_is_not_resumed_is_named_when_the_old_key_type_renews() {
    for (end, reason) in [
        (Earlier::Expired, "order expired"),
        (Earlier::Deferred, "the CA deferred the order"),
    ] {
        for daemon in [false, true] {
            let text = progress(daemon, Some((KeyAlgorithm::EcdsaP384, end))).await;
            assert!(text.contains("Renewing web with ecdsa-p256"), "{text}");
            assert_eq!(text.matches(&notice(reason)).count(), 1, "{text}");
        }
    }
}

#[tokio::test]
async fn no_notice_without_an_abandoned_key_change() {
    for (earlier, algorithm) in [
        (None, "ecdsa-p256"),
        // Still resumable: the renewal continues the key change itself.
        (
            Some((KeyAlgorithm::EcdsaP384, Earlier::Interrupted)),
            "ecdsa-p384",
        ),
        // A failed renewal with the same key type changed nothing.
        (
            Some((KeyAlgorithm::EcdsaP256, Earlier::Expired)),
            "ecdsa-p256",
        ),
    ] {
        let text = progress(false, earlier).await;
        assert!(
            text.contains(&format!("Renewing web with {algorithm}")),
            "{text}"
        );
        assert!(!text.contains("was not completed"), "{text}");
    }
}
