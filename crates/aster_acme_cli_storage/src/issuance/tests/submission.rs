//! newOrder, challenge acknowledgement and finalize leave no submission marker
//! when their request could not be prepared.
use crate::issuance::tests::*;
use aster_acme::crypto::{CryptoError, JwsSigner, jwk::Jwk};
use aster_acme::issuance::IssueRecord;
use aster_acme_core::workflow::SubmissionState;
use std::sync::{Arc, atomic::AtomicBool};

/// Which mutation the signer refuses once, recognized by its payload.
#[derive(Clone, Copy, Debug)]
enum Step {
    NewOrder,
    Acknowledge,
    Finalize,
}

struct FailOnce {
    inner: Arc<dyn JwsSigner>,
    step: Step,
    armed: AtomicBool,
}

impl JwsSigner for FailOnce {
    fn algorithm(&self) -> KeyAlgorithm {
        self.inner.algorithm()
    }
    fn jwk(&self) -> Result<Jwk, CryptoError> {
        self.inner.jwk()
    }
    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let encoded = input.split(|byte| *byte == b'.').nth(1).unwrap_or_default();
        let payload = URL_SAFE_NO_PAD.decode(encoded).unwrap_or_default();
        let text = String::from_utf8_lossy(&payload);
        let matches = match self.step {
            Step::NewOrder => text.contains("\"identifiers\""),
            Step::Acknowledge => text == "{}",
            Step::Finalize => text.contains("\"csr\""),
        };
        if matches && self.armed.swap(false, Ordering::SeqCst) {
            return Err(CryptoError::Signing);
        }
        self.inner.sign(input)
    }
}

async fn service(fixture: &Fixture, step: Step) -> Issuance {
    let directory = AcmeUrl::new(&format!("{}/directory", fixture.server.uri())).unwrap();
    let client = aster_acme::transport::HttpPool::default()
        .discover(
            directory.clone(),
            TransportOptions {
                allow_loopback_http: true,
                ..TransportOptions::default()
            },
        )
        .await
        .unwrap();
    let accounts = crate::account::CliAccountStore::open(fixture.temp.path(), "default").unwrap();
    let signer = accounts
        .signer(&directory, "default", KeyAccess::Existing)
        .await
        .unwrap();
    Issuance::new(
        Arc::new(client),
        IssueIdentity {
            account: fixture.account.clone(),
            signer: Arc::new(FailOnce {
                inner: signer,
                step,
                armed: AtomicBool::new(true),
            }),
        },
    )
}

fn marker(record: &IssueRecord, step: Step) -> bool {
    match step {
        Step::NewOrder => record.new_order_intent_saved,
        Step::Acknowledge => record
            .authorizations
            .iter()
            .any(|authorization| authorization.acknowledgement == SubmissionState::Submitted),
        Step::Finalize => record.finalize_submitted == SubmissionState::Submitted,
    }
}

#[tokio::test]
async fn preparation_failure_before_a_mutation_leaves_it_retryable() {
    for step in [Step::NewOrder, Step::Acknowledge, Step::Finalize] {
        let fixture = fixture().await;
        mount_flow(&fixture).await;
        let service = service(&fixture, step).await;
        let mut session = fixture
            .store
            .create(&request(), &fixture.account)
            .await
            .unwrap();
        let result = service
            .run(session.as_mut(), &Dns(true), &execution())
            .await;
        assert!(
            matches!(
                result,
                Err(IssueError::Transport(
                    aster_acme::transport::TransportError::Crypto(CryptoError::Signing)
                ))
            ),
            "{step:?}: {:?}",
            result.as_ref().err()
        );
        let saved = session.record().await.unwrap();
        assert!(!marker(&saved, step), "{step:?}");
        let posts = fixture.server.received_requests().await.unwrap();
        let sent = |prefix: &str| posts.iter().any(|r| r.url.path().starts_with(prefix));
        match step {
            Step::NewOrder => {
                assert!(!sent("/vendor/create"));
                // Nothing was sent, so the same request can create its order.
                let retried = service
                    .run(session.as_mut(), &Dns(true), &execution())
                    .await;
                assert!(
                    !matches!(retried, Err(IssueError::CreationUncertain)),
                    "{:?}",
                    retried.as_ref().err()
                );
            }
            Step::Acknowledge => assert!(!sent("/challenge")),
            Step::Finalize => assert!(!sent("/finalize")),
        }
    }
}

/// Writes the intent, then reports the write as failed (for example, a failed
/// directory sync after the rename).
struct LandsThenFails {
    inner: Box<dyn aster_acme::storage::issuance::IssueSession>,
    step: Step,
    armed: AtomicBool,
}

#[async_trait]
impl aster_acme::storage::issuance::ObservationSession for LandsThenFails {
    async fn generation(&self) -> Result<aster_acme::issuance::Generation, IssueError> {
        self.inner.generation().await
    }
    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError> {
        self.inner.save(record).await?;
        if marker(record, self.step) && self.armed.swap(false, Ordering::SeqCst) {
            return Err(IssueError::InvalidInput("injected sync failure"));
        }
        Ok(())
    }
}

#[async_trait]
impl aster_acme::storage::issuance::IssueSession for LandsThenFails {
    async fn record(&self) -> Result<IssueRecord, IssueError> {
        self.inner.record().await
    }
    async fn csr(&self) -> Result<Vec<u8>, IssueError> {
        self.inner.csr().await
    }
    async fn certificate_key(&self) -> Result<Vec<u8>, IssueError> {
        self.inner.certificate_key().await
    }
    async fn complete(
        &self,
        record: &IssueRecord,
        chain: &[u8],
    ) -> Result<IssueRecord, IssueError> {
        self.inner.complete(record, chain).await
    }
    async fn record_renewal_failure(
        &self,
        failure: aster_acme::renewal::admission::RenewalFailure,
    ) -> Result<aster_acme::issuance::RenewalRetryState, IssueError> {
        self.inner.record_renewal_failure(failure).await
    }
}

#[tokio::test]
async fn an_intent_write_that_landed_but_failed_is_rolled_back_on_disk() {
    for step in [Step::NewOrder, Step::Acknowledge, Step::Finalize] {
        let fixture = fixture().await;
        mount_flow(&fixture).await;
        let mut session = LandsThenFails {
            inner: fixture
                .store
                .create(&request(), &fixture.account)
                .await
                .unwrap(),
            step,
            armed: AtomicBool::new(true),
        };
        let result = fixture
            .service
            .run(&mut session, &Dns(true), &execution())
            .await;
        assert!(
            matches!(
                result,
                Err(IssueError::InvalidInput("injected sync failure"))
            ),
            "{step:?}: {:?}",
            result.as_ref().err()
        );
        let durable = fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .remove(0)
            .record;
        assert!(!marker(&durable, step), "{step:?}");
        if matches!(step, Step::NewOrder) {
            // The create mock expects exactly one newOrder; send it now.
            let retried = fixture
                .service
                .run(&mut session, &Dns(true), &execution())
                .await;
            assert!(!matches!(retried, Err(IssueError::CreationUncertain)));
        }
    }
}
