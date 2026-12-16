mod readback;
use crate::{
    account::AccountRecord,
    issuance::{CertificateName, IssueError, IssueRecord, IssueRequest},
    maintenance::{AutomaticTasks, Options, Stage, run_cycle},
    storage::{
        issuance::{IssueSession, IssueStore},
        query::IssueQuery,
    },
    transport::HttpPool,
};
use async_trait::async_trait;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

struct Store(Mutex<Vec<&'static str>>);

#[async_trait]
impl IssueStore for Store {
    async fn create(
        &self,
        _: &IssueRequest,
        _: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        Err(IssueError::InvalidInput("unused test operation"))
    }

    async fn renew(
        &self,
        _: &CertificateName,
        _: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        Err(IssueError::InvalidInput("unused test operation"))
    }

    async fn open(
        &self,
        _: &CertificateName,
        _: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        Err(IssueError::InvalidInput("unused test operation"))
    }

    async fn open_observation(
        &self,
        _: &CertificateName,
        _: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        Err(IssueError::InvalidInput("unused test operation"))
    }

    async fn query(&self, query: IssueQuery) -> Result<Vec<IssueRecord>, IssueError> {
        let stage = if query.ari_due_at.is_some() {
            "ari-query"
        } else if query.renewal_due_at.is_some() {
            "renewal-query"
        } else {
            "deployment-query"
        };
        self.0.lock().unwrap().push(stage);
        Ok(Vec::new())
    }
}

struct Tasks {
    events: Arc<Mutex<Vec<&'static str>>>,
    cancellation: CancellationToken,
    cancel_after_renewal: bool,
}

#[async_trait(?Send)]
impl AutomaticTasks for Tasks {
    type Renewals = ();
    type Deployments = ();

    async fn renew(&self, _: Vec<IssueRecord>, _: &CancellationToken) {
        self.events.lock().unwrap().push("renew");
        if self.cancel_after_renewal {
            self.cancellation.cancel();
        }
    }

    async fn deploy(&self, _: Vec<IssueRecord>, _: &CancellationToken) {
        self.events.lock().unwrap().push("deploy");
    }
}

#[tokio::test]
async fn cycle_owns_stage_order_and_requeries_deployment_candidates_after_renewal() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let store = Store(Mutex::new(Vec::new()));
    let cancellation = CancellationToken::new();
    let tasks = Tasks {
        events: Arc::clone(&calls),
        cancellation: cancellation.clone(),
        cancel_after_renewal: false,
    };
    let report = run_cycle(
        &store,
        &HttpPool::default(),
        &Options::default(),
        &cancellation,
        None,
        &tasks,
    )
    .await
    .unwrap();
    assert!(matches!(report.renewals, Stage::Completed(())));
    assert!(matches!(report.deployments, Stage::Completed(())));
    assert_eq!(
        *store.0.lock().unwrap(),
        ["ari-query", "renewal-query", "deployment-query"]
    );
    assert_eq!(*calls.lock().unwrap(), ["renew", "deploy"]);
}

#[tokio::test]
async fn cancellation_between_stages_never_starts_deployment_retry() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let store = Store(Mutex::new(Vec::new()));
    let cancellation = CancellationToken::new();
    let tasks = Tasks {
        events: Arc::clone(&calls),
        cancellation: cancellation.clone(),
        cancel_after_renewal: true,
    };
    let report = run_cycle(
        &store,
        &HttpPool::default(),
        &Options::default(),
        &cancellation,
        None,
        &tasks,
    )
    .await
    .unwrap();
    assert!(matches!(report.deployments, Stage::NotRun));
    assert_eq!(*store.0.lock().unwrap(), ["ari-query", "renewal-query"]);
    assert_eq!(*calls.lock().unwrap(), ["renew"]);
}
