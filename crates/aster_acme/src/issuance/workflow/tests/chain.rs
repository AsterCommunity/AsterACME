use crate::issuance::workflow::tests::*;

/// One decision per invocation: the selector records what it saw and returns
/// the configured decision, so tests assert the offered candidates exactly.
struct FixedSelector {
    decision: crate::issuance::ChainDecision,
    seen: Mutex<Vec<(bool, String)>>,
    requested: Mutex<Option<String>>,
}
impl crate::issuance::ChainSelector for FixedSelector {
    fn select(
        &self,
        candidates: &[crate::issuance::ChainIdentity],
        _: &ExecutionContext,
    ) -> Result<crate::issuance::ChainDecision, IssueError> {
        *self.requested.lock().unwrap() = None;
        *self.seen.lock().unwrap() = candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| (index == 0, candidate.dn.clone()))
            .collect();
        Ok(self.decision.clone())
    }
}

const DEFAULT_DN: &str = "CN=Mock Default CA";
const ALTERNATE_DN: &str = "CN=Mock Alternate CA";

async fn run_to_completion(f: &mut Fixture, workflow: Workflow) -> IssueRecord {
    let solver = Solver(AtomicUsize::new(0), true);
    let identity = f.identity();
    let mut context = execution();
    context.context.deadline =
        crate::solver::Deadline::At(Instant::now() + Duration::from_secs(30));
    let outcome = workflow
        .run(identity, &mut f.session, &solver, &context, None)
        .await
        .unwrap();
    let IssueOutcome::Completed { record, .. } = outcome else {
        panic!("expected a completed issuance");
    };
    *record
}

fn set_selection(f: &Fixture, selection: Option<crate::issuance::ChainSelection>) {
    f.session.0.lock().unwrap().chain_selection = selection;
}

#[tokio::test]
async fn no_preference_and_no_selector_fetches_only_the_default_chain() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::Valid, 0).await;
    let workflow = f.workflow();
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(f.count("/certificate").await, 1);
    assert_eq!(f.count("/acme/alt/1").await, 0);
    assert!(record.selected_chain.is_some());
    assert_eq!(record.chain_selection, None);
}

#[tokio::test]
async fn explicit_ca_default_never_downloads_alternates() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::TooManyLinks, 0).await;
    set_selection(&f, Some(crate::issuance::ChainSelection::Default));
    f.session.0.lock().unwrap().chain_fallback = Some(crate::issuance::ChainFallback {
        requested: crate::issuance::ChainName::new("Previous preference").unwrap(),
        reason: crate::issuance::ChainFallbackReason::Ambiguous,
    });
    let workflow = f.workflow();
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(f.count("/acme/alt/1").await, 0);
    assert_eq!(
        record.chain_selection,
        Some(crate::issuance::ChainSelection::Default)
    );
    assert!(
        record.chain_fallback.is_none(),
        "a new selection must clear stale fallback evidence"
    );
}

#[tokio::test]
async fn a_preference_matching_the_default_chain_matches_after_discovery() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    set_selection(
        &f,
        Some(crate::issuance::ChainSelection::Named {
            chain: crate::issuance::ChainName::new(DEFAULT_DN).unwrap(),
            remember: true,
            fingerprint_sha256: None,
        }),
    );
    let workflow = f.workflow();
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(f.count("/acme/alt/1").await, 1);
    assert_eq!(
        record
            .selected_chain
            .as_ref()
            .map(|chain| chain.dn.as_str()),
        Some(DEFAULT_DN)
    );
}

#[tokio::test]
async fn an_ambiguous_preference_falls_back_and_a_one_time_name_fails_closed() {
    let mut f = Fixture::new().await;
    (f.issued_chain, f.alternate_chain) = same_name_cross_signed_chains(&f.session.2);
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    let name = crate::issuance::ChainName::new(DEFAULT_DN).unwrap();
    set_selection(
        &f,
        Some(crate::issuance::ChainSelection::Named {
            chain: name.clone(),
            remember: true,
            fingerprint_sha256: None,
        }),
    );
    let workflow = f.workflow();
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(f.count("/acme/alt/1").await, 1);
    assert_eq!(
        record.selected_chain.as_ref(),
        Some(&crate::issuance::chain::chain_identity(&f.issued_chain).unwrap())
    );
    assert_eq!(
        record.chain_fallback.as_ref().unwrap().reason,
        crate::issuance::ChainFallbackReason::Ambiguous
    );
    assert!(f.observer.events.lock().unwrap().contains(
        &crate::issuance::progress::IssueEvent::ChainSelectionUnavailable {
            requested: DEFAULT_DN.into(),
            using: DEFAULT_DN.into(),
            reason: crate::issuance::ChainFallbackReason::Ambiguous,
        }
    ));
    assert_eq!(
        record
            .selected_chain
            .as_ref()
            .map(|identity| identity.dn.as_str()),
        Some(DEFAULT_DN)
    );

    let mut f = Fixture::new().await;
    (f.issued_chain, f.alternate_chain) = same_name_cross_signed_chains(&f.session.2);
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    set_selection(
        &f,
        Some(crate::issuance::ChainSelection::Named {
            chain: name,
            remember: false,
            fingerprint_sha256: None,
        }),
    );
    let result = f
        .workflow()
        .run(
            f.identity(),
            &mut f.session,
            &Solver::default(),
            &execution(),
            None,
        )
        .await;
    let Err(error) = result else {
        panic!("one-time selection with an ambiguous name must fail closed");
    };
    assert!(matches!(error, IssueError::ChainUnavailable { .. }));
}

#[tokio::test]
async fn a_resumed_concrete_selection_uses_its_saved_fingerprint_to_disambiguate_names() {
    let mut f = Fixture::new().await;
    (f.issued_chain, f.alternate_chain) = same_name_cross_signed_chains(&f.session.2);
    mount_certificate(&f, Some(AlternateResponse::Valid), 1).await;
    let order_url = format!("{}/order", f.server.uri());
    let order = serde_json::json!({
        "status": "valid", "expires": "2099-01-01T00:00:00Z",
        "identifiers": [{"type": "dns", "value": "example.com"}],
        "authorizations": [], "finalize": format!("{}/finalize", f.server.uri()),
        "certificate": format!("{}/certificate", f.server.uri()),
    });
    Mock::given(method("POST"))
        .and(path("/order"))
        .respond_with(ResponseTemplate::new(200).set_body_json(order.clone()))
        .with_priority(1)
        .mount(&f.server)
        .await;
    {
        let mut saved = f.session.0.lock().unwrap();
        saved.phase = aster_acme_core::workflow::IssuancePhase::Downloading;
        saved.order_url = Some(aster_acme_protocol::url::AcmeUrl::new(&order_url).unwrap());
        saved.order = Some(serde_json::from_value(order).unwrap());
        saved.new_order_intent_saved = true;
        saved.finalize_submitted = aster_acme_core::workflow::SubmissionState::Submitted;
    }
    let alternate = crate::issuance::chain::chain_identity(&f.alternate_chain).unwrap();
    set_selection(
        &f,
        Some(crate::issuance::ChainSelection::Named {
            chain: crate::issuance::ChainName::new(DEFAULT_DN).unwrap(),
            remember: false,
            fingerprint_sha256: Some(alternate.fingerprint_sha256.clone()),
        }),
    );

    let workflow = f.workflow();
    let record = run_to_completion(&mut f, workflow).await;

    assert_eq!(record.selected_chain, Some(alternate));
    assert_eq!(f.count("/create").await, 0);
    assert_eq!(f.count("/finalize").await, 0);
}

#[tokio::test]
async fn a_preference_matches_an_alternate_by_common_name_fallback() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    set_selection(
        &f,
        Some(crate::issuance::ChainSelection::Named {
            chain: crate::issuance::ChainName::new("mock alternate ca").unwrap(),
            remember: true,
            fingerprint_sha256: None,
        }),
    );
    let workflow = f.workflow();
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(f.count("/acme/alt/1").await, 1);
    assert_eq!(
        record
            .selected_chain
            .as_ref()
            .map(|chain| chain.dn.as_str()),
        Some(ALTERNATE_DN)
    );
}

#[tokio::test]
async fn duplicate_chain_identities_do_not_make_a_unique_name_ambiguous() {
    let mut f = Fixture::new().await;
    f.alternate_chain = f.issued_chain.clone();
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    set_selection(
        &f,
        Some(crate::issuance::ChainSelection::Named {
            chain: crate::issuance::ChainName::new(DEFAULT_DN).unwrap(),
            remember: false,
            fingerprint_sha256: None,
        }),
    );
    let workflow = f.workflow();
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(
        record.selected_chain,
        Some(crate::issuance::chain::chain_identity(&f.issued_chain).unwrap())
    );
    assert!(record.chain_fallback.is_none());
    assert_eq!(f.count("/acme/alt/1").await, 1);
}

#[tokio::test]
async fn an_unmatched_one_time_selection_fails_closed_before_interactive_fallback() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    set_selection(
        &f,
        Some(crate::issuance::ChainSelection::Named {
            chain: crate::issuance::ChainName::new("ISRG Root X9").unwrap(),
            remember: false,
            fingerprint_sha256: None,
        }),
    );
    let selector = Arc::new(FixedSelector {
        decision: crate::issuance::ChainDecision::DefaultChain,
        seen: Mutex::new(Vec::new()),
        requested: Mutex::new(None),
    });
    let solver = Solver(AtomicUsize::new(0), true);
    let mut context = execution();
    context.context.deadline =
        crate::solver::Deadline::At(Instant::now() + Duration::from_secs(30));
    let error = f
        .workflow_with_selector(selector.clone())
        .run(f.identity(), &mut f.session, &solver, &context, None)
        .await
        .err()
        .expect("issuance must fail with ChainUnavailable");
    let IssueError::ChainUnavailable {
        requested,
        available,
    } = error
    else {
        panic!("expected ChainUnavailable, got {error:?}");
    };
    assert_eq!(requested, "ISRG Root X9");
    assert_eq!(
        available,
        [&f.issued_chain, &f.alternate_chain]
            .map(|chain| crate::issuance::chain::chain_identity(chain).unwrap())
    );
    assert!(selector.seen.lock().unwrap().is_empty());
    // The certificate was issued; the order must not be recreated to retry.
    assert_eq!(f.count("/finalize").await, 1);
    assert_eq!(f.count("/create").await, 1);
    assert!(matches!(
        f.session.0.lock().unwrap().phase,
        aster_acme_core::workflow::IssuancePhase::Downloading
    ));
}

#[tokio::test]
async fn an_unavailable_soft_preference_falls_back_to_the_ca_default() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    set_selection(
        &f,
        Some(crate::issuance::ChainSelection::Named {
            chain: crate::issuance::ChainName::new("ISRG Root X9").unwrap(),
            remember: true,
            fingerprint_sha256: None,
        }),
    );
    let workflow = f.workflow();
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(
        record.chain_fallback.as_ref().unwrap(),
        &crate::issuance::ChainFallback {
            requested: crate::issuance::ChainName::new("ISRG Root X9").unwrap(),
            reason: crate::issuance::ChainFallbackReason::Unavailable,
        }
    );
    assert_eq!(
        record
            .selected_chain
            .as_ref()
            .map(|chain| chain.dn.as_str()),
        Some(DEFAULT_DN)
    );
    assert_eq!(
        record.chain_selection,
        Some(crate::issuance::ChainSelection::Named {
            chain: crate::issuance::ChainName::new("ISRG Root X9").unwrap(),
            remember: true,
            fingerprint_sha256: None,
        })
    );
}

#[tokio::test]
async fn selector_sees_validated_candidates_and_the_decision_becomes_the_definition() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    let selector = Arc::new(FixedSelector {
        decision: crate::issuance::ChainDecision::Selected {
            index: 1,
            remember: true,
        },
        seen: Mutex::new(Vec::new()),
        requested: Mutex::new(None),
    });
    let workflow = f.workflow_with_selector(selector.clone());
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(f.count("/acme/alt/1").await, 1);
    assert_eq!(
        *selector.requested.lock().unwrap(),
        None,
        "no explicit preference was in place"
    );
    assert_eq!(
        *selector.seen.lock().unwrap(),
        vec![
            (true, DEFAULT_DN.to_owned()),
            (false, ALTERNATE_DN.to_owned())
        ]
    );
    assert_eq!(
        record
            .selected_chain
            .as_ref()
            .map(|chain| chain.dn.as_str()),
        Some(ALTERNATE_DN)
    );
    // The interactive decision is written back as the inherited definition.
    assert_eq!(
        record.chain_selection,
        Some(crate::issuance::ChainSelection::Named {
            chain: crate::issuance::ChainName::new(ALTERNATE_DN).unwrap(),
            remember: true,
            fingerprint_sha256: Some(
                crate::issuance::chain::chain_identity(&f.alternate_chain)
                    .unwrap()
                    .fingerprint_sha256,
            ),
        })
    );
}

#[tokio::test]
async fn a_concrete_default_chain_can_be_selected_once_or_as_a_soft_preference() {
    for with_alternate in [false, true] {
        for remember in [false, true] {
            let mut f = Fixture::new().await;
            mount_protocol(&f).await;
            mount_certificate(
                &f,
                with_alternate.then_some(AlternateResponse::Valid),
                usize::from(with_alternate),
            )
            .await;
            let selector = Arc::new(FixedSelector {
                decision: crate::issuance::ChainDecision::Selected { index: 0, remember },
                seen: Mutex::new(Vec::new()),
                requested: Mutex::new(None),
            });
            let workflow = f.workflow_with_selector(selector.clone());
            let record = run_to_completion(&mut f, workflow).await;
            let identity = crate::issuance::chain::chain_identity(&f.issued_chain).unwrap();
            assert_eq!(record.selected_chain.as_ref(), Some(&identity));
            assert_eq!(
                record.chain_selection,
                Some(crate::issuance::ChainSelection::Named {
                    chain: crate::issuance::ChainName::new(DEFAULT_DN).unwrap(),
                    remember,
                    fingerprint_sha256: Some(identity.fingerprint_sha256),
                })
            );
            assert_eq!(
                selector.seen.lock().unwrap().len(),
                1 + usize::from(with_alternate)
            );
            assert_eq!(
                selector.seen.lock().unwrap()[0],
                (true, DEFAULT_DN.to_owned())
            );
            assert_eq!(f.session.1.lock().unwrap().as_ref(), Some(&f.issued_chain));
            assert_eq!(f.count("/create").await, 1);
            assert_eq!(f.count("/finalize").await, 1);
        }
    }
}

#[tokio::test]
async fn selector_default_decision_records_an_explicit_ca_default() {
    for with_alternate in [false, true] {
        let mut f = Fixture::new().await;
        mount_protocol(&f).await;
        mount_certificate(
            &f,
            with_alternate.then_some(AlternateResponse::Valid),
            usize::from(with_alternate),
        )
        .await;
        let selector = Arc::new(FixedSelector {
            decision: crate::issuance::ChainDecision::DefaultChain,
            seen: Mutex::new(Vec::new()),
            requested: Mutex::new(None),
        });
        let workflow = f.workflow_with_selector(selector);
        let record = run_to_completion(&mut f, workflow).await;
        assert_eq!(
            record.chain_selection,
            Some(crate::issuance::ChainSelection::Default)
        );
        assert_eq!(
            record.selected_chain,
            Some(crate::issuance::chain::chain_identity(&f.issued_chain).unwrap())
        );
    }
}

#[tokio::test]
async fn selector_abandon_cancels_resumably_after_the_certificate_was_issued() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    let selector = Arc::new(FixedSelector {
        decision: crate::issuance::ChainDecision::Abandon,
        seen: Mutex::new(Vec::new()),
        requested: Mutex::new(None),
    });
    let solver = Solver(AtomicUsize::new(0), true);
    let mut context = execution();
    context.context.deadline =
        crate::solver::Deadline::At(Instant::now() + Duration::from_secs(30));
    let error = f
        .workflow_with_selector(selector)
        .run(f.identity(), &mut f.session, &solver, &context, None)
        .await
        .err()
        .expect("abandoned issuance must fail cancelled");
    assert!(matches!(error, IssueError::Cancelled));
    assert_eq!(f.count("/finalize").await, 1);
    // The checkpoint stays resumable: no promotion, no order recreation.
    assert_eq!(f.count("/certificate").await, 1);
    assert!(f.session.1.lock().unwrap().is_none());
}

#[tokio::test]
async fn an_out_of_range_selection_is_a_selector_contract_violation() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::Valid, 1).await;
    let selector = Arc::new(FixedSelector {
        decision: crate::issuance::ChainDecision::Selected {
            index: 9,
            remember: false,
        },
        seen: Mutex::new(Vec::new()),
        requested: Mutex::new(None),
    });
    let solver = Solver(AtomicUsize::new(0), true);
    let mut context = execution();
    context.context.deadline =
        crate::solver::Deadline::At(Instant::now() + Duration::from_secs(30));
    let error = f
        .workflow_with_selector(selector)
        .run(f.identity(), &mut f.session, &solver, &context, None)
        .await
        .err()
        .expect("an unknown candidate must not be published");
    assert!(matches!(error, IssueError::SolverContract(_)), "{error:?}");
    assert!(f.session.1.lock().unwrap().is_none());
}

#[tokio::test]
async fn failed_alternates_are_dropped_without_endangering_the_default_chain() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::ServerError, 1).await;
    let selector = Arc::new(FixedSelector {
        decision: crate::issuance::ChainDecision::DefaultChain,
        seen: Mutex::new(Vec::new()),
        requested: Mutex::new(None),
    });
    let workflow = f.workflow_with_selector(selector.clone());
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(f.count("/acme/alt/1").await, 1);
    // Following the CA default remains distinct from naming its concrete chain,
    // even after every alternate was dropped.
    assert_eq!(
        *selector.seen.lock().unwrap(),
        vec![(true, DEFAULT_DN.to_owned())]
    );
    assert_eq!(
        record
            .selected_chain
            .as_ref()
            .map(|chain| chain.dn.as_str()),
        Some(DEFAULT_DN)
    );
}

#[tokio::test]
async fn a_mismatched_alternate_leaf_is_rejected_before_selection() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::WrongCertificate, 1).await;
    let selector = Arc::new(FixedSelector {
        decision: crate::issuance::ChainDecision::DefaultChain,
        seen: Mutex::new(Vec::new()),
        requested: Mutex::new(None),
    });
    let workflow = f.workflow_with_selector(selector.clone());
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(
        *selector.seen.lock().unwrap(),
        vec![(true, DEFAULT_DN.to_owned())]
    );
    assert_eq!(
        record
            .selected_chain
            .as_ref()
            .map(|chain| chain.dn.as_str()),
        Some(DEFAULT_DN)
    );
}

#[tokio::test]
async fn an_alternate_with_a_different_leaf_sharing_the_key_is_rejected() {
    let mut f = Fixture::new().await;
    mount_chain_ca(&f, AlternateResponse::DifferentLeafSameKey, 1).await;
    let selector = Arc::new(FixedSelector {
        decision: crate::issuance::ChainDecision::DefaultChain,
        seen: Mutex::new(Vec::new()),
        requested: Mutex::new(None),
    });
    let workflow = f.workflow_with_selector(selector.clone());
    let record = run_to_completion(&mut f, workflow).await;
    assert_eq!(
        *selector.seen.lock().unwrap(),
        vec![(true, DEFAULT_DN.to_owned())]
    );
    assert_eq!(record.selected_chain.unwrap().dn, DEFAULT_DN);
    assert_eq!(f.count("/acme/alt/1").await, 1);
}

#[tokio::test]
async fn completion_failure_leaves_the_issued_order_resumable() {
    let mut f = Fixture::new().await;
    mount_protocol(&f).await;
    Mock::given(method("POST"))
        .and(path("/certificate"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/pem-certificate-chain")
                .set_body_bytes(f.issued_chain.clone()),
        )
        .expect(2)
        .mount(&f.server)
        .await;
    f.session.3.store(true, Ordering::SeqCst);
    let solver = Solver(AtomicUsize::new(0), true);
    let mut context = execution();
    context.context.deadline =
        crate::solver::Deadline::At(Instant::now() + Duration::from_secs(30));
    let error = f
        .workflow()
        .run(f.identity(), &mut f.session, &solver, &context, None)
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error,
        IssueError::InvalidInput("injected completion failure")
    ));
    let saved = f.session.generation().await.unwrap().record;
    assert_eq!(
        saved.phase,
        aster_acme_core::workflow::IssuancePhase::Downloading
    );
    assert!(saved.selected_chain.is_none());
    assert!(f.session.1.lock().unwrap().is_none());
    assert!(!f.observer.stages.lock().unwrap().contains(&"saved"));
    // Resume reads the same order and downloads its certificate again.
    let workflow = f.workflow();
    let result = run_to_completion(&mut f, workflow).await;
    assert_eq!(result.selected_chain.unwrap().dn, DEFAULT_DN);
    assert_eq!(f.count("/certificate").await, 2);
    assert_eq!(f.count("/create").await, 1);
    assert_eq!(f.count("/finalize").await, 1);
}
