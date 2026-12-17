use crate::issuance::tests::*;

#[tokio::test]
async fn chain_preferences_persist_into_and_rebuild_from_the_certificate_definition() {
    let fixture = fixture().await;
    let mut defined = request();
    defined.chain_selection = Some(aster_acme::issuance::ChainSelection::Named {
        chain: aster_acme::issuance::ChainName::new("ISRG Root X1").unwrap(),
        remember: true,
        fingerprint_sha256: None,
    });
    let session = fixture
        .store
        .create(&defined, &fixture.account)
        .await
        .unwrap();
    let saved = selection(&fixture.store.slot(&defined.name)).unwrap();
    assert_eq!(
        saved.cert.preferred_chain.as_ref(),
        defined
            .chain_selection
            .as_ref()
            .and_then(aster_acme::issuance::ChainSelection::persisted)
            .as_ref(),
        "the definition written at creation must carry the preference"
    );

    // Renewals rebuild the request from the definition, not from flags.
    complete(&fixture, session.as_ref()).await;
    drop(session);
    let renewed = fixture
        .store
        .renew_now(&defined.name, &fixture.account)
        .await
        .unwrap();
    assert_eq!(
        renewed.generation().await.unwrap().record.chain_selection,
        defined.chain_selection
    );
}

#[tokio::test]
async fn naming_the_current_default_persists_only_a_confirmed_soft_preference() {
    use aster_acme::issuance::{ChainSelection, chain::chain_identity};
    for remember in [false, true] {
        let fixture = fixture().await;
        let defined = request();
        let session = fixture
            .store
            .create(&defined, &fixture.account)
            .await
            .unwrap();
        let mut record = session.generation().await.unwrap().record;
        let slot = fixture.store.slot(&record.name);
        let (chain, _) = test_chain(
            &slot.join(record.generation_name()),
            &record.identifiers,
            "Current Default CA",
        );
        let identity = chain_identity(chain.as_bytes()).unwrap();
        let name = identity.selection_name().unwrap();
        record.phase = IssuancePhase::Completed;
        record.chain_selection = Some(ChainSelection::Named {
            chain: name.clone(),
            remember,
            fingerprint_sha256: Some(identity.fingerprint_sha256.clone()),
        });
        record.selected_chain = Some(identity.clone());
        let completed = session.complete(&record, chain.as_bytes()).await.unwrap();
        assert_eq!(completed.chain_selection, record.chain_selection);
        assert_eq!(completed.selected_chain, Some(identity));
        assert_eq!(
            selection(&slot).unwrap().cert.preferred_chain,
            remember.then_some(name.clone())
        );
        assert!(
            !fs::read_to_string(slot.join("cert.toml"))
                .unwrap()
                .contains("fingerprint_sha256")
        );
        drop(session);
        let renewed = fixture
            .store
            .renew_now(&defined.name, &fixture.account)
            .await
            .unwrap();
        assert_eq!(
            renewed.generation().await.unwrap().record.chain_selection,
            remember.then_some(ChainSelection::Named {
                chain: name,
                remember: true,
                fingerprint_sha256: None,
            })
        );
    }
}

#[tokio::test]
async fn default_chain_promotion_preserves_the_definition_for_future_renewals() {
    use aster_acme::issuance::{ChainName, ChainSelection, chain::chain_identity};
    let fixture = fixture().await;
    let mut defined = request();
    defined.chain_selection = Some(ChainSelection::Named {
        chain: ChainName::new("Previous CA").unwrap(),
        remember: true,
        fingerprint_sha256: None,
    });
    let session = fixture
        .store
        .create(&defined, &fixture.account)
        .await
        .unwrap();
    let slot = fixture.store.slot(&defined.name);
    let mut record = session.generation().await.unwrap().record;
    let (chain, _) = test_chain(
        &slot.join(record.generation_name()),
        &record.identifiers,
        "First Default CA",
    );
    record.phase = IssuancePhase::Completed;
    record.chain_selection = Some(ChainSelection::Default);
    record.selected_chain = Some(chain_identity(chain.as_bytes()).unwrap());
    session.complete(&record, chain.as_bytes()).await.unwrap();
    assert_eq!(
        selection(&slot).unwrap().cert.preferred_chain,
        Some(ChainName::new("Previous CA").unwrap())
    );
    assert_eq!(
        session.generation().await.unwrap().record.selected_chain,
        record.selected_chain
    );
    drop(session);

    let renewal = fixture
        .store
        .renew_now(&defined.name, &fixture.account)
        .await
        .unwrap();
    let mut renewed = renewal.generation().await.unwrap().record;
    assert_eq!(
        renewed.chain_selection,
        Some(ChainSelection::Named {
            chain: ChainName::new("Previous CA").unwrap(),
            remember: true,
            fingerprint_sha256: None,
        })
    );
    let (new_chain, new_ca) = test_chain(
        &slot.join(renewed.generation_name()),
        &renewed.identifiers,
        "Replacement Default CA",
    );
    renewed.phase = IssuancePhase::Completed;
    renewed.selected_chain = Some(chain_identity(new_chain.as_bytes()).unwrap());
    assert_eq!(
        renewed.selected_chain.as_ref().unwrap().dn,
        "CN=Replacement Default CA"
    );
    renewal
        .complete(&renewed, new_chain.as_bytes())
        .await
        .unwrap();
    assert_eq!(
        selection(&slot).unwrap().cert.in_use.as_deref(),
        Some(renewed.operation_id.as_str())
    );
    assert_eq!(
        selection(&slot).unwrap().cert.preferred_chain,
        Some(ChainName::new("Previous CA").unwrap())
    );
    let generation = slot.join(renewed.generation_name());
    assert_eq!(
        fs::read(generation.join("fullchain.pem")).unwrap(),
        new_chain.as_bytes()
    );
    assert_eq!(
        fs::read(generation.join("ca.pem")).unwrap(),
        new_ca.as_bytes()
    );
}

#[tokio::test]
async fn once_chain_promotion_preserves_the_existing_soft_definition() {
    use aster_acme::issuance::{ChainName, ChainSelection, chain::chain_identity};
    let fixture = fixture().await;
    let mut defined = request();
    let existing = ChainName::new("Existing Preferred CA").unwrap();
    defined.chain_selection = Some(ChainSelection::Named {
        chain: existing.clone(),
        remember: true,
        fingerprint_sha256: None,
    });
    let session = fixture
        .store
        .create(&defined, &fixture.account)
        .await
        .unwrap();
    let slot = fixture.store.slot(&defined.name);
    let mut record = session.generation().await.unwrap().record;
    let key = KeyPair::try_from(
        fs::read(slot.join(record.generation_name()).join("private-key.pk8"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let issuer = Issuer::new(
        CertificateParams::new(Vec::<String>::new()).unwrap(),
        KeyPair::generate().unwrap(),
    );
    let mut params = CertificateParams::new(
        record
            .identifiers
            .iter()
            .map(Identifier::value)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(89);
    let leaf = params.signed_by(&key, &issuer).unwrap().pem();
    record.phase = IssuancePhase::Completed;
    record.chain_selection = Some(ChainSelection::Named {
        chain: ChainName::new("One-time CA").unwrap(),
        remember: false,
        fingerprint_sha256: None,
    });
    record.selected_chain = Some(chain_identity(leaf.as_bytes()).unwrap());
    session.complete(&record, leaf.as_bytes()).await.unwrap();
    assert_eq!(
        selection(&slot).unwrap().cert.preferred_chain,
        Some(existing)
    );
}

#[tokio::test]
async fn explicit_default_is_only_stored_in_the_operation_checkpoint() {
    let fixture = fixture().await;
    let mut defined = request();
    defined.chain_selection = Some(aster_acme::issuance::ChainSelection::Default);
    let session = fixture
        .store
        .create(&defined, &fixture.account)
        .await
        .unwrap();
    assert_eq!(
        session.generation().await.unwrap().record.chain_selection,
        defined.chain_selection
    );
    assert!(
        selection(&fixture.store.slot(&defined.name))
            .unwrap()
            .cert
            .preferred_chain
            .is_none()
    );
}

#[tokio::test]
async fn record_snapshots_inherit_the_definition_chain_preference() {
    let fixture = fixture().await;
    let mut defined = request();
    defined.chain_selection = Some(aster_acme::issuance::ChainSelection::Named {
        chain: aster_acme::issuance::ChainName::new("Saved CA").unwrap(),
        remember: true,
        fingerprint_sha256: None,
    });
    let session = fixture
        .store
        .create(&defined, &fixture.account)
        .await
        .unwrap();
    let mut record = session.generation().await.unwrap().record;
    assert_eq!(record.chain_selection, defined.chain_selection);
    // Simulate a crash between an interactive decision (journal) and the
    // definition write: the definition stays authoritative for recovery.
    record.chain_selection = None;
    let generation = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name());
    write_journal(&generation.join("operation.toml"), &record).unwrap();
    assert_eq!(
        session.generation().await.unwrap().record.chain_selection,
        defined.chain_selection,
        "the definition preference must survive journal-only recovery"
    );
}
