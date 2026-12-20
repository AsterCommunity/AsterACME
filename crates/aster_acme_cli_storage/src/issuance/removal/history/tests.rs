//! History selection against an explicitly constructed copy view.
//!
//! The lease-backed cleanup matrix cannot cover `PreviousView`: reconciliation
//! settles the retained previous copy before selection runs. These tests drive
//! `select` with a copy publication directly, on every platform.
use crate::issuance::publication::Publication;
use crate::issuance::removal::history::select;
use crate::issuance::removal::{RetainedGeneration, RetainedReason};
use crate::issuance::{CertificateConfig, CertificateSelection, IssueRecord, write_selection};
use crate::state_file::{ViewKind, atomic_write, prepare_directory};
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme::identifier::{DnsIdentifier, Identifier};
use aster_acme::issuance::CertificateName;
use aster_acme_protocol::url::AcmeUrl;
use std::{fs, num::NonZeroUsize, path::Path};

const FILES: [&str; 4] = ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"];

fn record(day: usize, letter: char) -> IssueRecord {
    serde_json::from_value(serde_json::json!({
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},
        "solver_id":"manual_dns","operation_id":letter.to_string().repeat(43),
        "name":"example.com",
        "created_at":format!("2026-01-{day:02}T00:00:00Z"),
        "account_name":"default","account_id":"id","account_thumbprint":"key",
        "directory":"https://ca.example/directory","account_url":"https://ca.example/account",
        "identifiers":["example.com"],
        "phase":"completed","new_order_intent_saved":true,"authorizations":[],
        "finalize_submitted":"submitted"
    }))
    .unwrap()
}

fn config(in_use: &str) -> CertificateConfig {
    CertificateConfig {
        version: 1,
        cert: CertificateSelection {
            name: CertificateName::new("example.com").unwrap(),
            identifiers: vec![Identifier::Dns(DnsIdentifier::new("example.com").unwrap())],
            key_algorithm: KeyAlgorithm::EcdsaP256,
            profile: None,
            preferred_chain: None,
            account_name: "default".into(),
            account_id: "id".into(),
            directory: AcmeUrl::new("https://ca.example/directory").unwrap(),
            challenge: aster_acme::challenge::ChallengeKind::Dns01,
            solver_config: serde_json::Value::Object(serde_json::Map::default()),
            solver_id: "manual_dns".into(),
            in_use: Some(in_use.to_owned()),
            deployments: Vec::new(),
        },
    }
}

/// Four issued versions, oldest first, whose newest one is published as the
/// visible view of a copy publication.
fn slot_with_versions(slot: &Path) -> Vec<IssueRecord> {
    let versions: Vec<IssueRecord> = ['a', 'b', 'c', 'd']
        .into_iter()
        .enumerate()
        .map(|(index, letter)| record(index + 1, letter))
        .collect();
    for version in &versions {
        let generation = slot.join(version.generation_name());
        fs::create_dir(&generation).unwrap();
        prepare_directory(&generation).unwrap();
        for name in FILES {
            atomic_write(
                &generation.join(name),
                format!("{}:{name}", version.generation_name()).as_bytes(),
            )
            .unwrap();
        }
    }
    write_selection(slot, &config(&versions[3].operation_id)).unwrap();
    Publication {
        kind: ViewKind::Copy,
    }
    .publish(slot, &versions[3])
    .unwrap();
    versions
}

/// A previous copy view protects the generation it names when the selector is
/// given that surviving state directly; lease reconciliation settles it first.
#[test]
fn a_previous_copy_view_retains_its_generation_in_selection() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let versions = slot_with_versions(&slot);
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let config = config(&versions[3].operation_id);
    let keep = NonZeroUsize::new(3).unwrap();

    // Without a retained previous copy the oldest version is selected to go.
    let selected = select(&slot, &versions, &config, keep, &visible).unwrap();
    assert_eq!(selected.records.len(), 1);
    assert_eq!(selected.records[0].operation_id, versions[0].operation_id);
    assert_eq!(
        selected.retained,
        [] as [crate::issuance::removal::RetainedGeneration; 0]
    );

    let previous = slot.join(".in_use.previous");
    fs::create_dir(&previous).unwrap();
    prepare_directory(&previous).unwrap();
    atomic_write(
        &previous.join(".generation"),
        versions[0].generation_name().as_bytes(),
    )
    .unwrap();
    for name in FILES {
        atomic_write(
            &previous.join(name),
            &fs::read(slot.join(versions[0].generation_name()).join(name)).unwrap(),
        )
        .unwrap();
    }

    let selected = select(&slot, &versions, &config, keep, &visible).unwrap();
    assert!(selected.records.is_empty());
    assert_eq!(
        selected.retained,
        vec![RetainedGeneration {
            operation_id: versions[0].operation_id.clone(),
            reason: RetainedReason::PreviousView,
        }]
    );
}
