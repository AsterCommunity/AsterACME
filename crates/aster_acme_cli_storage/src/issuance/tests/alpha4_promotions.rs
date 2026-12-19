//! Actual alpha.4 serialization; see the fixture's SOURCE.md.
use crate::issuance::{
    DeploymentBinding, IssueRecord, promotion, publication::Publication, read_journal, selection,
    write_selection,
};
use crate::state_file::{ViewKind, atomic_write, prepare_directory};
use aster_acme::deployment::{DeploymentPhase, DeploymentRefusal};
use aster_acme_core::workflow::IssuancePhase;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    fs,
    path::{Path, PathBuf},
};

const FILES: [&str; 8] = [
    "operation.toml",
    "private-key.pk8",
    "request.der",
    "material.sha256",
    "fullchain.pem",
    "cert.pem",
    "ca.pem",
    "private-key.pem",
];

fn lf(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .copied()
        .filter(|byte| *byte != b'\r')
        .collect()
}

fn fixture() -> (tempfile::TempDir, PathBuf, IssueRecord, IssueRecord) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/issuance/tests/fixtures/released_promotions/alpha4");
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    prepare_directory(&slot).unwrap();
    atomic_write(
        &slot.join("cert.toml"),
        &lf(&fs::read(source.join("cert.toml")).unwrap()),
    )
    .unwrap();
    let mut records = Vec::new();
    for name in ["previous", "current"] {
        let directory = slot.join(name);
        fs::create_dir(&directory).unwrap();
        prepare_directory(&directory).unwrap();
        for file in FILES {
            let encoded = matches!(file, "private-key.pk8" | "request.der" | "private-key.pem");
            let path = source.join(name).join(if encoded {
                format!("{file}.base64")
            } else {
                file.into()
            });
            let raw = fs::read(path).unwrap();
            let bytes = if encoded {
                STANDARD.decode(lf(&raw).trim_ascii()).unwrap()
            } else {
                lf(&raw)
            };
            atomic_write(&directory.join(file), &bytes).unwrap();
        }
        let record = read_journal(&directory.join("operation.toml")).unwrap();
        fs::rename(&directory, slot.join(record.generation_name())).unwrap();
        records.push(record);
    }
    (temp, slot, records.remove(0), records.remove(0))
}

fn assert_bindings(bindings: &[DeploymentBinding], generation: &str) {
    assert_eq!(bindings.len(), 4);
    for (binding, phase) in bindings.iter().zip([
        DeploymentPhase::Deployed,
        DeploymentPhase::ReloadFailed,
        DeploymentPhase::ReloadUncertain,
        DeploymentPhase::Configured,
    ]) {
        assert_eq!(binding.checkpoint.phase, phase);
    }
    assert_eq!(bindings[1].checkpoint.backoff.failures, 1);
    assert_eq!(
        bindings[1].checkpoint.backoff.retry_at,
        Some(time::OffsetDateTime::UNIX_EPOCH)
    );
    assert_eq!(
        bindings[3].checkpoint.pending_generation.as_deref(),
        Some(generation)
    );
    assert!(
        !bindings[2]
            .checkpoint
            .due(generation, time::OffsetDateTime::now_utc())
    );
    assert_eq!(
        aster_acme::deployment::next(
            aster_acme::deployment::DeploymentMachine::Idle(bindings[2].checkpoint.clone()),
            aster_acme::deployment::DeploymentEvent::Queued {
                generation: generation.into()
            }
        ),
        Err(DeploymentRefusal::UncertainReload)
    );
}

#[test]
fn released_checkpoint_files_read_and_rewrite_without_changing_bytes() {
    let (_temp, slot, _, current) = fixture();
    let before = fs::read(slot.join("cert.toml")).unwrap();
    let config = selection(&slot).unwrap();
    assert_bindings(&config.cert.deployments, &current.generation_name());
    write_selection(&slot, &config).unwrap();
    assert_eq!(fs::read(slot.join("cert.toml")).unwrap(), before);
}

#[test]
fn released_downloading_journals_and_previous_copy_views_reconcile_at_both_commit_sides() {
    for kind in [crate::state_file::VIEW_KIND, ViewKind::Copy] {
        for committed in [false, true] {
            let (_temp, slot, previous, current) = fixture();
            let visible = Publication { kind };
            visible.publish(&slot, &previous).unwrap();
            visible.publish(&slot, &current).unwrap();
            if !committed {
                let mut config = selection(&slot).unwrap();
                config.cert.in_use = Some(previous.operation_id.clone());
                write_selection(&slot, &config).unwrap();
            }
            let reconciled = promotion::reconcile(&slot, &visible).unwrap();
            assert!(
                matches!(reconciled, promotion::Reconciled::Settled),
                "{kind:?} committed={committed}: {reconciled:?}"
            );
            let selected = if committed { &current } else { &previous };
            assert!(
                visible
                    .matches(&slot, selected, &slot.join("in_use"))
                    .unwrap()
            );
            assert!(!slot.join(".in_use.previous").exists());
            let journal =
                read_journal(&slot.join(current.generation_name()).join("operation.toml")).unwrap();
            assert_eq!(
                journal.phase,
                if committed {
                    IssuancePhase::Completed
                } else {
                    IssuancePhase::Downloading
                }
            );
            assert_eq!(journal.key_algorithm, current.key_algorithm);
        }
    }
}

#[test]
fn released_private_key_accepts_both_line_endings_and_rejects_changed_content() {
    let (_temp, slot, _, current) = fixture();
    let generation = slot.join(current.generation_name());
    let path = generation.join("private-key.pem");
    let saved = String::from_utf8(lf(&fs::read(&path).unwrap())).unwrap();
    for newline in ["\n", "\r\n"] {
        let pem = saved.replace('\n', newline);
        atomic_write(&path, pem.as_bytes()).unwrap();
        promotion::validate_generation_artifacts(&generation, &current).unwrap();
        assert_eq!(fs::read(&path).unwrap(), pem.as_bytes());
    }
    let changed = saved.replacen("PRIVATE KEY", "PUBLIC KEY", 1);
    atomic_write(&path, changed.as_bytes()).unwrap();
    assert!(matches!(
        promotion::validate_generation_artifacts(&generation, &current),
        Err(aster_acme::issuance::IssueError::Store(
            aster_acme::storage::issuance::CertStoreError::Corrupt {
                file: aster_acme::storage::issuance::StoreFile::Artifacts,
                path,
                ..
            }
        )) if path.ends_with("private-key.pem")
    ));
}
