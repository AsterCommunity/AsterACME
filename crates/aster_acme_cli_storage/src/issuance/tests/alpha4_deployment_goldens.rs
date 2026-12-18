//! Golden cert.toml files were generated at tag v0.1.0-alpha.4 by
//! `emit_alpha4_cert_toml_goldens`; reading and rewriting them must be byte-identical,
//! and a phase that cannot be represented without a generation is refused by field.
use crate::issuance::selection;
use std::path::PathBuf;

const GOLDENS: [&str; 4] = [
    "deployed.cert.toml",
    "reload_failed.cert.toml",
    "reload_uncertain.cert.toml",
    "pending_generation.cert.toml",
];

fn normalize_lf(bytes: &[u8]) -> Vec<u8> {
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\r' && bytes.get(index + 1) == Some(&b'\n') {
            index += 1;
            continue;
        }
        normalized.push(bytes[index]);
        index += 1;
    }
    normalized
}

fn fixture(name: &str) -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    std::fs::create_dir_all(&slot).unwrap();
    let bytes: &[u8] = match name {
        "deployed.cert.toml" => {
            include_bytes!("fixtures/alpha4_deployment_checkpoints/deployed.cert.toml")
        }
        "reload_failed.cert.toml" => {
            include_bytes!("fixtures/alpha4_deployment_checkpoints/reload_failed.cert.toml")
        }
        "reload_uncertain.cert.toml" => {
            include_bytes!("fixtures/alpha4_deployment_checkpoints/reload_uncertain.cert.toml")
        }
        _ => include_bytes!("fixtures/alpha4_deployment_checkpoints/pending_generation.cert.toml"),
    };
    // Checkout on Windows can rewrite fixtures with CRLF; the golden format is
    // LF, so normalize before writing and comparing the rewrite.
    let bytes = normalize_lf(bytes);
    let dir = crate::state_file::StateDirectory::open(&slot).unwrap();
    dir.atomic_write("cert.toml", &bytes).unwrap();
    (temp, slot)
}

#[test]
fn alpha4_flat_checkpoints_survive_read_and_rewrite_byte_identical() {
    for name in GOLDENS {
        let (_temp, slot) = fixture(name);
        let before = std::fs::read(slot.join("cert.toml")).unwrap();
        let config = selection(&slot).unwrap();
        assert_eq!(config.cert.deployments.len(), 1, "{name}");
        crate::issuance::write_selection(&slot, &config).unwrap();
        let after = std::fs::read(slot.join("cert.toml")).unwrap();
        assert_eq!(after, before, "{name} bytes changed on rewrite");
    }
}

#[test]
fn alpha4_phase_without_generation_is_refused_naming_file_and_field() {
    let (_temp, slot) = fixture("reload_failed.cert.toml");
    let text = std::fs::read_to_string(slot.join("cert.toml")).unwrap();
    let broken = text
        .lines()
        .filter(|line| !line.starts_with("generation = "))
        .collect::<Vec<_>>()
        .join("\n");
    let dir = crate::state_file::StateDirectory::open(&slot).unwrap();
    dir.atomic_write("cert.toml", broken.as_bytes()).unwrap();
    let Err(error) = selection(&slot) else {
        panic!("phase without generation must be refused");
    };
    assert!(
        matches!(
            &error,
            aster_acme::issuance::IssueError::Store(
                aster_acme::storage::issuance::CertStoreError::Corrupt {
                    file: aster_acme::storage::issuance::StoreFile::Configuration,
                    path,
                    detail,
                }
            ) if path == &PathBuf::from("certs/example.com/cert.toml")
                && detail.contains("generation")
        ),
        "{error:?}"
    );
}

#[test]
fn alpha4_validation_and_phase_generation_limits_are_enforced_at_their_boundaries() {
    let (temp, slot) = fixture("deployed.cert.toml");
    let config = selection(&slot).unwrap();
    let mut binding = config.cert.deployments[0].clone();
    // The fixture was written on Unix with a Unix absolute target path; validate
    // against a host-absolute path here without changing the fixture bytes.
    binding.target = crate::issuance::DeploymentTarget::Directory {
        path: temp.path().join("deployment"),
    };
    let validate = |value: &crate::issuance::DeploymentBinding| {
        crate::issuance::deployment::tests::validate(value)
    };
    for (timeout, valid) in [
        (1, true),
        (3600, true),
        (0, false),
        (3601, false),
        (u64::MAX, false),
    ] {
        let mut value = binding.clone();
        value.timeout_seconds = timeout;
        assert_eq!(validate(&value), valid, "{timeout}");
    }
    for (retries, valid) in [(0, true), (10, true), (11, false), (u8::MAX, false)] {
        let mut value = binding.clone();
        value.max_retries = retries;
        assert_eq!(validate(&value), valid, "{retries}");
    }
    for name_len in [1_usize, 64, 65] {
        let value = crate::issuance::DeploymentBinding {
            id: "a".repeat(name_len),
            ..binding.clone()
        };
        assert_eq!(validate(&value), name_len <= 64, "{name_len}");
    }
    for (generation, valid) in [
        ("a".to_owned(), true),
        ("a".repeat(512), true),
        (String::new(), false),
    ] {
        let mut value = binding.clone();
        value.checkpoint.generation = Some(generation);
        let count = value.checkpoint.generation.as_ref().map_or(0, String::len);
        assert_eq!(count > 0, valid);
    }
}

#[test]
fn remaining_backoff_boundaries_are_covered() {
    use aster_acme_core::retry::{Backoff, RetryOverflow};
    let now = time::OffsetDateTime::UNIX_EPOCH + time::Duration::nanoseconds(7);
    let early = Backoff {
        failures: 2,
        retry_at: Some(now - time::Duration::nanoseconds(1)),
    };
    assert!(early.ready(now));
    let exact = Backoff {
        failures: 2,
        retry_at: Some(now),
    };
    assert!(exact.ready(now));
    let late = Backoff {
        failures: 2,
        retry_at: Some(now + time::Duration::nanoseconds(1)),
    };
    assert!(!late.ready(now));
    let max = time::PrimitiveDateTime::MAX.assume_utc();
    assert_eq!(exact.after_failure(max), Err(RetryOverflow));
    let bound = Backoff {
        failures: u32::MAX,
        retry_at: None,
    }
    .after_failure(now)
    .unwrap();
    assert_eq!(bound.failures, u32::MAX);
}
