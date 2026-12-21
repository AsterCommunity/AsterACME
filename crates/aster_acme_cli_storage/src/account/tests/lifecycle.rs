//! Real files captured with the alpha.4 `StoredAccount` serializer, not mirrors of v2.
use crate::account::{CliAccountStore, atomic_write, read_record, write_record};
use crate::inventory::query_accounts;
use aster_acme::storage::query::AccountQuery;
use aster_acme_core::account::{AccountLifecycle, KeyRotation, KeyRotationPhase};
use aster_acme_core::protocol::AccountStatus;
use aster_acme_protocol::url::AcmeUrl;
use std::fs;

const ACTIVE: &str = include_str!("alpha4/active.toml");
const REGISTERING: &str = include_str!("alpha4/registration_pending.toml");
const PENDING: &str = include_str!("alpha4/pending.toml");

fn url() -> AcmeUrl {
    AcmeUrl::new("https://ca.example/acct/%41?exact=%2f").unwrap()
}

fn rotating(phase: KeyRotationPhase) -> AccountLifecycle<AcmeUrl> {
    AccountLifecycle::Rotating {
        url: url(),
        rotation: KeyRotation {
            new_thumbprint: "n".repeat(43),
            phase,
        },
    }
}

#[tokio::test]
async fn alpha4_rows_are_read_only_until_save_then_round_trip_in_v2() {
    use AccountLifecycle::{Active, Deactivated, Deactivating, RegistrationPending};
    use KeyRotationPhase::{Confirmed, Pending, Prepared};
    for (text, expected) in [
        (REGISTERING, RegistrationPending),
        (ACTIVE, Active { url: url() }),
        (
            include_str!("alpha4/deactivating.toml"),
            Deactivating { url: url() },
        ),
        (
            include_str!("alpha4/deactivated.toml"),
            Deactivated { url: url() },
        ),
        (include_str!("alpha4/prepared.toml"), rotating(Prepared)),
        (PENDING, rotating(Pending)),
        (include_str!("alpha4/confirmed.toml"), rotating(Confirmed)),
    ] {
        let root = tempfile::tempdir().unwrap();
        let store = CliAccountStore::open(root.path(), "a").unwrap();
        let path = store.account_slot().join("account.toml");
        atomic_write(&path, text.as_bytes()).unwrap();
        let record = store.metadata().await.unwrap().unwrap();
        assert_eq!(record.lifecycle, expected, "alpha.4 lifecycle");
        let status = match expected {
            RegistrationPending => None,
            Deactivated { .. } => Some(AccountStatus::Deactivated),
            _ => Some(AccountStatus::Valid),
        };
        assert_eq!(record.last_status, status);
        assert_eq!(
            record
                .times
                .registered_at
                .map(time::OffsetDateTime::unix_timestamp),
            status.map(|_| 123)
        );
        assert_eq!(record.contacts, ["mailto:ops@example.com"]);
        assert_eq!(record.server_contacts, expected.url().map(|_| Vec::new()));
        assert_eq!(
            record.accepted_terms_url.as_deref(),
            Some("https://ca.example/terms")
        );
        assert_eq!(record.preferred_profile.as_deref(), Some("shortlived"));
        assert!(record.auto_accept_terms_updates);
        let listed = query_accounts(root.path().into(), AccountQuery::default())
            .await
            .unwrap();
        assert_eq!(listed[0].lifecycle, expected);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            text,
            "read-only lookup rewrote alpha.4"
        );
        store.save(&record).await.unwrap();
        let current = fs::read_to_string(&path).unwrap();
        let saved: toml::Table = toml::from_str(&current).unwrap();
        assert_eq!(saved["version"].as_integer(), Some(2), "save version");
        let account = saved["account"].as_table().unwrap();
        for obsolete in ["account_url", "key_rotation", "deactivation", "state"] {
            assert!(
                !account.contains_key(obsolete),
                "legacy key {obsolete} in v2"
            );
        }
        let lifecycle = account["lifecycle"].as_table().unwrap();
        assert_eq!(
            lifecycle.get("url").and_then(toml::Value::as_str),
            expected.url().map(AcmeUrl::as_str)
        );
        if let Some(rotation) = expected.rotation() {
            assert_eq!(lifecycle["state"].as_str(), Some("rotating"));
            assert_eq!(lifecycle["phase"].as_str(), Some(rotation.phase.as_str()));
            assert_eq!(
                lifecycle["new_thumbprint"].as_str(),
                Some(rotation.new_thumbprint.as_str())
            );
        }
        assert_eq!(read_record(&path).unwrap(), Some(record), "v2 round trip");
    }
}

#[test]
fn alpha4_conflicts_never_authorize_a_second_mutation() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("account.toml");
    for (text, expected) in [
        (
            ACTIVE.replace("\"registered\"", "\"registration_pending\""),
            AccountLifecycle::RegistrationPending,
        ),
        (
            PENDING.replace("not_requested", "pending"),
            rotating(KeyRotationPhase::Pending),
        ),
        (
            PENDING.replace("not_requested", "confirmed"),
            rotating(KeyRotationPhase::Pending),
        ),
    ] {
        atomic_write(&path, text.as_bytes()).unwrap();
        let record = read_record(&path).unwrap().unwrap();
        assert_eq!(record.lifecycle, expected, "conflicting intent precedence");
        assert!(!record.is_usable());
    }
}

#[test]
fn invalid_combinations_and_unknown_versions_name_the_file_and_stay_untouched() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("account.toml");
    atomic_write(&path, ACTIVE.as_bytes()).unwrap();
    let record = read_record(&path).unwrap().unwrap();
    write_record(&path, &record).unwrap();
    let v2 = fs::read_to_string(&path).unwrap();
    for (case, text) in [
        (
            "no kid",
            REGISTERING.replace("registration_pending", "registered"),
        ),
        (
            "unknown state",
            ACTIVE.replace("\"registered\"", "\"unknown\""),
        ),
        ("unknown intent", ACTIVE.replace("not_requested", "unknown")),
        (
            "unknown during registration",
            REGISTERING.replace("not_requested", "unknown"),
        ),
        (
            "unknown during rollover",
            PENDING.replace("not_requested", "unknown"),
        ),
        (
            "unknown phase",
            PENDING.replace("\"pending\"", "\"unknown\""),
        ),
        (
            "mixed schemas",
            format!("{ACTIVE}\n[account.lifecycle]\nstate = \"registration_pending\"\n"),
        ),
        (
            "v2 missing kid",
            v2.replace(&format!("url = \"{}\"", url().as_str()), ""),
        ),
        (
            "v2 incomplete rotation",
            v2.replace("\"active\"", "\"rotating\""),
        ),
        ("v2 old shape", ACTIVE.replace("version = 1", "version = 2")),
        ("v3", v2.replace("version = 2", "version = 3")),
    ] {
        atomic_write(&path, text.as_bytes()).unwrap();
        // Keep diagnostics and metadata out of the test runner's failure output.
        assert!(
            matches!(read_record(&path), Err(error) if error.message.contains("account.toml")),
            "{case}: expected a rejection naming account.toml"
        );
        assert!(
            fs::read(&path).unwrap() == text.as_bytes(),
            "{case}: file changed"
        );
    }
}

#[tokio::test]
async fn name_boundaries_apply_to_upgrades_and_fresh_snapshots() {
    let root = tempfile::tempdir().unwrap();
    for len in [0, 65] {
        assert!(
            CliAccountStore::open(root.path(), &"a".repeat(len)).is_err(),
            "invalid length {len}"
        );
    }
    for len in [1, 64] {
        let name = "a".repeat(len);
        let store =
            CliAccountStore::open(root.path(), &name).expect("valid account name at boundary");
        atomic_write(
            &store.account_slot().join("account.toml"),
            ACTIVE.as_bytes(),
        )
        .unwrap();
        let record = store.metadata().await.unwrap().unwrap();
        store.save(&record).await.unwrap();
        assert_eq!(
            store.metadata().await.unwrap(),
            Some(record),
            "valid length {len}"
        );
    }
}
