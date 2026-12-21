//! Literal v0.1.0-alpha.4 fragments: never generate the old format with the new serializer.
use crate::issuance::tests::{ALPHA4_ORDER, alpha4_snapshot, saved_journal};
use crate::issuance::{IssueError, read_journal, write_journal};
use aster_acme::issuance::{BlockedReason, IssueLifecycle};
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use aster_acme_core::publication::PublicationState;
use aster_acme_core::workflow::SubmissionState;
use std::{fs, path::Path};

const CHAIN: &str = r#"
[operation.selected_chain]
dn = ""
fingerprint_sha256 = "92634cef6e3838bb8b9890a84e9819806b8920400edecaa6e484f48677e1dc8d"
"#;
const PLAN: &str = r#"
[operation.renewal]
certificate_id = "lH2cJKPgLqqrXUo0gDcjavA3ubE.aAYDvXj8meRlK-fI6C_1ljJqOLw"
not_before = "2026-01-01T00:00:00Z"
not_after = "2027-01-01T00:00:00Z"
renew_at = "2026-08-31T12:00:00Z"
source = "fallback"
last_query_failed = false
"#;
const DOWNLOADING: &str = r#"phase = "downloading"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "submitted"
"#;
const COMPLETED: &str = r#"phase = "completed"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "submitted"
"#;

// Only the identity and unchanged tables are shared. The middle block is a literal
// alpha.4 checkpoint, including the cases where the phase lagged a saved intent.
fn journal(checkpoint: &str) -> String {
    let (identity, tail) = ALPHA4_ORDER.split_once("phase = ").unwrap();
    let (_, other) = tail.split_once("[operation.solver_config]").unwrap();
    format!("{identity}{checkpoint}\n[operation.solver_config]{other}")
}

const CHECKPOINTS: &[(&str, &str)] = &[
    (
        "planned",
        r#"phase = "creating_order"
new_order_intent_saved = false
authorizations = []
finalize_submitted = "not_submitted"
"#,
    ),
    (
        "order_intent_saved",
        r#"phase = "creating_order"
new_order_intent_saved = true
authorizations = []
finalize_submitted = "not_submitted"
"#,
    ),
    (
        "creation_failed",
        r#"phase = "creating_order"
new_order_intent_saved = true
authorizations = []
finalize_submitted = "not_submitted"

[operation.creation_failure]
status = 400
retry_at = "2026-12-21T00:00:00Z"

[operation.creation_failure.problem]
type = "urn:ietf:params:acme:error:malformed"
detail = "bad order"
subproblems = []
"#,
    ),
    (
        "creation_failed",
        r#"phase = "creating_order"
new_order_intent_saved = true
authorizations = []
finalize_submitted = "not_submitted"

[operation.creation_failure]
status = 429
retry_at = "2026-12-21T00:00:00Z"
"#,
    ),
    (
        "creation_failed",
        r#"phase = "creating_order"
new_order_intent_saved = true
authorizations = []
finalize_submitted = "not_submitted"

[operation.creation_failure]
status = 503
"#,
    ),
    (
        "authorizing",
        r#"phase = "creating_order"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "not_submitted"
"#,
    ),
    (
        "awaiting_order_ready",
        r#"phase = "awaiting_order_ready"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "not_submitted"
"#,
    ),
    (
        "awaiting_order_ready",
        r#"phase = "finalizing"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "not_submitted"
"#,
    ),
    (
        "finalize_submitted",
        r#"phase = "finalizing"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "submitted"
"#,
    ),
    (
        "finalize_submitted",
        r#"phase = "authorizing"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "submitted"
"#,
    ),
    (
        "finalize_submitted",
        r#"phase = "awaiting_order_ready"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "submitted"
"#,
    ),
    (
        "csr_rejected",
        r#"phase = "finalizing"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "submitted"

[operation.finalize_rejection]
status = 403
retry_at = "2026-12-21T00:00:00Z"

[operation.finalize_rejection.problem]
type = "urn:ietf:params:acme:error:badCSR"
detail = "algorithm"
subproblems = []
"#,
    ),
    (
        "awaiting_certificate",
        r#"phase = "awaiting_certificate"
new_order_intent_saved = true
order_url = "https://ca.example/order/1"
authorizations = []
finalize_submitted = "submitted"
"#,
    ),
    ("downloading", DOWNLOADING),
];

pub(super) fn checkpoints() -> Vec<(&'static str, String)> {
    let mut cases = CHECKPOINTS
        .iter()
        .map(|&(state, fields)| (state, journal(fields)))
        .collect::<Vec<_>>();
    cases.extend([
        ("authorizing", ALPHA4_ORDER.to_owned()),
        ("downloading", format!("{}{CHAIN}", journal(DOWNLOADING))),
        ("downloading", format!("{}{PLAN}", journal(DOWNLOADING))),
        (
            "promoting",
            format!("{}{CHAIN}{PLAN}", journal(DOWNLOADING)),
        ),
        ("completed", format!("{}{CHAIN}{PLAN}", journal(COMPLETED))),
    ]);
    cases
}

#[test]
fn alpha4_checkpoint_rows_preserve_location_and_failures_until_the_first_save_upgrades_to_v2() {
    for (expected, text) in checkpoints() {
        let (_root, path) = saved_journal(&text);
        let before: toml::Table = toml::from_str(&text).unwrap();
        let old = &before["operation"];
        let record = read_journal(&path).unwrap();
        assert_eq!(record.lifecycle.label(), expected, "{text}");
        assert_eq!(
            record
                .lifecycle
                .order_url()
                .map(aster_acme_protocol::url::AcmeUrl::as_str),
            old.get("order_url").and_then(toml::Value::as_str)
        );
        let failure = old
            .get("creation_failure")
            .or_else(|| old.get("finalize_rejection"));
        assert_eq!(
            record
                .lifecycle
                .failure()
                .map(|f| toml::Value::try_from(f).unwrap()),
            failure.cloned()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        write_journal(&path, &record).unwrap();
        let after: toml::Table = toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["version"].as_integer(), Some(2));
        assert_eq!(
            after["operation"]["lifecycle"]["state"].as_str(),
            Some(expected)
        );
        for key in [
            "phase",
            "new_order_intent_saved",
            "order_url",
            "creation_failure",
            "finalize_submitted",
            "finalize_rejection",
        ] {
            assert!(after["operation"].get(key).is_none(), "{key}");
        }
        let reopened = read_journal(&path).unwrap();
        assert_eq!(
            serde_json::to_value(reopened).unwrap(),
            serde_json::to_value(record).unwrap()
        );
    }
}

#[test]
fn alpha4_blocked_reason_rows_preserve_the_barrier_and_write_only_identifiers() {
    for (reason, expected, key) in [
        (
            "newOrder may have been accepted but no Location was saved",
            BlockedReason::NewOrderLocationMissing,
            "new_order_location_missing",
        ),
        (
            "newOrder response does not establish whether the CA accepted the order",
            BlockedReason::NewOrderOutcomeUnknown,
            "new_order_outcome_unknown",
        ),
        (
            "retry deadline overflow",
            BlockedReason::RetryDeadlineOverflow,
            "retry_deadline_overflow",
        ),
        (
            "unknown future reason",
            BlockedReason::NewOrderOutcomeUnknown,
            "new_order_outcome_unknown",
        ),
    ] {
        let text = format!(
            "{}{CHAIN}{PLAN}\n[operation.renewal_retry]\nfailures = 2\nblocked_reason = \"{reason}\"\n",
            journal(COMPLETED)
        );
        let (_root, path) = saved_journal(&text);
        let saved = read_journal(&path).unwrap();
        let retry = saved.renewal_retry.as_ref().unwrap();
        assert_eq!(retry.blocked_reason, Some(expected), "{reason}");
        assert_eq!(retry.failures, 2);
        write_journal(&path, &saved).unwrap();
        let rewritten = fs::read_to_string(&path).unwrap();
        assert!(rewritten.contains(&format!("blocked_reason = \"{key}\"")));
        assert_eq!(
            read_journal(&path).unwrap().renewal_retry,
            saved.renewal_retry
        );
    }
}

const ID: &str = r#""publication_id":"publication-1","#;
const PLAN_JSON: &str = r#""publication_plan":{"publication_id":"publication-1","challenge_name":"_acme-challenge.example.com.","cname_chain":[],"name":"target.example.net.","value":"expected","ttl_seconds":120},"#;
const RECEIPT: &str = r#""publication_receipt":{"record_id":"provider-1","record_name":"target.example.net.","cname_chain":[],"effective_ttl_seconds":90,"ownership":"created"},"#;
const DNS: &str = r#"{"method":"dns-01","name":"_acme-challenge.example.com","value":"expected"}"#;
const PERSIST: &str = r#"{"method":"dns-persist-01","name":"_validation-persist.example.com","value":"ca.example; accounturi=https://ca.example/acct/1"}"#;

fn snapshot(material: &str, fields: &str, pending: bool) -> String {
    format!(
        r#"[{{"url":"https://ca.example/auth/1","resource":{{"identifier":{{"type":"dns","value":"example.com"}},"status":"pending","challenges":[],"x-ca":[null]}},"challenge_url":null,"validation_requirement":{material},{fields}"publication_retry_at":"2026-12-21T00:00:00Z","cleanup_pending":{pending},"acknowledgement":"submitted"}}]"#
    )
}

#[test]
fn alpha4_publication_rows_preserve_ownership_and_cleanup_evidence() {
    for (expected, material, fields, pending) in [
        ("not_prepared", "null", String::new(), false),
        ("persistent", PERSIST, ID.into(), false),
        ("planned", DNS, ID.into(), true),
        ("routed", DNS, format!("{ID}{PLAN_JSON}"), true),
        ("published", DNS, format!("{ID}{PLAN_JSON}{RECEIPT}"), true),
        ("cleaned", DNS, format!("{ID}{PLAN_JSON}{RECEIPT}"), false),
        ("cleaned", DNS, ID.into(), false),
    ] {
        let (_root, path) = alpha4_snapshot(&snapshot(material, &fields, pending));
        let record = read_journal(&path).unwrap();
        let auth = &record.authorizations[0];
        let publication = &auth.publication;
        assert_eq!(
            serde_json::to_value(publication).unwrap()["state"],
            expected,
            "{fields}"
        );
        assert_eq!(
            publication.id().map(aster_acme_dns::PublicationId::as_str),
            (!fields.is_empty()).then_some("publication-1")
        );
        assert_eq!(publication.cleanup_pending(), pending);
        assert_eq!(
            publication.plan().map(|plan| plan.name.as_str()),
            matches!(expected, "routed" | "published").then_some("target.example.net.")
        );
        assert_eq!(
            publication
                .receipt()
                .map(|r| (r.record_id.as_str(), r.effective_ttl_seconds)),
            fields.contains(RECEIPT).then_some(("provider-1", Some(90)))
        );
        assert_eq!(auth.acknowledgement, SubmissionState::Submitted);
        assert_eq!(
            auth.publication_retry_at.unwrap().unix_timestamp(),
            1_797_811_200
        );
        assert_eq!(auth.resource.extensions["x-ca"], serde_json::json!([null]));
        write_journal(&path, &record).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        for key in ["cleanup_pending", "publication_plan", "publication_receipt"] {
            assert!(!text.contains(key), "{key}");
        }
        let reopened = read_journal(&path).unwrap();
        assert_eq!(&reopened.authorizations[0].publication, publication);
        if let PublicationState::Cleaned { .. } = publication {
            assert!(!text.contains("target.example.net."));
        }
    }
}

fn assert_corrupt(root: &Path, journal: &Path, detail: &str) {
    let bytes = fs::read(journal).unwrap();
    let error = read_journal(journal);
    assert!(
        matches!(&error, Err(IssueError::Store(CertStoreError::Corrupt { file: StoreFile::Journal, path, detail: cause }))
        if path == journal.strip_prefix(root).unwrap() && *cause == detail),
        "{error:?}"
    );
    assert_eq!(fs::read(journal).unwrap(), bytes);
}

#[test]
fn unreachable_publication_rows_name_the_journal_and_leave_it_untouched() {
    for fields in [
        PLAN_JSON.to_owned(),
        format!("{PLAN_JSON}{RECEIPT}"),
        format!(r#"{ID}"publication_receipt":{{"record_id":"r","ownership":"created"}},"#),
    ] {
        let (root, path) = alpha4_snapshot(&snapshot(DNS, &fields, true));
        assert_corrupt(root.path(), &path, "inconsistent publication state");
    }
    let (root, path) = alpha4_snapshot(&snapshot(DNS, &format!("{ID}{RECEIPT}"), true));
    assert_corrupt(
        root.path(),
        &path,
        "authorizations_json[].publication_receipt record_name and cname_chain do not match publication_plan",
    );
}

#[test]
fn unknown_versions_and_invalid_headers_name_the_journal_without_upgrading_it() {
    for version in [0, 3] {
        let (root, path) = saved_journal(&format!("version = {version}\n[future]\n"));
        assert_corrupt(root.path(), &path, "unsupported version");
        let (root, path) =
            saved_journal(&ALPHA4_ORDER.replace("version = 1", &format!("version = {version}")));
        assert_corrupt(root.path(), &path, "unsupported version");
    }
    let (root, path) = saved_journal(&ALPHA4_ORDER.replace("authorizing", "preparing_account"));
    assert_corrupt(root.path(), &path, "cannot be parsed");
    let (root, path) = saved_journal(&format!(
        "{ALPHA4_ORDER}\n[operation.lifecycle]\nstate = \"planned\"\n"
    ));
    assert_corrupt(root.path(), &path, "inconsistent issuance state");
    let (root, path) = saved_journal(&format!(
        "{ALPHA4_ORDER}\n[operation.renewal_retry]\nfailures = 1\nblocked_reason = false\n"
    ));
    assert_corrupt(root.path(), &path, "invalid renewal retry reason");
}

#[test]
fn certificate_name_boundaries_apply_to_both_versions() {
    for len in [0, 1, 250, 251] {
        let name = "x".repeat(len);
        let text = ALPHA4_ORDER.replace("name = \"example.com\"", &format!("name = \"{name}\""));
        let (root, path) = saved_journal(&text);
        if matches!(len, 0 | 251) {
            assert_corrupt(root.path(), &path, "cannot be parsed");
        } else {
            let record = read_journal(&path).unwrap();
            assert_eq!(record.name.as_str(), name);
            assert!(matches!(
                record.lifecycle,
                IssueLifecycle::Authorizing { .. }
            ));
            write_journal(&path, &record).unwrap();
            assert_eq!(read_journal(&path).unwrap().name.as_str(), name);
        }
    }
}

#[test]
fn version_two_never_interprets_legacy_or_unknown_values() {
    let (root, path) = saved_journal(&ALPHA4_ORDER.replace("version = 1", "version = 2"));
    assert_corrupt(root.path(), &path, "cannot be parsed");
    let (_root, path) = saved_journal(ALPHA4_ORDER);
    write_journal(&path, &read_journal(&path).unwrap()).unwrap();
    let current = fs::read_to_string(&path).unwrap();
    for invalid in [
        current.replace("authorizing", "unrecognized"),
        current.replace("order_url = \"https://ca.example/order/1\"", ""),
        format!(
            "{current}\n[operation.renewal_retry]\nfailures = 2\nblocked_reason = \"retry deadline overflow\"\n"
        ),
    ] {
        let (root, path) = saved_journal(&invalid);
        assert_corrupt(root.path(), &path, "cannot be parsed");
    }
    let old = snapshot("null", "", false);
    let (root, path) = saved_journal(&current.replace(
        "version = 2",
        &format!("version = 2\nauthorizations_json = '{old}'"),
    ));
    assert_corrupt(
        root.path(),
        &path,
        "the authorization snapshot cannot be parsed",
    );
}

#[test]
fn missing_location_never_hides_an_inconsistent_phase_or_finalize_evidence() {
    for (intent, failure) in [
        (false, ""),
        (true, ""),
        (true, "[operation.creation_failure]\nstatus = 429\n"),
    ] {
        for (phase, submitted, rejection) in [
            ("authorizing", "not_submitted", ""),
            ("completed", "not_submitted", ""),
            ("creating_order", "submitted", ""),
            (
                "creating_order",
                "not_submitted",
                "[operation.finalize_rejection]\nstatus = 403\n",
            ),
        ] {
            let fields = format!(
                r#"phase = "{phase}"
new_order_intent_saved = {intent}
authorizations = []
finalize_submitted = "{submitted}"
{failure}{rejection}"#
            );
            let (root, path) = saved_journal(&journal(&fields));
            assert_corrupt(root.path(), &path, "inconsistent issuance state");
        }
    }
}
