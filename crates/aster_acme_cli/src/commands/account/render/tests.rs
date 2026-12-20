use crate::commands::account::render::*;
use aster_acme_cli_storage::inventory::LocalAccount;
use aster_acme_core::account::AccountLifecycle;
use aster_acme_protocol::url::AcmeUrl;

pub(in crate::commands::account) fn json_value(report: &AccountReport) -> serde_json::Value {
    serde_json::to_value(crate::commands::account::output::Output::from(report)).unwrap()
}

#[test]
fn contact_updates_report_nonvalid_ca_status_and_escape_untrusted_text() {
    use aster_acme_core::protocol::AccountStatus;
    for status in [
        AccountStatus::Valid,
        AccountStatus::Deactivated,
        AccountStatus::Revoked,
        AccountStatus::Unknown("custom\x1b[2J\n".into()),
    ] {
        let account = aster_acme::account::AcmeAccount {
            key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
            times: aster_acme::account::AccountTimes::default(),
            account_id: "account-id".into(),
            directory_url: AcmeUrl::new("https://ca.example/directory").unwrap(),
            account_url: AcmeUrl::new("https://ca.example/account/1").unwrap(),
            status: status.clone(),
            contacts: vec![],
            recovery: aster_acme::account::Recovery::NotRecovered,
        };
        let report = AccountReport::Updated(crate::commands::account::report::UpdateOutcome {
            name: "work\n".into(),
            contacts: Some(crate::commands::account::report::ContactsUpdate { account }),
            profile: None,
            terms: None,
        });
        let text = render(&report, Format::plain(false)).unwrap();
        assert!(
            text.contains("Updated contacts for account work\\n."),
            "{text}"
        );
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains('\x1b'));
        if status == AccountStatus::Valid {
            assert!(!text.contains("Status:"));
        } else {
            assert!(text.contains(&format!("Status: {}.", safe(status.as_str()))));
        }
        let json = json_value(&report);
        assert_eq!(json["contacts"]["status"], status.as_str());
        assert_eq!(json["contacts"]["verified"], true);
        assert_eq!(json["contacts"]["source"], "remote");
    }
}

#[test]
fn time_columns_are_utc_unknown_values_are_explicit_and_json_keeps_precision() {
    let at = time::OffsetDateTime::from_unix_timestamp(0)
        .unwrap()
        .to_offset(time::UtcOffset::from_hms(8, 0, 0).unwrap());
    assert_eq!(timestamp(None), "—");
    assert_eq!(timestamp(Some(at)), "1970-01-01 00:00:00 UTC");
    assert_eq!(timestamp(Some(at)), "1970-01-01 00:00:00 UTC");
    let times = aster_acme::account::AccountTimes {
        registered_at: Some(at.to_offset(time::UtcOffset::UTC)),
        last_status_at: None,
        last_used_at: None,
    };
    let report = AccountReport::List {
        accounts: vec![LocalAccount {
            key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
            times,
            name: "work".into(),
            directory: AcmeUrl::new("https://ca.example/directory").unwrap(),
            usable: true,
            lifecycle: AccountLifecycle::Active {
                url: AcmeUrl::new("https://ca.example/account/1").unwrap(),
            },
            last_status: None,
        }],
        default: "work".into(),
        verification: None,
    };
    let value = json_value(&report);
    assert_eq!(
        value["accounts"][0]["registered_at"],
        "1970-01-01T00:00:00Z"
    );
    assert!(value["accounts"][0]["last_status_at"].is_null());
    let output = render(&report, crate::common::session::Format::plain(false)).unwrap();
    assert!(output.contains("REGISTERED AT (UTC)") && output.contains("LAST USED (UTC)"));
    assert!(output.contains("1970-01-01 00:00"));
}

#[test]
fn list_aligns_marker_name_and_columns_before_applying_highlight() {
    let accounts = [
        LocalAccount {
            key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
            times: aster_acme::account::AccountTimes::default(),
            name: "default".into(),
            directory: AcmeUrl::new("https://ca.example/directory").unwrap(),
            usable: true,
            lifecycle: AccountLifecycle::Active {
                url: AcmeUrl::new("https://ca.example/account/1").unwrap(),
            },
            last_status: None,
        },
        LocalAccount {
            key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
            times: aster_acme::account::AccountTimes::default(),
            name: "new-account".into(),
            directory: AcmeUrl::new("https://longer-ca.example/directory").unwrap(),
            usable: false,
            lifecycle: AccountLifecycle::RegistrationPending,
            last_status: None,
        },
    ];
    let text = list_text(&accounts, "default", None, false);
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines[1].find("NAME"), Some(2));
    assert_eq!(lines[2].find("default"), Some(2));
    assert_eq!(lines[3].find("new-account"), Some(2));
    let ca_column = lines[1].find("CA").unwrap();
    assert_eq!(lines[2].find("https://"), Some(ca_column));
    assert_eq!(lines[3].find("https://"), Some(ca_column));
    assert!(!text.contains('\x1b'));
    let highlighted = list_text(&accounts, "default", None, true);
    assert!(highlighted.contains("\x1b[1;32m* default"));
    assert!(!highlighted.contains("\x1b[1;32m  new-account"));
}

#[test]
fn write_commands_summarize_success_while_show_retains_details() {
    use crate::commands::account::report::RemoteAction;
    use aster_acme::account::{AcmeAccount, Recovery};
    use aster_acme_core::protocol::AccountStatus;
    let account = AcmeAccount {
        key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        times: aster_acme::account::AccountTimes::default(),
        account_id: "local-id".into(),
        directory_url: AcmeUrl::new("https://ca.example/directory").unwrap(),
        account_url: AcmeUrl::new("https://ca.example/account/1").unwrap(),
        status: AccountStatus::Valid,
        contacts: vec![],
        recovery: aster_acme::account::Recovery::NotRecovered,
    };
    for (action, recovery, expected) in [
        (RemoteAction::Register, Recovery::NotRecovered, "Registered"),
        (
            RemoteAction::Register,
            Recovery::Recovered,
            "Recovered existing",
        ),
        (RemoteAction::Recover, Recovery::Recovered, "Recovered"),
    ] {
        let report = AccountReport::Remote {
            name: "work".into(),
            account: AcmeAccount {
                recovery,
                ..account.clone()
            },
            auto_accepted_terms: false,
            reused: false,
            action,
        };
        let text = render(&report, crate::common::session::Format::plain(false)).unwrap();
        assert!(text.contains(expected));
        assert_eq!(
            json_value(&report)["recovered"],
            recovery == Recovery::Recovered
        );
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains("https://"));
        assert_eq!(
            json_value(&report)["account_url"],
            "https://ca.example/account/1"
        );
    }
    let report = AccountReport::Remote {
        name: "work".into(),
        account: account.clone(),
        auto_accepted_terms: true,
        reused: false,
        action: RemoteAction::Register,
    };
    let text = render(&report, crate::common::session::Format::plain(false)).unwrap();
    assert!(text.contains("Automatically accepted the updated CA terms"));
    assert_eq!(
        json_value(&report)["auto_accepted_terms"].as_bool(),
        Some(true)
    );
    let report = AccountReport::Remote {
        name: "work".into(),
        account: account.clone(),
        auto_accepted_terms: false,
        reused: true,
        action: RemoteAction::Register,
    };
    assert!(
        render(&report, crate::common::session::Format::plain(false))
            .unwrap()
            .contains("Reused account")
    );
    let mut inactive = account.clone();
    inactive.status = AccountStatus::Deactivated;
    let report = AccountReport::Remote {
        name: "work".into(),
        account: inactive,
        auto_accepted_terms: false,
        reused: false,
        action: RemoteAction::Recover,
    };
    assert!(
        render(&report, crate::common::session::Format::plain(false))
            .unwrap()
            .contains("Status: deactivated")
    );
    let report = AccountReport::Deactivated {
        name: "work".into(),
        account,
        verified: true,
    };
    let text = render(&report, crate::common::session::Format::plain(false)).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("Deactivated account work."));
}

#[test]
fn account_details_use_shared_field_colors_and_explicit_unverified_state() {
    let account = LocalAccountReport {
        verified: false,
        name: "default".into(),
        directory: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/directory").unwrap(),
        key_thumbprint: "public-key".into(),
        record: None,
    };
    let colored = local_text(&account, true);
    assert!(colored.contains("\x1b[36mCA:\x1b[0m"));
    assert!(colored.contains("\x1b[33mkey_only\x1b[0m"));
    assert!(colored.contains("\x1b[33mnot performed"));
    let plain = local_text(&account, false);
    assert!(!plain.contains('\x1b'));
    assert!(
        plain
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .contains("CA: https://ca.example/directory")
    );
    assert!(
        account_status(&aster_acme_core::protocol::AccountStatus::Valid, true)
            .contains("\x1b[32mvalid")
    );
    assert!(
        account_status(&aster_acme_core::protocol::AccountStatus::Deactivated, true)
            .contains("\x1b[31mdeactivated")
    );
}

#[test]
fn verified_and_offline_account_details_keep_identical_fields_and_explicit_source() {
    use aster_acme::account::{AccountRecord, AccountTimes};
    use aster_acme_core::protocol::AccountStatus;
    let directory = aster_acme_protocol::url::AcmeUrl::new("https://ca.example/directory").unwrap();
    let account = AccountRecord {
        key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        user_agent: Some("test/1".into()),
        times: AccountTimes::default(),
        account_id: "id".into(),
        directory_url: directory.clone(),
        key_thumbprint: "thumbprint".into(),
        lifecycle: AccountLifecycle::Active {
            url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/account").unwrap(),
        },
        contacts: vec!["mailto:a@example.com".into()],
        server_contacts: None,
        last_status: Some(AccountStatus::Valid),
        accepted_terms_url: None,
        preferred_profile: None,
        auto_accept_terms_updates: false,
    };
    let mut labels = Vec::new();
    for profile in [None, Some("shortlived"), Some("custom\n\x1b[2J")] {
        for verified in [false, true] {
            let mut account = account.clone();
            account.preferred_profile = profile.map(str::to_owned);
            let local = LocalAccountReport {
                verified,
                name: "default".into(),
                directory: directory.clone(),
                key_thumbprint: "thumbprint".into(),
                record: Some(account.clone()),
            };
            let text = local_text(&local, false);
            assert!(
                text.split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .contains(&format!(
                        "Default profile: {}",
                        profile.map_or_else(|| "(none; the CA default applies)".into(), safe)
                    ))
            );
            assert!(!text.contains('\x1b'));
            labels.push(
                text.lines()
                    .filter_map(|line| line.split_once(": ").map(|(label, _)| label.to_owned()))
                    .collect::<Vec<_>>(),
            );
            assert!(
                text.split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .contains(if verified {
                        "CA query: account refreshed"
                    } else {
                        "CA query: not performed (local data only)"
                    })
            );
            let report = AccountReport::Local(local);
            let json = json_value(&report);
            assert_eq!(json["ca_query"]["account_refreshed"], verified);
            assert!(json.get("verified").is_none());
            assert!(json.get("source").is_none());
            assert_eq!(json["key_thumbprint"], "thumbprint");
            assert_eq!(json["preferred_profile"], serde_json::json!(profile));
            assert_eq!(json["contacts"][0], "mailto:a@example.com");
        }
    }
    assert!(
        labels
            .iter()
            .all(|labels_for_case| labels_for_case == &labels[0])
    );
}
#[test]
fn profiles_and_preference_reports_serialize_with_explicit_fields() {
    use aster_acme_protocol::url::AcmeUrl;
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let profiles = std::collections::BTreeMap::from([
        ("classic".to_owned(), String::new()),
        (
            "shortlived".to_owned(),
            "https://ca.example/shortlived".to_owned(),
        ),
    ]);
    let json = json_value(&AccountReport::Profiles {
        directory: directory.clone(),
        profiles: Some(profiles),
    });
    assert_eq!(json["directory"], "https://ca.example/directory");
    assert_eq!(json["profiles"]["classic"], "");
    assert_eq!(
        json["profiles"]["shortlived"],
        "https://ca.example/shortlived"
    );
    let json = json_value(&AccountReport::Profiles {
        directory: directory.clone(),
        profiles: None,
    });
    assert_eq!(json["profiles"], serde_json::Value::Null);

    let json = json_value(&AccountReport::Updated(
        crate::commands::account::report::UpdateOutcome {
            name: "work".to_owned(),
            contacts: None,
            profile: Some(crate::commands::account::report::ProfileChange {
                previous: Some("classic".to_owned()),
                current: None,
            }),
            terms: None,
        },
    ));
    assert_eq!(json["name"], "work");
    assert_eq!(json["profile"]["previous"], "classic");
    assert_eq!(json["profile"]["current"], serde_json::Value::Null);
    assert_eq!(json["contacts"], serde_json::Value::Null);
}

#[test]
fn profiles_listing_reports_advertised_names_and_descriptions() {
    use aster_acme_protocol::url::AcmeUrl;
    use std::collections::BTreeMap;
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let profiles = BTreeMap::from([
        (
            "classic".to_owned(),
            "https://ca.example/docs#classic".to_owned(),
        ),
        ("shortlived".to_owned(), String::new()),
    ]);
    let text = render(
        &AccountReport::Profiles {
            directory: directory.clone(),
            profiles: Some(profiles),
        },
        Format::plain(false),
    )
    .unwrap();
    assert!(text.contains("classic — https://ca.example/docs#classic"));
    assert!(text.contains("shortlived"));
    assert!(text.contains("account update --profile") && text.contains("cert issue --profile"));
    // No advertisement: the CA default is stated explicitly, not assumed.
    let text = render(
        &AccountReport::Profiles {
            directory,
            profiles: None,
        },
        Format::plain(false),
    )
    .unwrap();
    assert!(text.contains("advertises none"));
}

#[test]
fn profile_preference_text_distinguishes_set_and_clear() {
    let report = |previous: Option<&str>, current: Option<&str>| {
        AccountReport::Updated(crate::commands::account::report::UpdateOutcome {
            name: "work".to_owned(),
            contacts: None,
            profile: Some(crate::commands::account::report::ProfileChange {
                previous: previous.map(str::to_owned),
                current: current.map(str::to_owned),
            }),
            terms: None,
        })
    };
    let text = render(
        &report(Some("classic"), Some("shortlived")),
        Format::plain(false),
    )
    .unwrap();
    assert!(text.contains("shortlived") && text.contains("(was classic)"));
    assert!(text.contains("Explicit cert issue --profile still wins"));
    let text = render(&report(Some("shortlived"), None), Format::plain(false)).unwrap();
    assert!(text.contains("Cleared account work default profile"));
}

#[test]
fn terms_delegation_reports_local_consent_without_a_ca_sync() {
    let report =
        |previous, current, accepted: Option<&str>, advertised: Option<&str>, directory_checked| {
            AccountReport::Updated(crate::commands::account::report::UpdateOutcome {
                name: "work".to_owned(),
                contacts: None,
                profile: None,
                terms: Some(crate::commands::account::report::TermsChange {
                    previous,
                    current,
                    accepted_terms_url: accepted.map(str::to_owned),
                    advertised_terms_url: advertised.map(str::to_owned),
                    directory_checked,
                }),
            })
        };
    let text = |report: &AccountReport| render(report, Format::plain(false)).unwrap();

    let enabled = report(
        false,
        true,
        Some("https://ca.example/terms/v2"),
        Some("https://ca.example/terms/v2"),
        true,
    );
    let value = tests::json_value(&enabled);
    assert_eq!(value["name"], "work");
    assert_eq!(value["terms"]["auto_accept_terms_updates"], true);
    assert_eq!(value["terms"]["previous_auto_accept_terms_updates"], false);
    assert_eq!(
        value["terms"]["accepted_terms_url"],
        "https://ca.example/terms/v2"
    );
    assert_eq!(
        value["terms"]["advertised_terms_url"],
        "https://ca.example/terms/v2"
    );
    assert_eq!(value["terms"]["directory_checked"], true);
    assert_eq!(value["terms"]["ca_account_update_sent"], false);
    assert!(!enabled.has_failures());
    let enabled_text = text(&enabled);
    assert!(
        enabled_text.contains("now accepts")
            && enabled_text.contains("the terms delegation itself sent no CA account request"),
        "{enabled_text}"
    );

    let no_terms = report(false, true, None, None, true);
    let no_terms_text = text(&no_terms);
    assert!(
        no_terms_text.contains("publishes no terms today"),
        "{no_terms_text}"
    );
    let value = tests::json_value(&no_terms);
    assert_eq!(
        value["terms"]["advertised_terms_url"],
        serde_json::Value::Null
    );
    assert_eq!(value["terms"]["directory_checked"], true);

    let disabled = report(
        true,
        false,
        Some("https://ca.example/terms/v2"),
        None,
        false,
    );
    let disabled_text = text(&disabled);
    assert!(
        disabled_text.contains("no longer accepts") && disabled_text.contains("retained"),
        "{disabled_text}"
    );
    let value = tests::json_value(&disabled);
    assert_eq!(value["terms"]["auto_accept_terms_updates"], false);
    assert_eq!(value["terms"]["previous_auto_accept_terms_updates"], true);
    assert_eq!(value["terms"]["directory_checked"], false);
    assert_eq!(
        value["terms"]["advertised_terms_url"],
        serde_json::Value::Null
    );
    assert_eq!(value["terms"]["ca_account_update_sent"], false);

    let already_enabled = report(
        true,
        true,
        Some("https://ca.example/terms/v2"),
        Some("https://ca.example/terms/v2"),
        true,
    );
    assert!(text(&already_enabled).contains("already accepts"));
    let already_disabled = report(false, false, None, None, false);
    assert!(text(&already_disabled).contains("was already set"));
}

#[test]
fn lifecycle_projections_keep_legacy_show_and_list_fields() {
    use aster_acme::account::AccountRecord;
    use aster_acme_core::account::{KeyRotation, KeyRotationPhase};
    use serde_json::json;
    let url = AcmeUrl::new("https://ca.example/acct/%41?exact=%2f").unwrap();
    let mut cases = vec![
        (
            AccountLifecycle::RegistrationPending,
            "registration_pending",
            "not_requested",
            json!(null),
        ),
        (
            AccountLifecycle::Active { url: url.clone() },
            "registered",
            "not_requested",
            json!(null),
        ),
        (
            AccountLifecycle::Deactivating { url: url.clone() },
            "registered",
            "pending",
            json!(null),
        ),
        (
            AccountLifecycle::Deactivated { url: url.clone() },
            "registered",
            "confirmed",
            json!(null),
        ),
    ];
    for (phase, label) in [
        (KeyRotationPhase::Prepared, "prepared"),
        (KeyRotationPhase::Pending, "pending"),
        (KeyRotationPhase::Confirmed, "confirmed"),
    ] {
        cases.push((
            AccountLifecycle::Rotating {
                url: url.clone(),
                rotation: KeyRotation {
                    new_thumbprint: "next".into(),
                    phase,
                },
            },
            "registered",
            "not_requested",
            json!({"new_thumbprint":"next","phase":label}),
        ));
    }
    for (state, local, deactivation, rotation) in cases {
        let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
        let mut record = AccountRecord::pending(
            directory.clone(),
            aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
            "thumb".into(),
        );
        record.lifecycle = state;
        let show = json_value(&AccountReport::Local(LocalAccountReport {
            verified: false,
            name: "a".into(),
            directory,
            key_thumbprint: "thumb".into(),
            record: Some(record.clone()),
        }));
        let list = json_value(&AccountReport::List {
            accounts: vec![LocalAccount::from_record("a".into(), record)],
            default: "a".into(),
            verification: None,
        });
        assert_eq!(
            show.get("account_url"),
            Some(&json!((local == "registered").then_some(&url)))
        );
        for view in [&show, &list["accounts"][0]] {
            assert_eq!(view["local_state"], local);
            assert_eq!(view["deactivation"], deactivation);
            assert_eq!(view.get("key_rotation"), Some(&rotation));
            assert!(view.get("lifecycle").is_none());
        }
    }
}

#[test]
fn account_view_spellings_match_pre_macro_toml_and_json() {
    #[derive(serde::Serialize)]
    struct View {
        state: LocalState,
        deactivation: Deactivation,
    }
    for (state, label) in [
        (LocalState::RegistrationPending, "registration_pending"),
        (LocalState::Registered, "registered"),
    ] {
        for (deactivation, intent) in [
            (Deactivation::NotRequested, "not_requested"),
            (Deactivation::Pending, "pending"),
            (Deactivation::Confirmed, "confirmed"),
        ] {
            let view = View {
                state,
                deactivation,
            };
            assert_eq!(
                toml::to_string(&view).unwrap(),
                format!("state = \"{label}\"\ndeactivation = \"{intent}\"\n")
            );
            assert_eq!(
                serde_json::to_string(&view).unwrap(),
                format!(r#"{{"state":"{label}","deactivation":"{intent}"}}"#)
            );
        }
    }
}
