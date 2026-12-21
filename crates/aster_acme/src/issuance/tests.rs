use crate::identifier::{DnsIdentifier, Identifier, IpIdentifier};
use crate::issuance::*;

mod failed;

#[test]
fn generated_management_names_keep_a_bounded_prefix_and_lowercase_random_suffix() {
    let long = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    for value in ["example.com", "*.example.com", long.as_str()] {
        let domain = Identifier::Dns(DnsIdentifier::new(value).unwrap());
        let name = CertificateName::generated(&domain).unwrap();
        let (prefix, suffix) = name.as_str().rsplit_once('-').unwrap();
        assert_eq!(suffix.len(), 8);
        assert!(
            suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let expected = if let Some(base) = value.strip_prefix("*.") {
            format!("wildcard-{base}")
        } else {
            value.to_owned()
        };
        assert!(expected.starts_with(prefix));
        assert!(name.as_str().len() <= 250);
        assert_eq!(domain.value(), value);
    }
}

#[test]
fn generated_names_turn_ip_primaries_into_portable_ip_prefixed_components() {
    for (input, expected_prefix) in [
        ("192.0.2.1", "ip-192.0.2.1"),
        ("2001:db8::1", "ip-2001-db8--1"),
        ("::1", "ip---1"),
    ] {
        let primary = Identifier::Ip(IpIdentifier::new(input).unwrap());
        let name = CertificateName::generated(&primary).unwrap();
        let (prefix, suffix) = name.as_str().rsplit_once('-').unwrap();
        assert_eq!(suffix.len(), 8);
        assert!(
            suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(prefix, expected_prefix, "slug for {input}");
        assert!(aster_acme_core::local_name::valid_component(prefix));
    }
    // Colons never reach the filesystem through the fallback prefix either.
    let primary = Identifier::Ip(IpIdentifier::new("::1").unwrap());
    let name = CertificateName::generated(&primary).unwrap();
    assert!(!name.as_str().contains(':'));
}

#[test]
fn protocol_method_validation_prevents_http_wildcards_before_material_or_network() {
    let mut request = IssueRequest {
        name: CertificateName::new("web").unwrap(),
        identifiers: vec![Identifier::Dns(
            DnsIdentifier::new("*.example.com").unwrap(),
        )],
        profile: None,
        chain_selection: None,
        key_algorithm: crate::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        account_name: "default".into(),
        challenge: crate::challenge::ChallengeKind::Http01,
        solver_id: "webroot".into(),
        solver_config: serde_json::Value::Object(serde_json::Map::default()),
    };
    assert!(matches!(
        request.validate(),
        Err(IssueError::Challenge(
            crate::challenge::ChallengeError::WildcardMethod
        ))
    ));
    request.challenge = crate::challenge::ChallengeKind::Dns01;
    request.validate().unwrap();
    request.identifiers.push(request.identifiers[0].clone());
    assert!(request.validate().is_err());
    request.identifiers.clear();
    assert!(request.validate().is_err());
}

#[test]
fn dns_methods_reject_ip_identifiers_and_http_methods_accept_mixed_sans_before_any_network() {
    let mut request = IssueRequest {
        name: CertificateName::new("ip").unwrap(),
        identifiers: vec![
            Identifier::Ip(IpIdentifier::new("192.0.2.1").unwrap()),
            Identifier::Ip(IpIdentifier::new("2001:db8::1").unwrap()),
        ],
        profile: None,
        chain_selection: None,
        key_algorithm: crate::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        account_name: "default".into(),
        challenge: crate::challenge::ChallengeKind::Dns01,
        solver_id: "manual_dns".into(),
        solver_config: serde_json::Value::Object(serde_json::Map::default()),
    };
    assert!(request.validate().is_err());
    request.challenge = crate::challenge::ChallengeKind::DnsPersist01;
    assert!(request.validate().is_err());
    request.challenge = crate::challenge::ChallengeKind::Http01;
    request.validate().unwrap();
    request.challenge = crate::challenge::ChallengeKind::TlsAlpn01;
    request.validate().unwrap();
    // Mixed DNS/IP SANs are valid for HTTP-capable methods, including TLS-ALPN.
    request.identifiers.insert(
        0,
        Identifier::Dns(DnsIdentifier::new("example.com").unwrap()),
    );
    request.challenge = crate::challenge::ChallengeKind::Http01;
    request.validate().unwrap();
    request.challenge = crate::challenge::ChallengeKind::TlsAlpn01;
    request.validate().unwrap();
    // Duplicate canonical addresses are rejected before any side effect.
    request.identifiers.push(Identifier::Ip(
        IpIdentifier::new("2001:db8:0:0:0:0:0:1").unwrap(),
    ));
    assert!(request.validate().is_err());
}
#[test]
fn only_complete_error_responses_become_durable_failure_evidence() {
    use crate::transport::{RetryAfter, TransportError};
    let overflow = TransportError::HttpStatus {
        status: 429,
        retry_after: Some(RetryAfter::Delay(std::time::Duration::MAX)),
    };
    assert_eq!(
        RequestFailure::from_error(&overflow).unwrap().retry_at,
        Some(time::PrimitiveDateTime::MAX.assume_utc())
    );
    assert!(RequestFailure::from_error(&TransportError::MissingNonce).is_none());
    assert!(RequestFailure::from_error(&TransportError::BodyTooLarge).is_none());
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(42);
    let error = TransportError::RetryPreparation {
        rejection: Box::new(TransportError::Problem {
            status: 400,
            problem: Box::new(
                serde_json::from_value(
                    serde_json::json!({"type":"urn:ietf:params:acme:error:badNonce"}),
                )
                .unwrap(),
            ),
            retry_after: Some(RetryAfter::At(at)),
        }),
        source: Box::new(TransportError::Crypto(crate::crypto::CryptoError::Signing)),
    };
    assert!(error.is_problem(&aster_acme_protocol::problem::ProblemKind::BadNonce));
    assert_eq!(error.retry_after(), Some(&RetryAfter::At(at)));
    let saved = RequestFailure::from_error(&error).unwrap();
    assert_eq!(saved.status, 400);
    assert_eq!(saved.retry_at, Some(at.into()));
    assert_eq!(saved.outcome(), crate::transport::ResponseClass::Rejected);
}

#[cfg(test)]
mod name_boundaries {
    #[test]
    fn certificate_name_reserves_lock_suffix_space() {
        assert!(crate::issuance::CertificateName::new(&"a".repeat(250)).is_ok());
        for length in [251, 252, 253, 254, 255] {
            assert!(crate::issuance::CertificateName::new(&"a".repeat(length)).is_err());
        }
    }
}

#[test]
fn certificate_profile_names_are_bounded_and_become_resume_identity() {
    let definition = |profile: Option<&str>| IssueRequest {
        name: CertificateName::new("web").unwrap(),
        identifiers: vec![crate::identifier::Identifier::Dns(
            crate::identifier::DnsIdentifier::new("example.com").unwrap(),
        )],
        key_algorithm: crate::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        account_name: "default".into(),
        challenge: crate::challenge::ChallengeKind::Http01,
        solver_id: "webroot".into(),
        solver_config: serde_json::Value::Object(serde_json::Map::default()),
        profile: profile.map(str::to_owned),
        chain_selection: None,
    };
    for invalid in [Some(""), Some("short\nlived"), Some("short\u{0}lived")] {
        assert!(
            definition(invalid).validate().is_err(),
            "accepted {invalid:?}"
        );
    }
    definition(Some("shortlived")).validate().unwrap();
    // The draft caps nothing about profile name length or encoding: a CA may
    // advertise multibyte names (22 chars of \u{578b} = 66 bytes) and pass.
    definition(Some(&"\u{578b}".repeat(22))).validate().unwrap();
    definition(None).validate().unwrap();
    // The selection is part of the resume identity: a changed profile is a
    // different certificate definition and never silently reuses an order.
    let record_profile = |profile: Option<&str>| {
        let request = definition(profile);
        IssueRecord {
            challenge: request.challenge,
            solver_config: request.solver_config.clone(),
            renewal_of: None,
            solver_id: request.solver_id.clone(),
            operation_id: "a".repeat(43),
            name: request.name.clone(),
            created_at: time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
            account_name: request.account_name.clone(),
            account_id: "stable".into(),
            directory: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/directory")
                .unwrap(),
            account_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/acct/1")
                .unwrap(),
            account_thumbprint: "A".repeat(43),
            key_algorithm: request.key_algorithm,
            profile: request.profile.clone(),
            chain_selection: None,
            selected_chain: None,
            chain_fallback: None,
            identifiers: request.identifiers.clone(),
            lifecycle: IssueLifecycle::OrderIntentSaved,
            submitted_replaces: None,
            order: None,
            authorizations: Vec::new(),
            next_poll_at: None,
            poll_wait_source: None,
            revocation: crate::revocation::RevocationRecord::default(),
            renewal: None,
            renewal_retry: None,
        }
    };
    let saved = record_profile(Some("shortlived"));
    let account = crate::account::AccountRecord {
        key_algorithm: crate::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        user_agent: None,
        times: crate::account::AccountTimes::default(),
        account_id: "stable".into(),
        directory_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/directory")
            .unwrap(),
        key_thumbprint: "A".repeat(43),
        lifecycle: aster_acme_core::account::AccountLifecycle::Active {
            url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/acct/1").unwrap(),
        },
        contacts: Vec::new(),
        server_contacts: None,
        last_status: Some(aster_acme_core::protocol::AccountStatus::Valid),
        accepted_terms_url: None,
        preferred_profile: None,
        auto_accept_terms_updates: false,
    };
    assert!(saved.matches_unfinished_request(
        &definition(Some("shortlived")),
        &account,
        time::OffsetDateTime::from_unix_timestamp(1_800_000_001).unwrap()
    ));
    assert!(!saved.matches_unfinished_request(
        &definition(None),
        &account,
        time::OffsetDateTime::from_unix_timestamp(1_800_000_001).unwrap()
    ));
}

#[test]
fn initial_record_and_identities_follow_the_request_and_account() {
    let request = IssueRequest {
        name: CertificateName::new("web").unwrap(),
        identifiers: vec![Identifier::Dns(DnsIdentifier::new("example.com").unwrap())],
        key_algorithm: crate::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        account_name: "default".into(),
        challenge: crate::challenge::ChallengeKind::Http01,
        solver_id: "webroot".into(),
        solver_config: serde_json::json!({"root": "/srv"}),
        profile: None,
        chain_selection: None,
    };
    let directory = aster_acme_protocol::url::AcmeUrl::new("https://ca.example/dir").unwrap();
    let mut account = crate::account::AccountRecord::pending(
        directory.clone(),
        crate::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        "T".repeat(43),
    );
    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    // An unregistered account has no kid to sign the order with.
    assert!(IssueRecord::initial(request.clone(), &account, "op".into(), None, now).is_err());
    account.lifecycle = aster_acme_core::account::AccountLifecycle::Active {
        url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/a/1").unwrap(),
    };
    let record = IssueRecord::initial(request, &account, "op".into(), None, now).unwrap();
    assert!(matches!(record.lifecycle, IssueLifecycle::Planned));
    assert_eq!(record.directory, directory);
    assert_eq!(record.account_id, account.account_id);
    assert_eq!(record.created_at, now);

    // The key algorithm is fixed per generation, never per definition.
    let mut other = record.clone();
    other.key_algorithm = crate::crypto::key_algorithm::KeyAlgorithm::Ed25519;
    assert_eq!(other.definition_identity(), record.definition_identity());
    assert_ne!(other.generation_identity(), record.generation_identity());
    let mut other = record.clone();
    other.created_at += time::Duration::seconds(1);
    assert_eq!(other.definition_identity(), record.definition_identity());
    assert_ne!(other.generation_identity(), record.generation_identity());
    let mut other = record.clone();
    other.solver_config = serde_json::json!({"root": "/var/www"});
    assert_ne!(other.definition_identity(), record.definition_identity());
    assert_ne!(other.generation_identity(), record.generation_identity());
    // Mutable progress never changes either identity.
    let mut other = record.clone();
    other.lifecycle = crate::issuance::IssueLifecycle::Authorizing {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };

    assert_eq!(other.generation_identity(), record.generation_identity());
}

#[test]
fn checkpoint_enum_spellings() {
    use aster_acme_core::workflow::SubmissionState;
    for (value, expected) in [
        (SubmissionState::NotSubmitted, "not_submitted"),
        (SubmissionState::Submitted, "submitted"),
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), expected);
        assert_eq!(
            toml::Value::try_from(value).unwrap().as_str(),
            Some(expected)
        );
    }
    for (value, expected) in [
        (PollWaitSource::RetryAfter, "retry_after"),
        (PollWaitSource::LocalInterval, "local_interval"),
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), expected);
        assert_eq!(
            toml::Value::try_from(value).unwrap().as_str(),
            Some(expected)
        );
    }
}
