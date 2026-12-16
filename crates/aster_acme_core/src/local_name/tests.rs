//! Portable component and local identifier boundaries.
use crate::local_name::*;
#[test]
fn device_names_path_escapes_and_nonportable_characters_are_rejected() {
    for value in [
        "",
        ".",
        "..",
        "CON",
        "con.pem",
        "NUL",
        "LPT1",
        "COM9.txt",
        "a.",
        "a/b",
        "a\\b",
        "a:b",
        "*.example.com",
        "a ",
    ] {
        assert!(!valid_component(value), "{value}");
    }
    for value in [
        "default",
        "example.com",
        "wildcard-example.com",
        "cert-con.example",
        ".generation",
        "COM10",
    ] {
        assert!(valid_component(value), "{value}");
    }
}

#[test]
fn local_ids_share_one_rule_for_every_kind() {
    fn check<K: LocalIdKind + std::fmt::Debug>() {
        for valid in [
            "a".to_owned(),
            "Prod-1_b".to_owned(),
            "x".repeat(64),
            "COM10".into(),
        ] {
            let id: LocalId<K> = valid.parse().unwrap();
            assert_eq!(id.as_str(), valid);
            assert_eq!(serde_json::to_value(&id).unwrap(), serde_json::json!(valid));
        }
        for invalid in [
            String::new(),
            "x".repeat(65),
            "has space".into(),
            "dot.name".into(),
            "CON".into(),
            "nul".into(),
            "LPT1".into(),
        ] {
            let refused = invalid.parse::<LocalId<K>>().unwrap_err();
            assert!(refused.to_string().starts_with(K::NAME), "{invalid:?}");
            assert!(serde_json::from_value::<LocalId<K>>(serde_json::json!(invalid)).is_err());
        }
    }
    check::<Account>();
    check::<Provider>();
    check::<Deployment>();
}
