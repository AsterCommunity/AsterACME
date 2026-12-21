//! Saved spellings of every validation method, recorded before the method
//! became a `str_enum!` (#97/#108): `cert.toml` `solver_id` stays byte-for-byte.
use aster_acme_cli_storage::issuance::ValidationMethod;
use clap::ValueEnum as _;

#[derive(serde::Serialize)]
struct Field {
    value: ValidationMethod,
}

#[test]
fn validation_method_spellings_match_the_recorded_fixture() {
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("method_golden.json")).unwrap();
    let actual = ValidationMethod::value_variants()
        .iter()
        .map(|method| {
            serde_json::json!({
                "variant": format!("{method:?}"),
                "json": serde_json::to_string(method).unwrap(),
                "toml": toml::to_string(&Field { value: *method }).unwrap(),
                "id": method.as_str(),
                "cli": method.to_possible_value().unwrap().get_name(),
            })
        })
        .collect::<Vec<_>>();
    let actual = serde_json::Value::Array(actual);
    if actual != expected {
        println!("{}", serde_json::to_string_pretty(&actual).unwrap());
        panic!("validation method spellings changed");
    }
}

#[test]
fn cli_and_storage_share_every_solver_spelling() {
    use aster_acme_cli_storage::issuance::SavedSolver;
    for &method in ValidationMethod::ALL {
        let value = method.to_possible_value().unwrap();
        assert_eq!(value.get_name(), method.as_str());
        assert!(value.get_help().is_some());
        assert_eq!(method.as_str().parse::<ValidationMethod>().unwrap(), method);
        let solver = SavedSolver::of(
            method.as_str(),
            &serde_json::json!({"provider_instance_id":"prod"}),
        );
        assert_eq!(
            solver.uses_profile("prod"),
            method == ValidationMethod::DnsProvider
        );
    }
}
