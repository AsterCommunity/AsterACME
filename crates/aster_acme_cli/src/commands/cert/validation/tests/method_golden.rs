//! Saved spellings of every validation method, recorded before the method
//! became a `str_enum!` (#97/#108): `cert.toml` `solver_id` stays byte-for-byte.
use crate::commands::cert::validation::ValidationMethod;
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
                "id": method.id(),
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
