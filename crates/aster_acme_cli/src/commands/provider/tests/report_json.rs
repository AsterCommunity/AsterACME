//! JSON output of every provider report, recorded before the report became an
//! enum (#97): machine output must stay byte-for-byte the same.
use crate::commands::provider::{
    render::render,
    report::{CleanupStatus, CleanupView, ProfileView, ProviderReport},
};
use crate::common::session::Format;

fn profile() -> ProfileView {
    ProfileView {
        ttl_seconds: 120.into(),
        backend_id: "cloudflare".into(),
        backend_config_version: 1,
        name: "prod".into(),
        profile_path: "/data/providers/prod.toml".into(),
        executable: "".into(),
        args: Vec::new(),
        allowed_zones: vec!["example.com".into()],
        profile_version: 1,
        custom_values: "<redacted: 1 value(s)>".into(),
    }
}

fn entry(completed: bool) -> CleanupView {
    CleanupView {
        certificate: "web".into(),
        operation: "op".into(),
        completed,
        error: (!completed).then(|| "provider failed".into()),
    }
}

fn json(report: &ProviderReport) -> String {
    render(
        report,
        Format {
            json: true,
            color: false,
        },
    )
    .unwrap()
}

fn reports() -> Vec<(&'static str, ProviderReport)> {
    let cleanup = |entries, status| ProviderReport::Cleanup { entries, status };
    vec![
        (
            "backends",
            // Built-in backends depend on cargo features; ADPP is always compiled.
            ProviderReport::Backends(
                crate::commands::provider::runtime::registry()
                    .unwrap()
                    .descriptors()
                    .into_iter()
                    .filter(|backend| backend.id == aster_acme_dns::backend::ADPP_BACKEND_ID)
                    .collect(),
            ),
        ),
        ("listed", ProviderReport::Listed(vec![profile(), profile()])),
        ("listed-empty", ProviderReport::Listed(Vec::new())),
        ("shown", ProviderReport::Shown(Box::new(profile()))),
        ("added", ProviderReport::Added(Box::new(profile()))),
        ("updated", ProviderReport::Updated(Box::new(profile()))),
        ("removed", ProviderReport::Removed("prod".into())),
        ("cleanup-none", cleanup(Vec::new(), CleanupStatus::Complete)),
        (
            "cleanup-complete",
            cleanup(vec![entry(true), entry(false)], CleanupStatus::Complete),
        ),
        (
            "cleanup-cancelled",
            cleanup(vec![entry(true)], CleanupStatus::Cancelled),
        ),
        (
            "cleanup-incomplete",
            cleanup(vec![entry(false)], CleanupStatus::Incomplete),
        ),
    ]
}

#[test]
fn provider_json_output_matches_the_recorded_snapshot() {
    let expected: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(include_str!("report_json.json")).unwrap();
    let actual = reports()
        .into_iter()
        .map(|(name, report)| (name.to_owned(), serde_json::Value::String(json(&report))))
        .collect::<serde_json::Map<_, _>>();
    if actual != expected {
        println!("{}", serde_json::to_string_pretty(&actual).unwrap());
        panic!("provider JSON output changed");
    }
}

#[test]
fn backend_json_derives_executable_from_the_mutation_model() {
    // A literal descriptor, so the check does not depend on which vendors are compiled.
    let descriptor = |mutation_model| aster_acme_dns::backend::BackendDescriptor {
        id: "com.example.dns.test",
        label: "Test",
        config_version: 1,
        mutation_model,
        fields: &[],
    };
    for (mutation_model, executable) in [
        (
            aster_acme_dns::backend::MutationModel::IndividualRecords,
            false,
        ),
        (
            aster_acme_dns::backend::MutationModel::BestEffortRrsets,
            false,
        ),
        (
            aster_acme_dns::backend::MutationModel::ExternalProtocol,
            true,
        ),
    ] {
        let report = ProviderReport::Backends(vec![descriptor(mutation_model)]);
        let output: serde_json::Value = serde_json::from_str(&json(&report)).unwrap();
        assert_eq!(
            output["backends"][0]["executable"], executable,
            "{mutation_model:?}"
        );
    }
}
