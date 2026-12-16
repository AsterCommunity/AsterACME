//! JSON output of every provider report, recorded before the report became an
//! enum (#97): machine output must stay byte-for-byte the same.
use crate::commands::provider::{
    render::render,
    report::{CleanupView, ProfileView, ProviderReport},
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
    let base = |operation| ProviderReport {
        backends: Vec::new(),
        operation,
        profiles: Vec::new(),
        removed: None,
        cleanup: Vec::new(),
        cancelled: false,
        incomplete: false,
    };
    vec![
        (
            "backends",
            ProviderReport {
                backends: crate::commands::provider::runtime::registry()
                    .unwrap()
                    .descriptors(),
                ..base("backends")
            },
        ),
        (
            "listed",
            ProviderReport {
                profiles: vec![profile(), profile()],
                ..base("listed")
            },
        ),
        ("listed-empty", base("listed")),
        (
            "shown",
            ProviderReport {
                profiles: vec![profile()],
                ..base("shown")
            },
        ),
        (
            "added",
            ProviderReport {
                profiles: vec![profile()],
                ..base("added")
            },
        ),
        (
            "updated",
            ProviderReport {
                profiles: vec![profile()],
                ..base("updated")
            },
        ),
        (
            "removed",
            ProviderReport {
                removed: Some("prod".into()),
                ..base("removed")
            },
        ),
        ("cleanup-none", base("cleanup")),
        (
            "cleanup-complete",
            ProviderReport {
                cleanup: vec![entry(true), entry(false)],
                ..base("cleanup")
            },
        ),
        (
            "cleanup-cancelled",
            ProviderReport {
                cleanup: vec![entry(true)],
                cancelled: true,
                ..base("cleanup")
            },
        ),
        (
            "cleanup-incomplete",
            ProviderReport {
                cleanup: vec![entry(false)],
                cancelled: true,
                incomplete: true,
                ..base("cleanup")
            },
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
