//! The same seven inputs serialized with `write_selection` at v0.1.0-alpha.2,
//! alpha.3 and alpha.4 produced identical bytes per method. Keep one copy of each.
use crate::issuance::{
    SavedSolver, ValidationMethod, provider_referenced, selection, write_selection,
};
use crate::state_file::StateDirectory;
use std::fs;

#[test]
fn released_solver_definitions_round_trip_without_changing_bytes_or_profile_ownership() {
    let dir = tempfile::tempdir().unwrap();
    let slot = dir.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let state = StateDirectory::open(&slot).unwrap();
    for &method in ValidationMethod::ALL {
        let golden = match method {
            ValidationMethod::DnsProvider => {
                include_str!("fixtures/released_solvers/dns_provider.toml")
            }
            ValidationMethod::DnsPersist => {
                include_str!("fixtures/released_solvers/dns_persist.toml")
            }
            ValidationMethod::ManualDns => {
                include_str!("fixtures/released_solvers/manual_dns.toml")
            }
            ValidationMethod::ManualHttp => {
                include_str!("fixtures/released_solvers/manual_http.toml")
            }
            ValidationMethod::Webroot => include_str!("fixtures/released_solvers/webroot.toml"),
            ValidationMethod::Standalone => {
                include_str!("fixtures/released_solvers/standalone.toml")
            }
            ValidationMethod::TlsAlpn => include_str!("fixtures/released_solvers/tls_alpn.toml"),
        }
        .replace("\r\n", "\n");
        state.atomic_write("cert.toml", golden.as_bytes()).unwrap();
        let config = selection(&slot).unwrap();
        let cert = &config.cert;
        assert_eq!(cert.solver_id, method.as_str());
        assert_eq!(cert.challenge, method.kind());
        let expected = if method == ValidationMethod::DnsProvider {
            SavedSolver::DnsProvider(Some("prod".parse().unwrap()))
        } else {
            SavedSolver::Other
        };
        assert_eq!(
            SavedSolver::of(&cert.solver_id, &cert.solver_config),
            expected
        );
        assert_eq!(
            provider_referenced(dir.path(), "prod").unwrap(),
            method == ValidationMethod::DnsProvider
        );
        assert!(!provider_referenced(dir.path(), "other").unwrap());
        write_selection(&slot, &config).unwrap();
        assert_eq!(
            fs::read_to_string(slot.join("cert.toml")).unwrap(),
            golden,
            "{method}"
        );
    }
}
