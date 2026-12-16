mod wire;
use crate::renewal::*;

#[test]
fn discovered_paths_queries_and_identifier_boundaries() {
    for endpoint in ["https://ca.example/custom", "https://ca.example/custom/"] {
        assert_eq!(
            information_url(&AcmeUrl::new(endpoint).unwrap(), "aYhb.AIdlQyE")
                .unwrap()
                .as_str(),
            "https://ca.example/custom/aYhb.AIdlQyE"
        );
    }
    assert_eq!(
        information_url(
            &AcmeUrl::new("https://ca.example/custom?tenant=1").unwrap(),
            "a.b"
        )
        .unwrap()
        .as_str(),
        "https://ca.example/custom/a.b?tenant=1"
    );
    for id in ["", "a", ".a", "a.", "a.b.c", "a../b", "a.b=", "a.b?x"] {
        assert!(information_url(&AcmeUrl::new("https://ca.example/ari").unwrap(), id).is_err());
    }
}
