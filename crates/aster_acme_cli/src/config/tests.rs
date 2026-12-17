use crate::config;
use crate::config::*;

#[tokio::test]
async fn removal_preserves_a_different_default_and_comments() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    let text = "# mine\nversion=1\n[config]\ndefault_account='other' # keep\n";
    std::fs::write(&path, text).unwrap();
    clear_removed_default(path.clone(), "personal".into())
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    clear_removed_default(path.clone(), "other".into())
        .await
        .unwrap();
    assert_eq!(load(temp.path()).await.unwrap().default_account, None);
    assert!(std::fs::read_to_string(path).unwrap().contains("# mine"));
}

#[test]
fn config_version_is_required_and_unknown_versions_are_rejected() {
    for input in ["", "version=0", "version=2", "version='1'"] {
        assert!(parse(input).is_err(), "{input}");
    }
    assert!(parse("version=1\n[config]").is_ok());
}

#[test]
fn config_rejects_invalid_semantics_and_removed_location_fields() {
    for setting in [
        "ca='unknown'",
        "ca='google'\nca_directory='https://ca.example/directory'",
        "directory='https://ca.example/directory'",
        "data_dir='./elsewhere'",
        "user_agent='legacy-global-agent'",
        "request_timeout=0",
        "request_timeout=301",
        "daemon_interval=0",
        "daemon_interval=86401",
        "default_account='../bad'",
        "ca_directory='https://ca.example/#fragment'",
        "contact=['not-an-email']",
    ] {
        assert!(
            parse(&format!("version=1\n[config]\n{setting}")).is_err(),
            "{setting}"
        );
    }
    assert_eq!(
        parse("version=1\n[config]\nca='google'").unwrap().ca,
        Some(aster_acme_protocol::directory::Provider::Google)
    );
    assert!(parse("version=1\n[config]\nca_directory='https://custom.example/directory'").is_ok());
}

#[tokio::test]
async fn targeted_edits_preserve_comments_and_serialize_concurrent_updates() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    let text = "# header\nversion=1 # schema\n\n[config]\ndefault_account = 'default' # selection\ncontact = [] # emails\nrequest_timeout=17 # keep\n";
    std::fs::write(&path, text).unwrap();
    let (a, b) = tokio::join!(
        persist(path.clone(), Some("personal".into()), None),
        persist(
            path.clone(),
            None,
            Some(vec!["mailto:you@example.com".into()])
        ),
    );
    a.unwrap();
    b.unwrap();
    let result = std::fs::read_to_string(&path).unwrap();
    let config = parse(&result).unwrap();
    assert_eq!(config.default_account.as_deref(), Some("personal"));
    assert_eq!(config.contact, ["you@example.com"]);
    for preserved in [
        "# header",
        "# schema",
        "# selection",
        "# emails",
        "request_timeout=17 # keep",
    ] {
        assert!(result.contains(preserved), "{result}");
    }
    std::fs::write(&path, "version=2").unwrap();
    assert!(
        persist(path.clone(), Some("work".into()), None)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(path).unwrap(), "version=2");
}

#[test]
fn default_directory_is_the_uniform_reverse_domain_path() {
    let expected =
        directories::ProjectDirs::from_path(std::path::PathBuf::from("com.astercosm.acme"))
            .unwrap();
    assert_eq!(default_data_dir().unwrap(), expected.config_dir());
    // Guard against the directories crate changing its layout: the path
    // must keep the uniform reverse-DNS suffix on every platform.
    #[cfg(target_os = "windows")]
    assert!(
        default_data_dir()
            .unwrap()
            .ends_with(std::path::Path::new("com.astercosm.acme").join("config"))
    );
    #[cfg(not(target_os = "windows"))]
    assert!(default_data_dir().unwrap().ends_with("com.astercosm.acme"));
}

#[test]
fn config_rejects_automatic_consent_and_secrets() {
    for input in [
        "accept_terms=true",
        "eab_key='secret'",
        "name='legacy'",
        "unexpected=1",
    ] {
        assert!(parse(input).is_err());
    }
    let config = parse("version=1\n[config]\ndefault_account='work'\nrequest_timeout=20").unwrap();
    assert_eq!(config.default_account.as_deref(), Some("work"));
}

#[tokio::test]
async fn data_directory_config_is_loaded_without_requiring_an_extra_path() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().to_path_buf();
    assert_eq!(
        config::load(&root)
            .await
            .unwrap()
            .default_account
            .as_deref(),
        Some("default")
    );
    std::fs::write(
        root.join("config.toml"),
        "version=1\n[config]\ndefault_account='work'",
    )
    .unwrap();
    assert_eq!(
        config::load(&root)
            .await
            .unwrap()
            .default_account
            .as_deref(),
        Some("work")
    );
}

#[tokio::test]
async fn generated_config_is_commented_and_existing_config_is_preserved() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let explicit = root.join("config.toml");
    let loaded = config::load(root).await.unwrap();
    assert_eq!(
        loaded.ca,
        Some(aster_acme_protocol::directory::Provider::Letsencrypt)
    );
    let generated = std::fs::read_to_string(&explicit).unwrap();
    assert!(generated.contains("# Public CA preset"));
    assert!(generated.contains("daemon_interval = 60"));
    assert!(generated.contains("Delay between resident daemon maintenance cycles"));
    assert!(!generated.contains("user_agent"));
    assert!(!generated.contains("terms_accepted ="));
    assert!(root.join("config.toml").exists());
    let custom = "# user comment\nversion=1\n[config]\ndefault_account = 'personal' # keep\n";
    std::fs::write(&explicit, custom).unwrap();
    assert_eq!(
        config::load(root).await.unwrap().default_account.as_deref(),
        Some("personal")
    );
    assert_eq!(std::fs::read_to_string(&explicit).unwrap(), custom);
    for malformed in ["bad = [", "accept_terms = true", "request_timeout = 'slow'"] {
        std::fs::write(&explicit, malformed).unwrap();
        assert!(config::load(root).await.is_err());
        assert_eq!(std::fs::read_to_string(&explicit).unwrap(), malformed);
    }
}
#[tokio::test]
async fn optional_config_fields_can_be_added_removed_and_recreated_without_panics() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    let original = "# keep header\nversion = 1\n\n[config]\n# keep request_timeout\nrequest_timeout = 17 # retained\n";
    std::fs::write(&path, original).unwrap();
    persist(
        path.clone(),
        Some("default".into()),
        Some(vec!["mailto:a@example.com".into()]),
    )
    .await
    .unwrap();
    let first = std::fs::read_to_string(&path).unwrap();
    assert!(first.contains("# keep header"));
    assert!(first.contains("request_timeout = 17 # retained"));
    assert_eq!(
        parse(&first).unwrap().default_account.as_deref(),
        Some("default")
    );
    assert_eq!(parse(&first).unwrap().contact, ["a@example.com"]);
    persist(path.clone(), Some("default".into()), None)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
    clear_removed_default(path.clone(), "default".into())
        .await
        .unwrap();
    assert_eq!(load(temp.path()).await.unwrap().default_account, None);
    default_after_registration(path.clone(), "default".into())
        .await
        .unwrap();
    assert_eq!(
        load(temp.path()).await.unwrap().default_account.as_deref(),
        Some("default")
    );
    persist(path.clone(), Some("other".into()), None)
        .await
        .unwrap();
    let selected = std::fs::read_to_string(&path).unwrap();
    default_after_registration(path.clone(), "default".into())
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), selected);
}

#[tokio::test]
async fn targeted_edits_reject_invalid_tables_and_versions_without_changing_user_text() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    for text in [
        "version=2\n[config]\n",
        "version=1\nconfig='wrong'\n",
        "version=1\n[config]\ndefault_account=7\n",
        "version=1\n[config]\ncontact='wrong'\n",
        "invalid=[",
    ] {
        std::fs::write(&path, text).unwrap();
        assert!(
            persist(path.clone(), Some("default".into()), None)
                .await
                .is_err()
        );
        assert!(
            default_after_registration(path.clone(), "default".into())
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }
}

#[tokio::test]
async fn conditional_default_and_contact_updates_keep_both_intents_under_one_lock() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    std::fs::write(&path, "version=1\n[config]\n").unwrap();
    let (default, contacts) = tokio::join!(
        default_after_registration(path.clone(), "work".into()),
        persist(
            path.clone(),
            None,
            Some(vec!["mailto:a@example.com".into()])
        )
    );
    default.unwrap();
    contacts.unwrap();
    let config = load(temp.path()).await.unwrap();
    assert_eq!(config.default_account.as_deref(), Some("work"));
    assert_eq!(config.contact, ["a@example.com"]);
}

#[test]
fn all_three_limits_have_explicit_validated_config_defaults_without_old_aliases() {
    let generated = template().to_string();
    let config = parse(&generated).unwrap();
    assert_eq!(config.request_timeout, Some(30));
    assert_eq!(config.operation_timeout, Some(600));
    assert_eq!(config.max_polls, Some(30));
    for (field, invalid) in [
        ("request_timeout", "0"),
        ("request_timeout", "301"),
        ("operation_timeout", "0"),
        ("operation_timeout", "86401"),
        ("max_polls", "0"),
        ("max_polls", "1001"),
        ("max_polls", "-1"),
        ("timeout", "30"),
        ("wait_timeout", "600"),
    ] {
        assert!(
            parse(&format!("version=1\n[config]\n{field}={invalid}\n")).is_err(),
            "{field}={invalid}"
        );
    }
}

#[test]
fn absent_and_partial_limits_deserialize_without_requiring_generated_defaults() {
    let empty = parse("version=1\n[config]\n").unwrap();
    assert_eq!(empty.request_timeout.unwrap_or(30), 30);
    assert_eq!(empty.operation_timeout.unwrap_or(600), 600);
    assert_eq!(empty.max_polls.unwrap_or(30), 30);
    for (field, expected) in [
        ("request_timeout=12", (12, 600, 30)),
        ("operation_timeout=90", (30, 90, 30)),
        ("max_polls=8", (30, 600, 8)),
    ] {
        let config = parse(&format!("version=1\n[config]\n{field}\n")).unwrap();
        assert_eq!(
            (
                config.request_timeout.unwrap_or(30),
                config.operation_timeout.unwrap_or(600),
                config.max_polls.unwrap_or(30)
            ),
            expected
        );
    }
}

#[test]
fn polling_interval_config_is_optional_bounded_and_generated_as_five_seconds() {
    assert_eq!(
        parse(&template().to_string()).unwrap().poll_interval,
        Some(5)
    );
    assert_eq!(parse("version=1\n[config]\n").unwrap().poll_interval, None);
    for value in ["0", "301", "-1", "'slow'"] {
        assert!(parse(&format!("version=1\n[config]\npoll_interval={value}\n")).is_err());
    }
    for value in [1, 5, 300] {
        assert_eq!(
            parse(&format!("version=1\n[config]\npoll_interval={value}\n"))
                .unwrap()
                .poll_interval,
            Some(value)
        );
    }
}

#[test]
fn limits_take_the_argument_then_the_config_then_the_default() {
    use std::time::Duration;
    let none = LimitOverrides::default();
    let empty = Config::default();
    assert_eq!(
        empty.limits(&none),
        Limits {
            request_timeout: Duration::from_secs(30),
            operation_timeout: Duration::from_secs(600),
            max_polls: 30,
            poll_interval: Duration::from_secs(5),
        }
    );
    let configured = Config {
        request_timeout: Some(12),
        operation_timeout: Some(45),
        max_polls: Some(7),
        poll_interval: Some(9),
        ..Config::default()
    };
    assert_eq!(
        configured.limits(&none),
        Limits {
            request_timeout: Duration::from_secs(12),
            operation_timeout: Duration::from_secs(45),
            max_polls: 7,
            poll_interval: Duration::from_secs(9),
        }
    );
    let arguments = LimitOverrides {
        request_timeout: Some(1),
        operation_timeout: Some(2),
        max_polls: Some(3),
        poll_interval: Some(4),
    };
    assert_eq!(
        configured.limits(&arguments),
        Limits {
            request_timeout: Duration::from_secs(1),
            operation_timeout: Duration::from_secs(2),
            max_polls: 3,
            poll_interval: Duration::from_secs(4),
        }
    );
}

/// `config.toml` as 0.1.0-alpha.4 generates it.
const ALPHA4: &str = r#"# Managed by aster-acme. DO NOT EDIT version.
version = 1

[config]
# Public CA preset: letsencrypt, zerossl or google.
# For a custom CA, replace ca with ca_directory = "https://ca.example/directory".
ca = "letsencrypt"

# Default local account; changed by account default.
default_account = "default"

# Single HTTP request timeout in seconds (1-300).
request_timeout = 30

# Total seconds for each certificate issue/resume/renew invocation (1-86400).
operation_timeout = 600

# Local CA polling interval in seconds (1-300); valid Retry-After takes precedence.
poll_interval = 5

# Maximum order-poll rounds per certificate invocation (1-1000).
max_polls = 30

# Delay between resident daemon maintenance cycles in seconds (1-86400).
daemon_interval = 60

# Optional default contacts, e.g. ["you@example.com"].
# Terms acceptance is supplied explicitly with --accept-terms, never stored here.
contact = []
"#;

#[tokio::test]
async fn kept_generations_default_to_five_and_out_of_range_values_stop_the_start() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    let generated = config::load(temp.path()).await.unwrap();
    assert_eq!(generated.keep_generations(), NonZeroUsize::new(5));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(
        "\n# Issued versions the daemon keeps per certificate, counting the one in use (0-1024); 0 disables cleanup.\nkeep_generations = 5\n"
    ), "{text}");
    std::fs::write(&path, ALPHA4).unwrap();
    let alpha4 = config::load(temp.path()).await.unwrap();
    assert_eq!(alpha4.keep_generations(), NonZeroUsize::new(5));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), ALPHA4);
    for (value, kept) in [("0", None), ("1", Some(1)), ("1024", Some(1024))] {
        let config = parse(&format!("version=1\n[config]\nkeep_generations={value}\n")).unwrap();
        assert_eq!(config.keep_generations().map(NonZeroUsize::get), kept);
    }
    for value in ["-1", "1025", "'five'"] {
        std::fs::write(
            &path,
            format!("version=1\n[config]\nkeep_generations={value}\n"),
        )
        .unwrap();
        assert!(
            crate::common::context::CliSettings::load(Some(temp.path()))
                .await
                .is_err(),
            "{value}"
        );
    }
}
