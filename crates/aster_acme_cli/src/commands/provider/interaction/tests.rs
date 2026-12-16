use crate::commands::provider::{
    args::AddArgs,
    interaction::{Prompts, complete_add},
};
use crate::common::{args::LocalArgs, error::CliResult, terminal::Canceled};
use std::collections::VecDeque;

#[derive(Default)]
struct Inputs {
    answers: VecDeque<String>,
    asked: Vec<String>,
    invalid: Vec<String>,
}
impl Prompts for Inputs {
    fn select(&mut self, _: &str, _: &[String]) -> CliResult<usize> {
        Ok(0)
    }
    fn review(
        &mut self,
        _: &str,
        _: &std::path::Path,
        _: &aster_acme_cli_storage::provider::ProviderProfile,
    ) -> CliResult<()> {
        panic!("add must not open the editor");
    }
    fn text(&mut self, message: &str, _: bool) -> CliResult<String> {
        self.asked.push(message.into());
        self.answers
            .pop_front()
            .ok_or_else(|| Box::new(Canceled) as Box<dyn std::error::Error>)
    }
    fn invalid(&mut self, message: &str) {
        self.invalid.push(message.into());
    }
}
fn args() -> AddArgs {
    AddArgs {
        ttl_seconds: None,
        name: None,
        exec: None,
        backend: None,
        settings_file: None,
        custom: serde_json::Map::new(),
        args: vec!["script.py".into()],
        allowed_zones: vec!["example.com".into()],
        local: LocalArgs::default(),
    }
}
#[test]
fn add_collects_missing_fields_retries_invalid_inputs_and_preserves_options() {
    let executable = std::env::current_exe().unwrap();
    let mut args = args();
    let mut inputs = Inputs {
        answers: [
            String::new(),
            "../bad".into(),
            "taken".into(),
            "new".into(),
            "relative/path".into(),
            executable.to_string_lossy().into_owned(),
        ]
        .into(),
        ..Inputs::default()
    };
    complete_add(&mut args, &["taken".into()], true, &mut inputs).unwrap();
    assert_eq!(args.name.as_deref(), Some("new"));
    assert_eq!(args.exec, Some(executable));
    assert_eq!(inputs.invalid.len(), 4);
    assert_eq!(args.args, ["script.py"]);
    assert_eq!(args.allowed_zones, ["example.com"]);
    for interactive in [false, true] {
        complete_add(&mut args, &[], interactive, &mut Inputs::default()).unwrap();
    }
}
#[test]
fn add_requires_missing_fields_in_automation_and_cancellation_has_no_writes() {
    for name in [None, Some("new".into())] {
        let mut args = args();
        args.name = name;
        let mut inputs = Inputs::default();
        assert!(complete_add(&mut args, &[], false, &mut inputs).is_err());
        assert_eq!(inputs.asked, Vec::<String>::new());
        assert!(
            complete_add(&mut args, &[], true, &mut inputs)
                .unwrap_err()
                .is::<Canceled>()
        );
    }
    let mut args = args();
    args.name = Some("taken".into());
    let mut inputs = Inputs::default();
    assert!(complete_add(&mut args, &["taken".into()], true, &mut inputs).is_err());
    assert_eq!(inputs.asked, Vec::<String>::new());
    args.name = None;
    args.exec = Some("relative".into());
    assert!(complete_add(&mut args, &[], true, &mut inputs).is_err());
    assert_eq!(inputs.asked, Vec::<String>::new());
}

#[test]
fn executable_validation_rejects_missing_files_directories_and_unix_nonexecutables() {
    let root = tempfile::tempdir().unwrap();
    assert!(crate::commands::provider::execute::validate_executable(root.path()).is_err());
    assert!(
        crate::commands::provider::execute::validate_executable(&root.path().join("missing"))
            .is_err()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let file = root.path().join("not-executable");
        std::fs::write(&file, "fixture").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(crate::commands::provider::execute::validate_executable(&file).is_err());
    }
}
#[test]
fn generic_text_fields_keep_raw_values_and_enforce_required_values() {
    use crate::commands::provider::interaction::parse_field;
    use aster_acme_dns::backend::{ConfigField, ConfigFieldKind};
    let field = ConfigField {
        name: "field",
        label: "Field",
        required: true,
        sensitive: false,
        kind: ConfigFieldKind::Text,
    };
    assert_eq!(
        parse_field(&field, "raw text").unwrap(),
        Some(serde_json::json!("raw text"))
    );
    assert!(parse_field(&field, "").is_err());
    assert!(
        parse_field(
            &ConfigField {
                required: false,
                ..field
            },
            ""
        )
        .unwrap()
        .is_none()
    );
}
