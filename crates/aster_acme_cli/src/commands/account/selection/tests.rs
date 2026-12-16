use crate::commands::account::selection::*;
use crate::common::terminal::Canceled;
use aster_acme_protocol::url::AcmeUrl;
use std::collections::VecDeque;

#[derive(Default)]
struct Prompts {
    selected: usize,
    registration_action: usize,
    messages: Vec<String>,
    answers: VecDeque<String>,
    shown: Vec<String>,
    errors: usize,
    default: usize,
}

impl SelectionPrompts for Prompts {
    fn choose(&mut self, message: &str, choices: Vec<String>, default: usize) -> CliResult<usize> {
        self.messages.push(message.to_owned());
        if message == "Register an account:" {
            return Ok(self.registration_action);
        }
        self.shown = choices;
        self.default = default;
        Ok(self.selected)
    }
    fn text(&mut self, _message: &str, _default: &str) -> CliResult<String> {
        self.answers
            .pop_front()
            .ok_or_else(|| Box::new(Canceled) as Box<dyn std::error::Error>)
    }
    fn invalid(&mut self, _message: &str) {
        self.errors += 1;
    }
}

fn accounts() -> Vec<LocalAccount> {
    vec![
        LocalAccount {
            key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
            key_rotation: None,
            times: aster_acme::account::AccountTimes::default(),
            name: "pending".into(),
            directory: AcmeUrl::new("https://first.example/directory").unwrap(),
            usable: false,
            state: aster_acme_core::account::AccountRecordState::RegistrationPending,
            last_status: None,
            deactivation: aster_acme_core::account::DeactivationState::NotRequested,
        },
        LocalAccount {
            key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
            key_rotation: None,
            times: aster_acme::account::AccountTimes::default(),
            name: "work".into(),
            directory: AcmeUrl::new("https://other.example/directory").unwrap(),
            usable: true,
            state: aster_acme_core::account::AccountRecordState::Registered,
            last_status: None,
            deactivation: aster_acme_core::account::DeactivationState::NotRequested,
        },
    ]
}

#[test]
fn shared_modes_filter_choices_and_select_defaults_without_changing_ca() {
    for mode in [Mode::Register, Mode::Existing] {
        let mut options = AccountArgs::default();
        let mut prompts = Prompts {
            selected: 1,
            registration_action: 1,
            ..Prompts::default()
        };
        resolve(
            &mut options,
            mode,
            &accounts(),
            Some("work"),
            None,
            true,
            &mut prompts,
        )
        .unwrap();
        assert_eq!(options.selection.name.as_deref(), Some("work"));
        assert_eq!(options.selection.ca_directory, None);
        assert_eq!(prompts.default, 1);
        assert!(prompts.shown[1].contains("work"));
        assert!(!prompts.shown[1].contains("https://"));
        match mode {
            Mode::Register => assert_eq!(
                prompts.messages,
                ["Register an account:", "Choose an existing account:"]
            ),
            Mode::Existing => assert_eq!(prompts.messages, ["Choose an existing account:"]),
            Mode::Registered | Mode::Operation(_) => panic!("not part of this test case"),
        }
    }
    let mut options = AccountArgs::default();
    let mut prompts = Prompts::default();
    resolve(
        &mut options,
        Mode::Registered,
        &accounts(),
        Some("pending"),
        None,
        true,
        &mut prompts,
    )
    .unwrap();
    assert_eq!(options.selection.name.as_deref(), Some("work"));
    assert_eq!(prompts.shown.len(), 1);
    let mut options = AccountArgs {
        selection: crate::common::context::AccountSelection {
            ca_directory: Some("https://first.example/directory".into()),
            ..Default::default()
        },
        ..AccountArgs::default()
    };
    assert!(
        resolve(
            &mut options,
            Mode::Registered,
            &accounts(),
            None,
            None,
            true,
            &mut Prompts::default()
        )
        .is_err()
    );
}

#[test]
fn create_retries_bad_duplicate_names_and_bad_urls_without_overwriting_identity() {
    let mut options = AccountArgs::default();
    let mut prompts = Prompts {
        selected: 0,
        answers: [
            "../bad",
            "work",
            "new",
            "bad-url",
            "https://new.example/directory",
        ]
        .map(str::to_owned)
        .into(),
        ..Prompts::default()
    };
    resolve(
        &mut options,
        Mode::Register,
        &accounts(),
        None,
        None,
        true,
        &mut prompts,
    )
    .unwrap();
    assert_eq!(options.selection.name.as_deref(), Some("new"));
    assert_eq!(
        options.selection.ca_directory.as_deref(),
        Some("https://new.example/directory")
    );
    assert_eq!(prompts.errors, 3);
    assert_eq!(prompts.messages, ["Register an account:"]);
    let mut options = AccountArgs {
        selection: crate::common::context::AccountSelection {
            ca_directory: Some("https://explicit.example/directory".into()),
            ..Default::default()
        },
        ..AccountArgs::default()
    };
    let mut prompts = Prompts {
        answers: ["new".into()].into(),
        ..Prompts::default()
    };
    resolve(
        &mut options,
        Mode::Register,
        &[],
        None,
        None,
        true,
        &mut prompts,
    )
    .unwrap();
    assert_eq!(
        options.selection.ca_directory.as_deref(),
        Some("https://explicit.example/directory")
    );
}

#[test]
fn explicit_automation_empty_lists_and_cancellation_have_no_surprise_prompts() {
    for mode in [Mode::Register, Mode::Existing, Mode::Registered] {
        let mut options = AccountArgs::default();
        resolve(
            &mut options,
            mode,
            &[],
            None,
            None,
            false,
            &mut Prompts::default(),
        )
        .unwrap();
        assert_eq!(options.selection.name, None);
        let mut explicit = AccountArgs {
            selection: crate::common::context::AccountSelection {
                name: Some("explicit".into()),
                ..Default::default()
            },
            ..AccountArgs::default()
        };
        resolve(
            &mut explicit,
            mode,
            &[],
            None,
            None,
            true,
            &mut Prompts::default(),
        )
        .unwrap();
        assert_eq!(explicit.selection.name.as_deref(), Some("explicit"));
    }
    for mode in [Mode::Existing, Mode::Registered] {
        assert!(
            resolve(
                &mut AccountArgs::default(),
                mode,
                &[],
                None,
                None,
                true,
                &mut Prompts::default()
            )
            .is_err()
        );
    }
    assert!(
        resolve(
            &mut AccountArgs::default(),
            Mode::Register,
            &[],
            None,
            None,
            true,
            &mut Prompts::default()
        )
        .unwrap_err()
        .is::<Canceled>()
    );
    let mut invalid = Prompts {
        selected: 9,
        ..Prompts::default()
    };
    assert!(
        resolve(
            &mut AccountArgs::default(),
            Mode::Existing,
            &accounts(),
            None,
            None,
            true,
            &mut invalid
        )
        .is_err()
    );
}
