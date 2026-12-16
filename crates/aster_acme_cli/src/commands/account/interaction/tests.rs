use crate::commands::account::interaction::*;
use std::collections::VecDeque;

mod profile_choice;
mod update_scope;

struct Prompts {
    answers: VecDeque<bool>,
    address: Option<String>,
    selections: VecDeque<usize>,
    messages: Vec<String>,
}

impl RegistrationPrompts for Prompts {
    fn confirm(&mut self, message: &str) -> CliResult<bool> {
        self.messages.push(message.to_owned());
        self.answers
            .pop_front()
            .ok_or_else(|| Box::new(Canceled) as Box<dyn std::error::Error>)
    }
    fn email(&mut self) -> CliResult<String> {
        self.address
            .take()
            .ok_or_else(|| Box::new(Canceled) as Box<dyn std::error::Error>)
    }
    fn select(&mut self, message: &str, _choices: &[String], _default: usize) -> CliResult<usize> {
        self.messages.push(message.to_owned());
        self.selections
            .pop_front()
            .ok_or_else(|| Box::new(Canceled) as Box<dyn std::error::Error>)
    }
}

fn prompts(answers: &[bool], email: Option<&str>) -> Prompts {
    Prompts {
        answers: answers.iter().copied().collect(),
        address: email.map(str::to_owned),
        selections: VecDeque::new(),
        messages: vec![],
    }
}

#[test]
fn contact_replacement_requires_explicit_clear_and_noninteractive_input() {
    assert!(replacement_contacts(vec![], false, false, &mut prompts(&[], None)).is_err());
    assert!(
        replacement_contacts(
            vec!["a@example.org".into()],
            true,
            false,
            &mut prompts(&[], None)
        )
        .is_err()
    );
    assert_eq!(
        replacement_contacts(vec![], true, false, &mut prompts(&[], None)).unwrap(),
        [] as [String; 0]
    );
    assert_eq!(
        replacement_contacts(
            vec!["a@example.org".into()],
            false,
            false,
            &mut prompts(&[], None)
        )
        .unwrap(),
        ["mailto:a@example.org"]
    );
    assert_eq!(
        replacement_contacts(
            vec![],
            false,
            true,
            &mut prompts(&[], Some("b@example.org"))
        )
        .unwrap(),
        ["mailto:b@example.org"]
    );
    assert!(
        replacement_contacts(vec![], false, true, &mut prompts(&[], None))
            .unwrap_err()
            .is::<Canceled>()
    );
}

#[test]
fn optional_contact_skip_accept_validate_and_cancel() {
    let mut options = RegistrationOptions::default();
    let mut no = prompts(&[false], None);
    assert!(!contact(&mut options, true, &mut no).unwrap());
    assert_eq!(options.contacts, Vec::<String>::new());
    let mut yes = prompts(&[true], Some("you@example.com"));
    assert!(contact(&mut options, true, &mut yes).unwrap());
    assert_eq!(options.contacts, ["mailto:you@example.com"]);
    assert!(!contact(&mut options, true, &mut prompts(&[], None)).unwrap());
    for email in [None, Some("invalid")] {
        assert!(
            contact(
                &mut RegistrationOptions::default(),
                true,
                &mut prompts(&[true], email)
            )
            .is_err()
        );
    }
    assert!(
        contact(
            &mut RegistrationOptions::default(),
            true,
            &mut prompts(&[], None)
        )
        .unwrap_err()
        .is::<Canceled>()
    );
    assert!(
        !contact(
            &mut RegistrationOptions::default(),
            false,
            &mut prompts(&[], None)
        )
        .unwrap()
    );
}

#[test]
fn terms_require_explicit_consent_for_the_current_url() {
    let current = "https://ca.example/terms/v2".to_owned();
    let old = "https://ca.example/terms/v1".to_owned();
    let mut options = RegistrationOptions::default();
    let mut yes = prompts(&[true], None);
    terms(&mut options, Some(&current), Some(&old), true, &mut yes).unwrap();
    assert!(options.terms_accepted);
    assert!(yes.messages[0].contains(current.as_str()));
    for accepted in [None, Some(&old)] {
        assert!(
            terms(
                &mut RegistrationOptions::default(),
                Some(&current),
                accepted,
                true,
                &mut prompts(&[false], None)
            )
            .unwrap_err()
            .is::<Canceled>()
        );
        assert!(
            terms(
                &mut RegistrationOptions::default(),
                Some(&current),
                accepted,
                false,
                &mut prompts(&[], None)
            )
            .unwrap_err()
            .is::<AccountError>()
        );
    }
    terms(
        &mut RegistrationOptions::default(),
        Some(&current),
        Some(&current),
        true,
        &mut prompts(&[], None),
    )
    .unwrap();
    terms(
        &mut options,
        Some(&current),
        None,
        false,
        &mut prompts(&[], None),
    )
    .unwrap();
    terms(
        &mut RegistrationOptions::default(),
        None,
        None,
        true,
        &mut prompts(&[], None),
    )
    .unwrap();
    assert!(
        terms(
            &mut RegistrationOptions::default(),
            Some(&current),
            None,
            true,
            &mut prompts(&[], None)
        )
        .unwrap_err()
        .is::<Canceled>()
    );
}

#[test]
fn yes_never_prompts_or_grants_future_consent_even_on_a_terminal() {
    let current = "https://ca.example/terms/v2".to_owned();
    for interactive in [false, true] {
        let mut options = RegistrationOptions {
            terms_accepted: true,
            ..RegistrationOptions::default()
        };
        let mut never_prompt = prompts(&[], None);
        auto_accept_terms_updates(
            &mut options,
            Some(&current),
            false,
            interactive,
            true,
            &mut never_prompt,
        )
        .unwrap();
        assert!(!options.auto_accept_terms_updates);
        assert_eq!(never_prompt.messages.len(), 0);
    }
    let mut explicit = RegistrationOptions {
        auto_accept_terms_updates: true,
        ..RegistrationOptions::default()
    };
    auto_accept_terms_updates(
        &mut explicit,
        Some(&current),
        false,
        true,
        true,
        &mut prompts(&[], None),
    )
    .unwrap();
    assert!(explicit.auto_accept_terms_updates);
}

#[test]
fn auto_accept_terms_requires_explicit_interactive_yes() {
    let current = "https://ca.example/terms/v2".to_owned();
    let mut options = RegistrationOptions::default();
    auto_accept_terms_updates(
        &mut options,
        Some(&current),
        false,
        true,
        false,
        &mut prompts(&[false], None),
    )
    .unwrap();
    assert!(!options.auto_accept_terms_updates);
    auto_accept_terms_updates(
        &mut options,
        Some(&current),
        false,
        true,
        false,
        &mut prompts(&[true], None),
    )
    .unwrap();
    assert!(options.auto_accept_terms_updates);
    auto_accept_terms_updates(
        &mut RegistrationOptions::default(),
        Some(&current),
        false,
        false,
        false,
        &mut prompts(&[], None),
    )
    .unwrap();
    let mut already = prompts(&[], None);
    auto_accept_terms_updates(
        &mut RegistrationOptions::default(),
        Some(&current),
        true,
        true,
        false,
        &mut already,
    )
    .unwrap();
}
