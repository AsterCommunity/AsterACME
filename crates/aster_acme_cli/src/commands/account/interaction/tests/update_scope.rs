use crate::commands::account::interaction::*;
use std::collections::VecDeque;

/// Records the presented choices so the displayed order stays pinned to
/// the index-to-scope mapping.
struct RecordingPrompts {
    selections: VecDeque<usize>,
    menus: Vec<Vec<String>>,
}

impl RegistrationPrompts for RecordingPrompts {
    fn confirm(&mut self, message: &str) -> CliResult<bool> {
        panic!("the scope menu must not confirm: {message}");
    }
    fn email(&mut self) -> CliResult<String> {
        panic!("the scope menu must not ask for an email");
    }
    fn select(&mut self, message: &str, choices: &[String], default: usize) -> CliResult<usize> {
        assert_eq!(message, "Update which account preference?");
        assert_eq!(default, 0, "contacts stay the preselected default");
        self.menus.push(choices.to_vec());
        self.selections
            .pop_front()
            .ok_or_else(|| Box::new(Canceled) as Box<dyn std::error::Error>)
    }
}

fn prompts(selections: &[usize]) -> RecordingPrompts {
    RecordingPrompts {
        selections: selections.iter().copied().collect(),
        menus: vec![],
    }
}

#[test]
fn update_scope_menu_maps_entries_and_cancel_in_display_order() {
    let mut prompts = prompts(&[0, 1, 2, 3]);
    assert_eq!(
        update_scope_choice(&mut prompts).unwrap(),
        Some(UpdateScope::Contacts)
    );
    assert_eq!(
        update_scope_choice(&mut prompts).unwrap(),
        Some(UpdateScope::Profile)
    );
    assert_eq!(
        update_scope_choice(&mut prompts).unwrap(),
        Some(UpdateScope::TermsDelegation)
    );
    assert_eq!(update_scope_choice(&mut prompts).unwrap(), None);
    for menu in &prompts.menus {
        assert_eq!(
            menu,
            &[
                "Contact addresses",
                "Default certificate profile",
                "Automatic terms updates",
                "Cancel"
            ]
        );
    }
}

#[test]
fn update_scope_menu_maps_only_the_three_scopes() {
    let mut prompts = prompts(&[4, usize::MAX]);
    assert_eq!(update_scope_choice(&mut prompts).unwrap(), None);
    assert_eq!(update_scope_choice(&mut prompts).unwrap(), None);
}

#[test]
fn update_scope_menu_cancels_when_the_prompt_does() {
    let mut prompts = prompts(&[]);
    assert!(
        update_scope_choice(&mut prompts)
            .unwrap_err()
            .is::<Canceled>()
    );
}
