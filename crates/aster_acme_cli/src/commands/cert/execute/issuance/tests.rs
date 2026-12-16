use crate::commands::cert::execute::issuance::select_profile;
use std::collections::BTreeMap;

#[test]
fn profile_menu_keeps_default_first_and_preselects_the_account_profile() {
    let advertised = BTreeMap::from([
        ("baseline".into(), String::new()),
        ("shortlived".into(), "Short\nlifetime".into()),
    ]);
    for (index, expected) in [(0, None), (1, Some("baseline")), (2, Some("shortlived"))] {
        let choice = select_profile(&advertised, Some("shortlived"), |labels, default| {
            assert_eq!(
                labels,
                [
                    "(no default; the CA default applies)",
                    "baseline",
                    "shortlived — Short\\nlifetime"
                ]
            );
            assert_eq!(default, 2);
            Ok(Some(index))
        })
        .unwrap();
        assert_eq!(choice.as_deref(), expected);
    }
    let cancelled = select_profile(&advertised, Some("not advertised"), |_, default| {
        assert_eq!(default, 0);
        Ok(None)
    })
    .unwrap_err();
    assert!(cancelled.is::<crate::common::terminal::Canceled>());
}
