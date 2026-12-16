use crate::common::output::*;
#[test]
fn tips_style_only_the_label_and_plain_output_remains_copyable() {
    assert_eq!(
        tips("Use cert show <NAME>.", false),
        "Tips: Use cert show <NAME>."
    );
    assert_eq!(
        tips("Use cert show <NAME>.", true),
        "\x1b[34mTips:\x1b[0m Use cert show <NAME>."
    );
    assert!(!tips("bad\x1b[2J", false).contains('\x1b'));
    assert_eq!(
        field("Requested:", "2026-11-10 17:01:10 UTC", false),
        "  Requested:                 2026-11-10 17:01:10 UTC"
    );
}
#[test]
fn details_and_confirmation_align_values_without_coloring_or_modifying_the_values() {
    let fields = [
        field("CA:", "https://ca.example/directory", false),
        field(
            "First registered locally:",
            "2026-11-10 17:01:10 UTC",
            false,
        ),
    ];
    assert_eq!(fields[0].find("https://"), fields[1].find("2026-"));
    let message = "Permanently deactivate account\n  Name: default\n  CA: https://ca.example/directory\n\nThis cannot be undone.";
    let colored = confirmation(message, true);
    assert!(colored.contains("\x1b[1;33mPermanently"));
    assert!(colored.contains("\x1b[36mName:\x1b[0m"));
    assert!(colored.contains("\x1b[33mThis cannot be undone."));
    let plain = confirmation(message, false);
    assert!(!plain.contains('\x1b'));
    assert!(plain.contains("https://ca.example/directory"));
}
#[test]
fn palette_has_one_encoding_boundary_and_plain_never_emits_escape_sequences() {
    for (style, code) in [
        (Style::Red, "31"),
        (Style::Green, "32"),
        (Style::Yellow, "33"),
        (Style::Blue, "34"),
        (Style::Cyan, "36"),
        (Style::BoldRed, "1;31"),
        (Style::BoldGreen, "1;32"),
        (Style::BoldYellow, "1;33"),
        (Style::BoldCyan, "1;36"),
    ] {
        assert_eq!(
            styled("value", style, true),
            format!("\x1b[{code}mvalue\x1b[0m")
        );
        assert_eq!(styled("value", style, false), "value");
    }
    assert_eq!(styled("value", Style::Plain, true), "value");
}

#[test]
fn directional_controls_are_visible_and_normal_unicode_remains_readable() {
    assert_eq!(
        crate::common::output::safe("错误\u{202e}abc\u{2069}"),
        "错误\\u{202e}abc\\u{2069}"
    );
}
