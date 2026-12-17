//! Shared human output policy: terminal colors, untrusted text, fields and hints.

/// Terminal palette; ANSI escape codes belong only to this rendering boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Style {
    Plain,
    Red,
    Green,
    Yellow,
    Blue,
    Cyan,
    BoldRed,
    BoldGreen,
    BoldYellow,
    BoldCyan,
}

impl Style {
    const fn ansi(self) -> &'static str {
        match self {
            Self::Plain => "",
            Self::Red => "31",
            Self::Green => "32",
            Self::Yellow => "33",
            Self::Blue => "34",
            Self::Cyan => "36",
            Self::BoldRed => "1;31",
            Self::BoldGreen => "1;32",
            Self::BoldYellow => "1;33",
            Self::BoldCyan => "1;36",
        }
    }
}

/// Labels and presentation for progress, completion and diagnostics share one mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MessageKind {
    Debug,
    Info,
    Wait,
    Success,
    Warning,
    Error,
    Done,
}
impl MessageKind {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Debug => "[DEBUG]",
            Self::Info => "[INFO]",
            Self::Wait => "[WAIT]",
            Self::Success => "[OK]",
            Self::Warning => "[WARN]",
            Self::Error => "[ERROR]",
            Self::Done => "[DONE]",
        }
    }
    pub(crate) const fn style(self) -> Style {
        match self {
            Self::Debug => Style::Blue,
            Self::Info => Style::Cyan,
            Self::Wait | Self::Warning => Style::Yellow,
            Self::Success | Self::Done => Style::BoldGreen,
            Self::Error => Style::BoldRed,
        }
    }
    pub(crate) fn badge(self, color: bool) -> String {
        styled(self.label(), self.style(), color)
    }
}

pub(crate) fn colors(terminal: bool) -> bool {
    terminal
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
}

pub(crate) fn styled(text: &str, style: Style, enabled: bool) -> String {
    if enabled && !matches!(style, Style::Plain) {
        format!("\x1b[{}m{text}\x1b[0m", style.ansi())
    } else {
        text.to_owned()
    }
}

/// Human spelling of a challenge method (`DNS-01`); the library and saved
/// files keep the lowercase wire label.
pub(crate) fn challenge_label(kind: aster_acme::challenge::ChallengeKind) -> String {
    kind.as_str().to_ascii_uppercase()
}

/// CA details and configured names are untrusted terminal text, including on errors.
pub(crate) fn safe(value: &str) -> String {
    value
        .chars()
        .flat_map(|c| {
            if c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

/// Presentation hint; paint only the label so the command text stays easy to copy.
pub(crate) fn tips(message: &str, color: bool) -> String {
    format!("{} {}", styled("Tips:", Style::Blue, color), safe(message))
}

/// Shared detail-field layout; callers can style already escaped semantic values.
pub(crate) fn field(label: &str, value: &str, color: bool) -> String {
    use unicode_width::UnicodeWidthStr;
    let padding = " ".repeat(25_usize.saturating_sub(label.width()));
    format!("  {}{padding}  {value}", styled(label, Style::Cyan, color))
}

/// Confirmation blocks share the same field alignment and warning policy as details.
pub(crate) fn confirmation(details: &str, color: bool) -> String {
    details
        .lines()
        .enumerate()
        .map(|(index, line)| {
            if index == 0 {
                return styled(&safe(line), Style::BoldYellow, color);
            }
            if let Some((label, value)) = line
                .strip_prefix("  ")
                .and_then(|line| line.split_once(": "))
            {
                return field(&safe(&format!("{label}:")), &safe(value), color);
            }
            styled(&safe(line), Style::Yellow, color && !line.is_empty())
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests;
