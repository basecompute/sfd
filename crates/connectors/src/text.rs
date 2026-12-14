//! Sanitisation of untrusted text (telemetry- and model-derived, spec 14 / 15.1) for human-readable
//! destinations.

/// Shown in place of a neutralised character.
pub const REPLACEMENT: char = '\u{FFFD}';
/// Appended when text is cut.
pub const TRUNCATION_MARKER: &str = "… [truncated]";

pub fn sanitize(text: &str, keep_newlines: bool) -> String {
    if keep_newlines {
        let normalised;
        let input = if text.contains("\r\n") {
            normalised = text.replace("\r\n", "\n");
            normalised.as_str()
        } else {
            text
        };
        sfd_contracts::text::neutralise(input).into_owned()
    } else {
        sfd_contracts::text::neutralise_inline(text).into_owned()
    }
}

/// Cuts `text` to at most `max_chars` characters including [`TRUNCATION_MARKER`].
pub fn truncate(text: &str, max_chars: usize) -> (String, bool) {
    if text.chars().count() <= max_chars {
        return (text.to_owned(), false);
    }
    let marker_len = TRUNCATION_MARKER.chars().count();
    let keep = max_chars.saturating_sub(marker_len);
    let mut out: String = text.chars().take(keep).collect();
    out.push_str(TRUNCATION_MARKER);
    (out, true)
}

/// [`sanitize`] then [`truncate`].
pub fn clean(text: &str, max_chars: usize, keep_newlines: bool) -> (String, bool) {
    truncate(&sanitize(text, keep_newlines), max_chars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutralises_hidden_characters() {
        let s = sanitize(
            "a\u{0}b\u{1b}[31mc\u{202E}evil\u{2066}d\u{200B}e\u{E0041}f\u{85}g\tz",
            false,
        );
        assert_eq!(
            s,
            "a\u{FFFD}b\u{FFFD}[31mc\u{FFFD}evil\u{FFFD}d\u{FFFD}e\u{FFFD}f\u{FFFD}g\u{FFFD}z"
        );
        assert_eq!(
            sanitize("l1\r\nl2\rl3\u{2028}l4\t\u{2424}", true),
            "l1\nl2\u{FFFD}l3\u{FFFD}l4\t\u{FFFD}"
        );
        assert_eq!(sanitize("l1\r\nl2", false), "l1\u{FFFD}\u{FFFD}l2");
        assert_eq!(sanitize("héllo 世界 🙂", false), "héllo 世界 🙂");
    }

    #[test]
    fn truncation_is_visible_and_bounded() {
        let (t, cut) = truncate(&"x".repeat(100), 20);
        assert!(cut);
        assert_eq!(t.chars().count(), 20);
        assert!(t.ends_with(TRUNCATION_MARKER));
        assert_eq!(truncate("short", 20), ("short".into(), false));
    }
}
