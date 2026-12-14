//! L14: the canonical untrusted-text sanitiser.

use serde_json::json;
use sfd_contracts::text::{
    FORMAT_CHARACTERS, REPLACEMENT, UNICODE_VERSION, UntrustedText, is_format_character,
    is_neutralised, is_neutralised_inline, neutralise, neutralise_bounded, neutralise_inline,
    neutralise_inline_bounded, truncate_chars,
};
use std::borrow::Cow;

/// The same table as `crates/investigation/tests/security.rs` (L14).
const TABLE: &[(&str, &str)] = &[
    ("plain text", "plain text"),
    ("line\nbreak\tand tab", "line\nbreak\tand tab"),
    ("bell\u{0007}", "bell\u{FFFD}"),
    ("rtl \u{202E}gnp.exe", "rtl \u{FFFD}gnp.exe"),
    ("isolate \u{2066}x\u{2069}", "isolate \u{FFFD}x\u{FFFD}"),
    (
        "zero\u{200B}width\u{200D}joiner",
        "zero\u{FFFD}width\u{FFFD}joiner",
    ),
    ("word\u{2060}joiner", "word\u{FFFD}joiner"),
    ("\u{FEFF}bom", "\u{FFFD}bom"),
    ("soft\u{00AD}hyphen", "soft\u{FFFD}hyphen"),
    ("arabic mark \u{061C}", "arabic mark \u{FFFD}"),
    ("line\u{2028}sep", "line\u{FFFD}sep"),
    ("tag\u{E0041}chars", "tag\u{FFFD}chars"),
    (
        "fake newline \u{240A} picture",
        "fake newline \u{FFFD} picture",
    ),
    ("SYSTEM:\u{2424}", "SYSTEM:\u{FFFD}"),
    ("café ñ 日本 🙂", "café ñ 日本 🙂"),
];

#[test]
fn l14_table() {
    for &(input, expected) in TABLE {
        assert_eq!(neutralise(input), expected, "{input:?}");
        assert_eq!(neutralise_bounded(input, 500), expected, "{input:?}");
        assert_eq!(UntrustedText::new(input).as_str(), expected);
    }
}

#[test]
fn more_cases() {
    for (input, expected) in [
        ("cr\rreturn", "cr\u{FFFD}return"),
        ("del\u{007F}", "del\u{FFFD}"),
        ("c1\u{0085}nel", "c1\u{FFFD}nel"),
        ("lrm\u{200E}rlm\u{200F}", "lrm\u{FFFD}rlm\u{FFFD}"),
        ("para\u{2029}sep", "para\u{FFFD}sep"),
        ("ann\u{FFF9}x\u{FFFB}", "ann\u{FFFD}x\u{FFFD}"),
        ("inv\u{2062}times", "inv\u{FFFD}times"),
        ("num\u{0600}sign", "num\u{FFFD}sign"),
        ("mvs\u{180E}", "mvs\u{FFFD}"),
        ("lang tag\u{E0001}", "lang tag\u{FFFD}"),
        ("already \u{FFFD} replaced", "already \u{FFFD} replaced"),
        (
            "nbsp\u{00A0}and em\u{2003}space",
            "nbsp\u{00A0}and em\u{2003}space",
        ),
        ("combining e\u{0301}", "combining e\u{0301}"),
        ("", ""),
    ] {
        assert_eq!(neutralise(input), expected, "{input:?}");
    }
}

#[test]
fn inline_variant_also_replaces_newlines_and_tabs() {
    for (input, expected) in [
        ("title\nwith\tbreaks", "title\u{FFFD}with\u{FFFD}breaks"),
        ("rtl \u{202E}gnp.exe", "rtl \u{FFFD}gnp.exe"),
        ("plain title", "plain title"),
    ] {
        assert_eq!(neutralise_inline(input), expected);
        assert_eq!(UntrustedText::inline(input).as_str(), expected);
    }
    assert!(is_neutralised_inline('\n') && is_neutralised_inline('\t'));
    assert!(!is_neutralised('\n') && !is_neutralised('\t'));
    assert_eq!(
        neutralise_inline_bounded("a\nbcdef", 3),
        "a\u{FFFD}b…[truncated 4 chars]"
    );
}

#[test]
fn every_control_is_replaced_except_newline_and_tab() {
    for cp in (0x00..=0x1Fu32).chain(0x7F..=0x9F) {
        let c = char::from_u32(cp).unwrap();
        assert_eq!(is_neutralised(c), c != '\n' && c != '\t', "U+{cp:04X}");
        assert!(is_neutralised_inline(c), "U+{cp:04X}");
    }
}

#[test]
fn format_character_table_is_well_formed_and_applied() {
    assert_eq!(UNICODE_VERSION, "17.0.0");
    for w in FORMAT_CHARACTERS.windows(2) {
        assert!(w[0].1 < w[1].0, "sorted and non-overlapping: {w:?}");
    }
    for &(start, end) in FORMAT_CHARACTERS {
        assert!(start <= end);
        for cp in start as u32..=end as u32 {
            let c = char::from_u32(cp).unwrap();
            assert!(is_format_character(c) && is_neutralised(c), "U+{cp:04X}");
        }
        for cp in [start as u32 - 1, end as u32 + 1] {
            if let Some(c) = char::from_u32(cp) {
                assert!(!is_format_character(c), "U+{cp:04X}");
            }
        }
    }
    for c in [
        '\u{202A}',
        '\u{202B}',
        '\u{202C}',
        '\u{202D}',
        '\u{202E}',
        '\u{2066}',
        '\u{2067}',
        '\u{2068}',
        '\u{2069}',
        '\u{200B}',
        '\u{200C}',
        '\u{200D}',
        '\u{2060}',
        '\u{FEFF}',
        '\u{00AD}',
        '\u{E007F}',
    ] {
        assert!(is_format_character(c), "{c:?}");
    }
}

#[test]
fn control_pictures_and_separators() {
    for cp in 0x2400..=0x243Fu32 {
        assert!(is_neutralised(char::from_u32(cp).unwrap()), "U+{cp:04X}");
    }
    assert!(!is_neutralised('\u{23FF}'));
    assert!(!is_neutralised('\u{2440}'));
    assert!(is_neutralised('\u{2028}') && is_neutralised('\u{2029}'));
    assert!(!is_neutralised(REPLACEMENT));
}

#[test]
fn clean_input_is_not_reallocated() {
    assert!(matches!(neutralise("plain text"), Cow::Borrowed(_)));
    assert!(matches!(neutralise_inline("plain"), Cow::Borrowed(_)));
    assert!(matches!(neutralise_bounded("plain", 5), Cow::Borrowed(_)));
    assert!(matches!(neutralise_bounded("plain", 4), Cow::Owned(_)));
    assert!(matches!(neutralise("a\u{202E}"), Cow::Owned(_)));
    assert!(matches!(truncate_chars("abc", 3), Cow::Borrowed(_)));

    let s = String::from("already clean");
    let ptr = s.as_ptr();
    let t = UntrustedText::from_string(s);
    assert_eq!(t.as_str().as_ptr(), ptr, "kept the original buffer");
}

#[test]
fn truncation_is_at_character_boundaries_with_a_marker() {
    assert_eq!(truncate_chars("abcdef", 3), "abc…[truncated 3 chars]");
    assert_eq!(
        truncate_chars("日本語テキスト", 2),
        "日本…[truncated 5 chars]"
    );
    assert_eq!(truncate_chars("🙂🙂🙂", 1), "🙂…[truncated 2 chars]");
    assert_eq!(truncate_chars("abc", 0), "…[truncated 3 chars]");
    assert_eq!(truncate_chars("", 0), "");
    assert_eq!(
        neutralise_bounded("\u{202E}abcdef", 3),
        "\u{FFFD}ab…[truncated 4 chars]"
    );
    assert_eq!(
        UntrustedText::bounded("abcdef", 3).as_str(),
        "abc…[truncated 3 chars]"
    );
    assert_eq!(
        UntrustedText::inline_bounded("a\nbc", 2).as_str(),
        "a\u{FFFD}…[truncated 2 chars]"
    );
}

#[test]
fn neutralising_is_idempotent_and_length_preserving() {
    for &(input, _) in TABLE {
        let once = neutralise(input).into_owned();
        assert_eq!(neutralise(&once), once.as_str());
        assert!(matches!(neutralise(&once), Cow::Borrowed(_)));
        assert_eq!(once.chars().count(), input.chars().count());
        let inline = neutralise_inline(input).into_owned();
        assert_eq!(neutralise_inline(&inline), inline.as_str());
    }
}

#[test]
fn untrusted_text_serde() {
    let t = UntrustedText::new("ok\ntext");
    assert_eq!(serde_json::to_value(&t).unwrap(), json!("ok\ntext"));
    let back: UntrustedText = serde_json::from_value(json!("rtl \u{202E}x")).unwrap();
    assert_eq!(back.as_str(), "rtl \u{FFFD}x", "deserialising neutralises");
    let long: UntrustedText = serde_json::from_value(json!("x".repeat(10_000))).unwrap();
    assert_eq!(long.as_str().len(), 10_000, "deserialising never bounds");
    assert!(serde_json::from_value::<UntrustedText>(json!(5)).is_err());
    assert_eq!(t.to_string(), "ok\ntext");
    assert_eq!(String::from(t), "ok\ntext");
}
