//! Neutralising untrusted text for display.

use serde::{Deserialize, Deserializer, Serialize};
use std::borrow::Cow;
use std::fmt;

/// The character neutralised code points are replaced with.
pub const REPLACEMENT: char = '\u{FFFD}';

/// The Unicode version [`FORMAT_CHARACTERS`] was generated from.
pub const UNICODE_VERSION: &str = "17.0.0";

/// General category Cf (format characters), Unicode 17.0.0, as inclusive ranges sorted by start.
pub const FORMAT_CHARACTERS: &[(char, char)] = &[
    ('\u{00AD}', '\u{00AD}'),
    ('\u{0600}', '\u{0605}'),
    ('\u{061C}', '\u{061C}'),
    ('\u{06DD}', '\u{06DD}'),
    ('\u{070F}', '\u{070F}'),
    ('\u{0890}', '\u{0891}'),
    ('\u{08E2}', '\u{08E2}'),
    ('\u{180E}', '\u{180E}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{202A}', '\u{202E}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206F}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFF9}', '\u{FFFB}'),
    ('\u{110BD}', '\u{110BD}'),
    ('\u{110CD}', '\u{110CD}'),
    ('\u{13430}', '\u{1343F}'),
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{E0001}', '\u{E0001}'),
    ('\u{E0020}', '\u{E007F}'),
];

/// True for a general category Cf code point ([`FORMAT_CHARACTERS`]).
pub fn is_format_character(c: char) -> bool {
    let i = FORMAT_CHARACTERS.partition_point(|&(_, end)| end < c);
    FORMAT_CHARACTERS
        .get(i)
        .is_some_and(|&(start, _)| start <= c)
}

/// True for a character the multi-line rule replaces (see the module docs).
pub fn is_neutralised(c: char) -> bool {
    if c == '\n' || c == '\t' {
        return false;
    }
    c.is_control()
        || is_format_character(c)
        || matches!(c, '\u{2028}' | '\u{2029}' | '\u{2400}'..='\u{243F}')
}

/// True for a character the single-line rule replaces: [`is_neutralised`] plus `\n` and `\t`.
pub fn is_neutralised_inline(c: char) -> bool {
    c == '\n' || c == '\t' || is_neutralised(c)
}

fn replace_where(s: &str, pred: fn(char) -> bool) -> Cow<'_, str> {
    let Some((first, _)) = s.char_indices().find(|&(_, c)| pred(c)) else {
        return Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push_str(&s[..first]);
    out.extend(
        s[first..]
            .chars()
            .map(|c| if pred(c) { REPLACEMENT } else { c }),
    );
    Cow::Owned(out)
}

/// Replaces every [`is_neutralised`] character with U+FFFD.
pub fn neutralise(s: &str) -> Cow<'_, str> {
    replace_where(s, is_neutralised)
}

/// Replaces every [`is_neutralised_inline`] character with U+FFFD, for single-line display.
pub fn neutralise_inline(s: &str) -> Cow<'_, str> {
    replace_where(s, is_neutralised_inline)
}

pub fn truncate_chars(s: &str, max_chars: usize) -> Cow<'_, str> {
    match s.char_indices().nth(max_chars) {
        None => Cow::Borrowed(s),
        Some((cut, _)) => {
            let removed = s[cut..].chars().count();
            Cow::Owned(format!("{}…[truncated {removed} chars]", &s[..cut]))
        }
    }
}

fn bounded<'a>(clean: Cow<'a, str>, max_chars: usize) -> Cow<'a, str> {
    match clean {
        Cow::Borrowed(b) => truncate_chars(b, max_chars),
        Cow::Owned(o) => match truncate_chars(&o, max_chars) {
            Cow::Borrowed(_) => Cow::Owned(o),
            Cow::Owned(t) => Cow::Owned(t),
        },
    }
}

/// [`neutralise`], then [`truncate_chars`].
pub fn neutralise_bounded(s: &str, max_chars: usize) -> Cow<'_, str> {
    bounded(neutralise(s), max_chars)
}

/// [`neutralise_inline`], then [`truncate_chars`].
pub fn neutralise_inline_bounded(s: &str, max_chars: usize) -> Cow<'_, str> {
    bounded(neutralise_inline(s), max_chars)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize)]
#[serde(transparent)]
pub struct UntrustedText(String);

impl UntrustedText {
    /// Neutralised with the multi-line rule.
    pub fn new(s: &str) -> Self {
        Self(neutralise(s).into_owned())
    }

    /// Neutralised with the multi-line rule and bounded at `max_chars`.
    pub fn bounded(s: &str, max_chars: usize) -> Self {
        Self(neutralise_bounded(s, max_chars).into_owned())
    }

    /// Neutralised with the single-line rule (also no `\n` or `\t`).
    pub fn inline(s: &str) -> Self {
        Self(neutralise_inline(s).into_owned())
    }

    /// Neutralised with the single-line rule and bounded at `max_chars`.
    pub fn inline_bounded(s: &str, max_chars: usize) -> Self {
        Self(neutralise_inline_bounded(s, max_chars).into_owned())
    }

    /// Takes ownership of `s`, neutralising it in place only if needed.
    pub fn from_string(s: String) -> Self {
        match neutralise(&s) {
            Cow::Borrowed(_) => Self(s),
            Cow::Owned(o) => Self(o),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for UntrustedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for UntrustedText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<UntrustedText> for String {
    fn from(t: UntrustedText) -> String {
        t.0
    }
}

impl<'de> Deserialize<'de> for UntrustedText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::from_string)
    }
}
