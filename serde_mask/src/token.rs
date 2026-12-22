//! The token format, `<CLASS_NUMBER>`, and the one scanner that recognizes it.
//!
//! Masking and restoring must agree on what a token looks like. Masking escapes every piece
//! of input that [`scan`] would find, so restoring never touches text the caller wrote.

use std::ops::Range;

/// Class given to input text that already looks like a token.
pub(crate) const LITERAL: &str = "LITERAL";

/// One token found in a text.
pub(crate) struct Found {
    /// Byte range of the token, brackets included.
    pub range: Range<usize>,

    /// The canonical spelling, such as `<USER_1>`. Models sometimes change the case.
    pub token: String,
}

/// Keeps a token short enough for `Restorer` to hold back whole.
const MAX_CLASS: usize = 64;

/// Uppercases a class name and replaces everything a token cannot contain with `_`.
pub(crate) fn normalize_class(class: &str) -> String {
    if class.is_empty() {
        return "MASKED".to_owned();
    }

    class
        .chars()
        .take(MAX_CLASS)
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => c.to_ascii_uppercase(),
            _ => '_',
        })
        .collect()
}

/// Formats a token. Spelling 0 has no suffix, spelling 1 is `b`, spelling 2 is `c`.
pub(crate) fn format(class: &str, number: u32, spelling: u8) -> String {
    match spelling {
        0 => format!("<{class}_{number}>"),
        n => format!("<{class}_{number}{}>", char::from(b'a' + n)),
    }
}

/// Finds everything shaped like a token, whether or not a session issued it.
pub(crate) fn scan(text: &str) -> Vec<Found> {
    let mut found = Vec::new();

    for (start, _) in text.match_indices('<') {
        let rest = &text[start + 1..];
        let len = rest.bytes().take_while(|b| is_core_byte(*b)).count();

        if !rest[len..].starts_with('>') {
            continue;
        }

        if let Some(core) = canonical(&rest[..len]) {
            found.push(Found {
                range: start..start + len + 2,
                token: format!("<{core}>"),
            });
        }
    }

    found
}

/// Where an unfinished token starts at the end of `text`, if there is one.
pub(crate) fn partial_start(text: &str) -> Option<usize> {
    let start = text.rfind('<')?;

    text[start + 1..].bytes().all(is_core_byte).then_some(start)
}

fn is_core_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Parses `CLASS_NUMBER` with an optional spelling letter and fixes its case.
fn canonical(core: &str) -> Option<String> {
    let (class, tail) = core.rsplit_once('_')?;

    let digits = tail.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let suffix = &tail[digits.len()..];

    let valid = !class.is_empty()
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && suffix.len() <= 1;

    valid.then(|| {
        format!(
            "{}_{digits}{}",
            class.to_ascii_uppercase(),
            suffix.to_ascii_lowercase()
        )
    })
}
