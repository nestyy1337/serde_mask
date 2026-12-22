//! Finds known sensitive values inside free text.

use std::{borrow::Cow, cmp::Reverse, ops::Range};

use aho_corasick::{AhoCorasick, MatchKind};

/// Shorter values are masked in their own field but not searched for in other text. A two
/// letter value matches too many unrelated words to be worth it.
pub(crate) const MIN_CHARS: usize = 3;

#[derive(Default)]
pub(crate) struct Matcher {
    /// In the form that [`fold`] returns.
    patterns: Vec<String>,

    /// The class each pattern belongs to, by pattern index.
    classes: Vec<String>,

    /// `None` when patterns were added since the last search.
    automaton: Option<AhoCorasick>,
}

pub(crate) struct Match {
    pub range: Range<usize>,

    /// `None` for text that only looks like a token.
    pub class: Option<String>,
}

impl Matcher {
    pub fn add(&mut self, class: &str, value: &str) {
        if value.chars().count() < MIN_CHARS {
            return;
        }

        self.patterns.push(fold(value));
        self.classes.push(class.to_owned());
        self.automaton = None;
    }

    /// Returns matches of whole words, sorted and without overlaps. The longest wins.
    pub fn find(&mut self, text: &str, mut candidates: Vec<Match>) -> Vec<Match> {
        let automaton = self.automaton.get_or_insert_with(|| {
            AhoCorasick::builder()
                // For ASCII text, which `Folded` leaves as it is.
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&self.patterns)
                .expect("the patterns fit in an automaton")
        });

        // Overlapping search, because the longest match at a position can fail the word check
        // while a shorter one passes: "john sm" and "john" in "john smith".
        let folded = Folded::new(text);
        for found in automaton.find_overlapping_iter(folded.text.as_ref()) {
            let Some(range) = folded.original_range(found.range()) else {
                continue;
            };

            if is_whole_word(text, range.clone()) {
                candidates.push(Match {
                    range,
                    class: Some(self.classes[found.pattern().as_usize()].clone()),
                });
            }
        }

        candidates.sort_by_key(|m| (m.range.start, Reverse(m.range.end)));

        let mut end = 0;
        candidates.retain(|m| {
            let keep = m.range.start >= end;
            if keep {
                end = m.range.end;
            }
            keep
        });

        candidates
    }
}

/// Brings all spellings of a value that differ only in case to the same form.
pub(crate) fn fold(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for c in text.chars() {
        push_folded(&mut folded, c);
    }
    folded
}

fn push_folded(folded: &mut String, c: char) {
    // The general case gives the same result for ASCII, but is many times slower.
    if c.is_ascii() {
        folded.push(c.to_ascii_lowercase());
        return;
    }

    // `to_lowercase` alone keeps `ς` and `σ` apart, and `to_uppercase` alone `ß` and `ẞ`.
    folded.extend(
        c.to_lowercase()
            .flat_map(char::to_uppercase)
            .flat_map(char::to_lowercase),
    );
}

/// A folded text that knows where its characters were in the original. Folding can change the
/// length of a character, so the offsets differ.
struct Folded<'t> {
    text: Cow<'t, str>,

    /// The folded and the original offset of each character and of the end. Empty for ASCII
    /// text, which is not folded because the automaton ignores its case.
    offsets: Vec<(usize, usize)>,
}

impl<'t> Folded<'t> {
    fn new(original: &'t str) -> Self {
        if original.is_ascii() {
            return Self {
                text: original.into(),
                offsets: Vec::new(),
            };
        }

        let mut text = String::with_capacity(original.len());
        let mut offsets = Vec::with_capacity(original.len() + 1);

        for (offset, c) in original.char_indices() {
            offsets.push((text.len(), offset));
            push_folded(&mut text, c);
        }
        offsets.push((text.len(), original.len()));

        Self {
            text: text.into(),
            offsets,
        }
    }

    /// `None` if the range ends inside a character, such as `stras` in `straße`.
    fn original_range(&self, range: Range<usize>) -> Option<Range<usize>> {
        if self.offsets.is_empty() {
            return Some(range);
        }

        let original = |offset| {
            let index = self
                .offsets
                .binary_search_by_key(&offset, |&(folded, _)| folded)
                .ok()?;
            Some(self.offsets[index].1)
        };

        Some(original(range.start)?..original(range.end)?)
    }
}

/// `10.0.0.1` must not match inside `10.0.0.12`, nor `ann` inside `annual`.
fn is_whole_word(text: &str, range: Range<usize>) -> bool {
    let joined = |left: Option<char>, right: Option<char>| {
        left.is_some_and(char::is_alphanumeric) && right.is_some_and(char::is_alphanumeric)
    };

    let (before, matched, after) = (
        &text[..range.start],
        &text[range.clone()],
        &text[range.end..],
    );

    !joined(before.chars().next_back(), matched.chars().next())
        && !joined(matched.chars().next_back(), after.chars().next())
}
