//! Finds known sensitive values inside free text.

use std::{cmp::Reverse, ops::Range};

use aho_corasick::{AhoCorasick, MatchKind};

/// Shorter values are masked in their own field but not searched for in other text. A two
/// letter value matches too many unrelated words to be worth it.
pub(crate) const MIN_CHARS: usize = 3;

#[derive(Default)]
pub(crate) struct Matcher {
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

        let mut spellings = vec![value.to_owned()];

        // The automaton ignores case for ASCII only, so other alphabets need the common
        // spellings listed.
        if !value.is_ascii() {
            spellings.extend([value.to_lowercase(), value.to_uppercase()]);
            spellings.sort();
            spellings.dedup();
        }

        for spelling in spellings {
            self.patterns.push(spelling);
            self.classes.push(class.to_owned());
        }

        self.automaton = None;
    }

    /// Returns matches of whole words, sorted and without overlaps. The longest wins.
    pub fn find(&mut self, text: &str, mut candidates: Vec<Match>) -> Vec<Match> {
        let automaton = self.automaton.get_or_insert_with(|| {
            AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&self.patterns)
                .expect("the patterns fit in an automaton")
        });

        // Overlapping search, because the longest match at a position can fail the word check
        // while a shorter one passes: "john sm" and "john" in "john smith".
        for found in automaton.find_overlapping_iter(text) {
            if is_whole_word(text, found.range()) {
                candidates.push(Match {
                    range: found.range(),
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
