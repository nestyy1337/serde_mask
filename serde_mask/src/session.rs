use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use serde_json::Value;

use crate::{
    mask::{Mask, Masked},
    matcher::{Match, Matcher, fold},
    restorer::Restorer,
    token,
};

/// The mapping between sensitive values and the tokens that stand for them.
///
/// Use one session per conversation. The same value gets the same token in every message, so
/// the model can tell that two events concern the same user, and any answer can be restored.
///
/// All methods take `&self` and a session can be shared between threads.
///
/// # Storing a session
///
/// A session implements `Serialize` and `Deserialize`, so a conversation can continue in
/// another process. **The serialized form contains every original value in plain text.** Protect
/// it like the data it came from and never send it to the model.
#[derive(Default)]
pub struct Session {
    state: Arc<Mutex<State>>,

    /// Set on the handle used for the first of the two passes in [`Masked`], which registers
    /// values and throws its output away. Searching text would be wasted work there.
    collecting: bool,
}

#[derive(Default)]
struct State {
    entries: Vec<Entry>,

    /// Values that are never masked, in the form that [`fold`] returns.
    keep: HashSet<String>,

    // Everything below is derived from `entries`.
    by_value: HashMap<Key, usize>,
    by_token: HashMap<String, usize>,
    groups: HashMap<(String, String), Group>,
    last_number: HashMap<String, u32>,
    matcher: Matcher,
}

/// One issued token.
#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    class: String,
    number: u32,
    #[serde(default, skip_serializing_if = "is_default")]
    spelling: u8,
    value: String,

    /// Whether `value` is JSON, such as a number, rather than the contents of a string.
    #[serde(default, skip_serializing_if = "is_default")]
    json: bool,
}

#[derive(PartialEq, Eq, Hash)]
struct Key {
    class: String,
    value: String,
    json: bool,
}

/// Values that differ only in case or type. They share a number: `<USER_1>`, `<USER_1b>`.
#[derive(Default)]
struct Group {
    number: u32,
    spellings: u8,
}

impl Session {
    /// Creates an empty session.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds values that are never masked, compared without regard to case.
    ///
    /// Logs put placeholders and well-known names where a sensitive value would go. The model
    /// needs to see that an account is `SYSTEM`, and masking `-` helps nobody.
    ///
    /// ```
    /// let session = serde_mask::Session::new().keep(["-", "SYSTEM"]);
    ///
    /// assert_eq!(session.token("user", "SYSTEM"), "SYSTEM");
    /// assert_eq!(session.token("user", "jdoe"), "<USER_1>");
    /// ```
    #[must_use]
    pub fn keep<I>(self, values: I) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let values: Vec<_> = values
            .into_iter()
            .map(|value| fold(value.as_ref()))
            .collect();

        self.lock().keep.extend(values);
        self
    }

    /// Wraps a value so that it serializes with its sensitive fields masked.
    ///
    /// The wrapper works with any serde format. Nothing is masked until it is serialized.
    ///
    /// Pass many values in one call where possible, such as a `Vec` of events. Each call with new
    /// values builds the search index again. It also cannot know the values of a later call, so a
    /// name that is a field only in the second event is not masked in the text of the first.
    pub fn mask<'a, T: Mask + ?Sized>(&'a self, value: &'a T) -> Masked<'a, T> {
        Masked::new(self, value)
    }

    /// Masks every value this session already knows wherever it occurs in `text`.
    ///
    /// This finds known values only. It does not detect sensitive data by itself, so mask the
    /// structured data first and the text about it second.
    ///
    /// Matching ignores case and requires whole words. Values shorter than three characters
    /// are not searched for.
    ///
    /// The text is not parsed. In JSON text, a known number would become a token without quotes,
    /// which is not valid JSON. Put the parsed value in a `#[mask(plain)]` field instead.
    pub fn mask_text(&self, text: &str) -> String {
        if self.collecting {
            return text.to_owned();
        }

        self.lock().mask_text(text)
    }

    /// Returns the token for `value`, issuing one if the value is new.
    ///
    /// Letters in `class` are uppercased and characters other than ASCII letters and digits
    /// become `_`. An empty value, or one passed to [`Session::keep`], is returned unchanged.
    pub fn token(&self, class: &str, value: &str) -> String {
        self.issue(class, value, false)
            .unwrap_or_else(|| value.to_owned())
    }

    /// Like [`Session::token`], but `None` when the value must stay as it is.
    pub(crate) fn issue(&self, class: &str, value: &str, json: bool) -> Option<String> {
        self.lock()
            .issue(&token::normalize_class(class), value, json)
    }

    /// Replaces the tokens in `text` with the original values.
    ///
    /// Tokens this session did not issue are left alone; see [`Session::unknown_tokens`]. So are
    /// tokens that the model has encoded, such as `&lt;USER_1&gt;` in HTML.
    ///
    /// Original values are inserted as they are. If `text` is JSON, a value containing a quote
    /// or a backslash would break it, so parse it and use [`Session::restore_json`]. In a query
    /// or a shell command such a value could change what is executed. Whoever chose the value,
    /// such as an attacker picking a user name, would then decide what runs.
    pub fn restore(&self, text: &str) -> String {
        self.lock().restore(text)
    }

    /// Restores the original values in a JSON value, including its object keys.
    ///
    /// A string that consists of a single token gets the type of the original back, so a
    /// masked port number becomes a number again.
    pub fn restore_json(&self, value: &mut Value) {
        self.lock().restore_json(value);
    }

    /// Restores text that arrives in chunks, as from a streaming API.
    pub fn restorer(&self) -> Restorer<'_> {
        Restorer::new(self)
    }

    /// Lists what looks like a token in `text` but was not issued by this session.
    ///
    /// A model sometimes invents a token such as `<USER_9>`. Check this before acting on an
    /// answer.
    pub fn unknown_tokens<'t>(&self, text: &'t str) -> Vec<&'t str> {
        let state = self.lock();

        token::scan(text)
            .into_iter()
            .filter(|found| !state.by_token.contains_key(&found.token))
            .map(|found| &text[found.range])
            .collect()
    }

    /// Another handle to the same state. Private, because `Clone` on a public type would leave
    /// callers guessing whether the copy is independent.
    pub(crate) fn handle(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            collecting: self.collecting,
        }
    }

    pub(crate) fn collecting(&self) -> Self {
        Self {
            collecting: true,
            ..self.handle()
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // No user code runs under the lock, so a poisoned state is still consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn issue(&mut self, class: &str, value: &str, json: bool) -> Option<String> {
        if value.is_empty() || self.keep.contains(&fold(value)) {
            return None;
        }

        let key = Key {
            class: class.to_owned(),
            value: value.to_owned(),
            json,
        };

        if let Some(&index) = self.by_value.get(&key) {
            return Some(self.entries[index].token());
        }

        let (number, spelling) = self.next_number(class, value);
        let entry = Entry {
            class: key.class,
            number,
            spelling,
            value: key.value,
            json,
        };
        let token = entry.token();

        self.insert(entry);
        Some(token)
    }

    /// A new spelling of a known value shares its number. Any other value gets the next one.
    fn next_number(&self, class: &str, value: &str) -> (u32, u8) {
        let group = self.groups.get(&(class.to_owned(), fold(value)));

        match group {
            // The suffix is a single letter, and there are 25 after `a`.
            Some(group) if group.spellings < 26 => (group.number, group.spellings),
            _ => (self.last_number.get(class).copied().unwrap_or(0) + 1, 0),
        }
    }

    fn insert(&mut self, entry: Entry) {
        let index = self.entries.len();

        if entry.spelling == 0 {
            self.matcher.add(&entry.class, &entry.value);
        }

        let last = self.last_number.entry(entry.class.clone()).or_default();
        *last = entry.number.max(*last);

        // Stored entries can be in any order, so this must not rely on the last one being newest.
        let group = self
            .groups
            .entry((entry.class.clone(), fold(&entry.value)))
            .or_default();
        if entry.number > group.number {
            *group = Group {
                number: entry.number,
                spellings: 0,
            };
        }
        if entry.number == group.number {
            group.spellings = group.spellings.max(entry.spelling + 1);
        }

        self.by_token.insert(entry.token(), index);
        self.by_value.insert(
            Key {
                class: entry.class.clone(),
                value: entry.value.clone(),
                json: entry.json,
            },
            index,
        );

        self.entries.push(entry);
    }

    fn mask_text(&mut self, text: &str) -> String {
        let literals = token::scan(text)
            .into_iter()
            .map(|found| Match {
                range: found.range,
                class: None,
            })
            .collect();

        let matches = self.matcher.find(text, literals);

        let mut output = String::with_capacity(text.len());
        let mut end = 0;

        for found in matches {
            let value = &text[found.range.clone()];
            let class = found.class.as_deref().unwrap_or(token::LITERAL);

            // Inside a longer text the type of the original does not matter, so `port 4444`
            // can use the token of the number 4444. A text that is nothing but the value must
            // not, or it would come back from `restore_json` as a number.
            let is_whole_text = value.len() == text.len();
            let json = !is_whole_text
                && self.by_value.contains_key(&Key {
                    class: class.to_owned(),
                    value: value.to_owned(),
                    json: true,
                });

            output.push_str(&text[end..found.range.start]);
            match self.issue(class, value, json) {
                Some(token) => output.push_str(&token),
                None => output.push_str(value),
            }
            end = found.range.end;
        }

        output.push_str(&text[end..]);
        output
    }

    fn restore(&self, text: &str) -> String {
        let mut output = String::with_capacity(text.len());
        let mut end = 0;

        for found in token::scan(text) {
            let Some(&index) = self.by_token.get(&found.token) else {
                continue;
            };

            output.push_str(&text[end..found.range.start]);
            output.push_str(&self.entries[index].value);
            end = found.range.end;
        }

        output.push_str(&text[end..]);
        output
    }

    fn restore_json(&self, value: &mut Value) {
        match value {
            Value::String(text) => *value = self.restore_string(text),

            Value::Array(items) => {
                for item in items {
                    self.restore_json(item);
                }
            }

            Value::Object(map) => {
                *map = std::mem::take(map)
                    .into_iter()
                    .map(|(key, mut value)| {
                        self.restore_json(&mut value);
                        (self.restore(&key), value)
                    })
                    .collect();
            }

            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    fn restore_string(&self, text: &str) -> Value {
        let whole = token::scan(text)
            .into_iter()
            .find(|found| found.range == (0..text.len()))
            .and_then(|found| self.by_token.get(&found.token))
            .map(|&index| &self.entries[index]);

        match whole {
            // A 128-bit integer only fits in a `Value` with `arbitrary_precision`. Otherwise it
            // stays a string.
            Some(entry) if entry.json => serde_json::from_str::<Value>(&entry.value)
                .ok()
                .filter(|value| serde_json::to_string(value).is_ok_and(|json| json == entry.value))
                .unwrap_or_else(|| Value::String(entry.value.clone())),

            _ => Value::String(self.restore(text)),
        }
    }
}

impl Entry {
    fn token(&self) -> String {
        token::format(&self.class, self.number, self.spelling)
    }
}

/// Prints counts only. Logs must not become a second copy of the sensitive values.
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("tokens", &self.lock().entries.len())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    keep: Vec<String>,
    entries: Vec<Entry>,
}

impl Serialize for Session {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let stored = {
            let state = self.lock();
            let mut keep: Vec<_> = state.keep.iter().cloned().collect();
            keep.sort();

            Stored {
                keep,
                entries: state.entries.clone(),
            }
        };

        stored.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Session {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = Stored::deserialize(deserializer)?;

        let mut state = State {
            keep: stored.keep.iter().map(|value| fold(value)).collect(),
            ..State::default()
        };

        for entry in stored.entries {
            // The errors do not name the entry, because error messages end up in logs.
            if entry.class != token::normalize_class(&entry.class) || entry.spelling >= 26 {
                return Err(D::Error::custom("a stored token is malformed"));
            }
            if state.by_token.contains_key(&entry.token()) {
                return Err(D::Error::custom("a stored token occurs twice"));
            }

            state.insert(entry);
        }

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            collecting: false,
        })
    }
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}
