//! Properties that must hold for any input.
//!
//! Random strings almost never contain a known value or something like a token, so the inputs
//! are put together from fragments that do. `QUICKCHECK_TESTS` sets the number of cases.

use quickcheck::{Arbitrary, Gen, quickcheck};
use serde::Serialize;
use serde_json::{Value, value::RawValue};
use serde_mask::{Mask, Session};

const FRAGMENTS: &[&str] = &[
    "jdoe",
    "JDOE",
    "ann",
    "Ann",
    "annual",
    "john doe",
    "john",
    "dc01",
    "10.0.0.1",
    "10.0.0.12",
    "Głuch",
    "głuch",
    "GŁUCH",
    "Łódź",
    "straße",
    "STRASSE",
    "ΟΔΟΣ",
    "ß",
    "İ",
    "é",
    "e\u{301}",
    "漢字漢字",
    "🔐",
    " ",
    " ",
    "\\",
    "\"",
    "\n",
    ".",
    "@",
    "_",
    "-",
    "1",
    "12",
    "<",
    ">",
    "<<",
    "&lt;",
    "</",
    "<USER_1>",
    "<user_1>",
    "<USER_1b>",
    "<USER_2",
    "USER_1>",
    "_1>",
    "<HOST_1>",
    "<LITERAL_1>",
    "<X_1>",
    "<b>",
    "\0",
];

const CLASSES: &[&str] = &["user", "host", "X", "literal"];

/// Text made of fragments that interact with masking.
#[derive(Clone, Debug)]
struct Text(String);

impl Arbitrary for Text {
    fn arbitrary(g: &mut Gen) -> Self {
        let len = usize::arbitrary(g) % 10;
        let mut text: String = (0..len).map(|_| *g.choose(FRAGMENTS).unwrap()).collect();

        if u8::arbitrary(g) % 8 == 0 {
            text.push_str(&String::arbitrary(g));
        }

        // Any mix of upper and lower case, not only the spellings above.
        if u8::arbitrary(g) % 4 == 0 {
            text = text
                .chars()
                .flat_map(|c| -> Vec<char> {
                    if bool::arbitrary(g) {
                        c.to_uppercase().collect()
                    } else {
                        c.to_lowercase().collect()
                    }
                })
                .collect();
        }

        Self(text)
    }

    fn shrink(&self) -> Box<dyn Iterator<Item = Self>> {
        Box::new(self.0.shrink().map(Self))
    }
}

/// A session that knows some values.
#[derive(Clone, Debug)]
struct Known(Vec<(String, String)>);

impl Arbitrary for Known {
    fn arbitrary(g: &mut Gen) -> Self {
        let len = usize::arbitrary(g) % 6;
        let value = |g: &mut Gen| {
            let class = (*g.choose(CLASSES).unwrap()).to_owned();
            (class, Text::arbitrary(g).0)
        };

        Self((0..len).map(|_| value(g)).collect())
    }

    fn shrink(&self) -> Box<dyn Iterator<Item = Self>> {
        Box::new(self.0.shrink().map(Self))
    }
}

impl Known {
    fn session(&self) -> Session {
        let session = Session::new();
        for (class, value) in &self.0 {
            session.token(class, value);
        }
        session
    }
}

#[derive(Clone, Debug, Serialize, Mask)]
enum Event {
    Logon {
        message: String,
        #[mask(user)]
        user: String,
        #[mask(user)]
        aliases: Vec<Option<String>>,
        #[mask(port)]
        port: u16,
    },
    Count(#[mask(count)] i64, String),
    Nested(Box<Event>, #[mask(plain)] Vec<(String, bool)>),
    Json(#[mask(plain)] Value, #[mask(plain)] Box<RawValue>),
    Idle,
}

/// Few enough that a masked port is also a number elsewhere.
const PORTS: &[u16] = &[443, 4444, 10];

impl Arbitrary for Event {
    fn arbitrary(g: &mut Gen) -> Self {
        let text = |g: &mut Gen| Text::arbitrary(g).0;

        match u8::arbitrary(g) % 9 {
            0..=3 => Self::Logon {
                message: text(g),
                user: text(g),
                aliases: (0..u8::arbitrary(g) % 4)
                    .map(|_| Option::<Text>::arbitrary(g).map(|text| text.0))
                    .collect(),
                port: *g.choose(PORTS).unwrap(),
            },
            4 | 5 => Self::Count(i64::arbitrary(g), text(g)),
            6 => Self::Nested(Box::new(Self::arbitrary(g)), vec![(text(g), true)]),
            7 => {
                let mut json = || serde_json::json!({ "text": text(g), "port": g.choose(PORTS) });
                let raw = serde_json::value::to_raw_value(&json()).unwrap();
                Self::Json(json(), raw)
            }
            _ => Self::Idle,
        }
    }
}

/// A few events. The checks compare every value with every string, so 100 would take minutes.
#[derive(Clone, Debug)]
struct Events(Vec<Event>);

impl Arbitrary for Events {
    fn arbitrary(g: &mut Gen) -> Self {
        Self(
            (0..u8::arbitrary(g) % 6)
                .map(|_| Event::arbitrary(g))
                .collect(),
        )
    }

    fn shrink(&self) -> Box<dyn Iterator<Item = Self>> {
        Box::new(self.0.shrink().map(Self))
    }
}

/// What `mask_text` has to find, written without regard to speed.
fn contains_word(text: &str, word: &str) -> bool {
    let (text, word): (Vec<_>, Vec<_>) = (text.chars().collect(), word.chars().collect());
    let alphanumeric = |c: Option<&char>| c.is_some_and(|c| c.is_alphanumeric());

    (0..text.len()).any(|start| {
        let end = start + word.len();

        end <= text.len()
            && text[start..end].iter().zip(&word).all(|(a, b)| {
                a.to_lowercase().eq(b.to_lowercase()) || a.to_uppercase().eq(b.to_uppercase())
            })
            && !(alphanumeric(text[..start].last()) && alphanumeric(word.first()))
            && !(alphanumeric(word.last()) && alphanumeric(text.get(end)))
    })
}

quickcheck! {
    /// The central promise: nothing is lost or changed.
    fn restoring_masked_text_gives_the_text(known: Known, texts: Vec<Text>) -> bool {
        let session = known.session();
        let masked: Vec<_> = texts.iter().map(|text| session.mask_text(&text.0)).collect();

        texts.iter().zip(masked).all(|(text, masked)| session.restore(&masked) == text.0)
    }

    /// The same through a stored session, for structured data and with types intact.
    fn restoring_masked_json_gives_the_json(known: Known, events: Events) -> bool {
        let session = known.session();
        let mut json = serde_json::to_value(session.mask(&events.0)).unwrap();

        let stored = serde_json::to_string(&session).unwrap();
        let session: Session = serde_json::from_str(&stored).unwrap();
        session.restore_json(&mut json);

        json == serde_json::to_value(&events.0).unwrap()
    }

    /// No known value is left between the tokens.
    fn masked_text_contains_no_known_value(known: Known, text: Text) -> bool {
        let session = known.session();
        let masked = session.mask_text(&text.0);

        let between: Vec<_> = split_tokens(&masked);

        known.0.iter().filter(|(_, value)| value.chars().count() >= 3).all(|(_, value)| {
            !between.iter().any(|part| contains_word(part, value))
        })
    }

    /// Masking an event finds the values of its own fields wherever they are.
    fn masked_events_do_not_contain_their_own_users(events: Events) -> bool {
        let session = Session::new();
        let masked = serde_json::to_value(session.mask(&events.0)).unwrap();

        let mut strings = Vec::new();
        collect_strings(&masked, &mut strings);
        let mut users = Vec::new();
        events.0.iter().for_each(|event| collect_users(event, &mut users));

        users.iter().filter(|user| user.chars().count() >= 3).all(|user| {
            !strings.iter().flat_map(|s| split_tokens(s)).any(|part| contains_word(part, user))
        })
    }

    /// Chunk sizes do not change the result.
    fn streaming_equals_restoring_at_once(known: Known, text: Text, sizes: Vec<u8>) -> bool {
        let session = known.session();
        // Not masked first, so the answer also contains forged and unfinished tokens.
        let answer = text.0;

        let mut restorer = session.restorer();
        let mut output = String::new();
        let mut rest: Vec<char> = answer.chars().rev().collect();
        let mut sizes = sizes.iter().cycle();

        while !rest.is_empty() {
            let size = usize::from(sizes.next().copied().unwrap_or(1) % 5) + 1;
            let chunk: String = (0..size).filter_map(|_| rest.pop()).collect();
            output += &restorer.push(&chunk);
        }
        output += &restorer.finish();

        output == session.restore(&answer)
    }

    /// Two different values never share a token.
    fn tokens_are_unique(known: Known) -> bool {
        let session = Session::new();

        known.0.iter().all(|(class, value)| {
            let token = session.token(class, value);
            session.restore(&token) == *value
        })
    }
}

/// The text between the tokens. Masked text contains no `<...>` with a number that is not a
/// token, which `text_that_looks_like_a_token_is_escaped` tests.
fn split_tokens(masked: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut end = 0;

    for (start, _) in masked.match_indices('<') {
        let Some(len) = masked[start..].find('>') else {
            continue;
        };
        let inner = &masked[start + 1..start + len];

        let is_token = inner.rsplit_once('_').is_some_and(|(class, number)| {
            !class.is_empty()
                && class.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                && number.starts_with(|c: char| c.is_ascii_digit())
        });
        if is_token {
            parts.push(&masked[end..start]);
            end = start + len + 1;
        }
    }

    parts.push(&masked[end..]);
    parts
}

fn collect_strings<'v>(value: &'v Value, strings: &mut Vec<&'v str>) {
    match value {
        Value::String(text) => strings.push(text),
        Value::Array(items) => items.iter().for_each(|item| collect_strings(item, strings)),
        Value::Object(map) => map.values().for_each(|item| collect_strings(item, strings)),
        _ => {}
    }
}

fn collect_users<'e>(event: &'e Event, users: &mut Vec<&'e str>) {
    match event {
        Event::Logon { user, aliases, .. } => {
            users.push(user);
            users.extend(aliases.iter().flatten().map(String::as_str));
        }
        Event::Nested(event, _) => collect_users(event, users),
        Event::Count(..) | Event::Json(..) | Event::Idle => {}
    }
}
