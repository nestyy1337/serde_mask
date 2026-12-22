//! Real Windows events from recorded attacks, masked the way a SOC tool would.
//!
//! The other tests use input written to fit the crate. These events were not: the same account
//! occurs as `pgustavo`, `THESHIRE\pgustavo` and in paths, hosts with and without a domain, and
//! most of it is repeated in a free-text `Message`.

// Functions for `#[mask(with = ...)]` get a reference to the field, as in serde.
#![allow(clippy::ref_option)]

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use serde_mask::{Mask, Session};

/// Everything in the recordings that identifies a person, a machine or the network.
///
/// The check is a plain search that ignores case. It knows nothing about how masking works.
const IDENTITIES: &[&str] = &[
    "pgustavo",
    "sbeavers",
    "wardog",
    "theshire",
    "mordordc",
    "workstation5",
    "workstation6",
    "workstation7",
    "172.18.",
    "S-1-5-21-",
];

#[derive(Debug, Deserialize, Serialize, Mask)]
#[serde(rename_all = "PascalCase")]
struct Event {
    #[serde(rename = "EventID")]
    id: u32,

    #[mask(with = host)]
    hostname: String,

    #[mask(with = account)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[mask(with = account)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_name: Option<String>,
    #[mask(with = account)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject_user_name: Option<String>,
    #[mask(with = account)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_user_name: Option<String>,

    #[mask(domain)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    #[mask(domain)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject_domain_name: Option<String>,
    #[mask(domain)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_domain_name: Option<String>,

    #[mask(with = sid)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject_user_sid: Option<String>,
    #[mask(with = sid)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_user_sid: Option<String>,

    #[mask(ip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ip_address: Option<String>,
    #[mask(ip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_ip: Option<String>,
    #[mask(ip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    destination_ip: Option<String>,

    #[mask(ip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_address: Option<String>,
    #[mask(ip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dest_address: Option<String>,

    #[mask(with = optional_host)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_server_name: Option<String>,

    #[mask(plain)]
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// The fields without a type of their own.
#[derive(Mask)]
struct Rest(#[mask(plain)] Map<String, Value>);

impl Event {
    fn rest_only(&self) -> Rest {
        Rest(self.rest.clone())
    }
}

/// `WORKSTATION5.theshire.local` is a host in a domain, and both occur alone elsewhere.
fn host(value: &str, session: &Session) -> String {
    match value.split_once('.') {
        Some((host, domain)) => {
            let host = session.token("host", host);
            let domain = match domain.split_once('.') {
                Some((name, suffix)) => {
                    format!(
                        "{}.{}",
                        session.token("domain", name),
                        session.mask_text(suffix)
                    )
                }
                None => session.token("domain", domain),
            };
            format!("{host}.{domain}")
        }
        None => session.token("host", value),
    }
}

fn optional_host(value: &Option<String>, session: &Session) -> Option<String> {
    value.as_deref().map(|value| host(value, session))
}

/// `DOMAIN\user`, `user@DOMAIN`, `user`, or the account of a machine, `HOST$`. With one token for
/// the whole of `user@DOMAIN`, the model could not tell that it is the same user.
fn account(value: &Option<String>, session: &Session) -> Option<String> {
    let name = |name: &str| match name.strip_suffix('$') {
        Some(host) => session.token("host", host) + "$",
        None => session.token("user", name),
    };

    value.as_deref().map(|value| {
        if let Some((domain, user)) = value.split_once('\\') {
            format!("{}\\{}", session.token("domain", domain), name(user))
        } else if let Some((user, domain)) = value.split_once('@') {
            format!("{}@{}", name(user), session.token("domain", domain))
        } else {
            name(value)
        }
    })
}

/// The last number of a domain SID is the account and the rest is the domain. Group lists repeat
/// the domain part with well-known accounts, such as 512 for Domain Admins.
fn sid(value: &Option<String>, session: &Session) -> Option<String> {
    value.as_deref().map(|value| match value.rsplit_once('-') {
        Some((domain, account)) if value.starts_with("S-1-5-21-") => {
            format!("{}-{account}", session.token("domain_sid", domain))
        }
        _ => session.token("sid", value),
    })
}

fn events() -> Vec<Event> {
    include_str!("fixtures/windows_events.ndjson")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn session() -> Session {
    Session::new().keep([
        "-",
        "SYSTEM",
        "LOCAL SERVICE",
        "NETWORK SERVICE",
        "NT AUTHORITY",
        "S-1-0-0",
        "S-1-5-18",
        "::1",
    ])
}

/// Lists identities with the text around them.
fn leaks(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();

    IDENTITIES
        .iter()
        .flat_map(|identity| {
            lower
                .match_indices(&identity.to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .map(|(start, found)| {
            let context = start.saturating_sub(30)..(start + found.len() + 20).min(lower.len());
            lower.get(context).unwrap_or(found).to_owned()
        })
        .collect()
}

#[test]
fn nothing_that_identifies_the_network_is_left() {
    let events = events();
    let original = serde_json::to_string(&events).unwrap();
    assert!(
        leaks(&original).len() > 500,
        "the fixture has lost its contents"
    );

    let session = session();
    let masked = serde_json::to_string(&session.mask(&events)).unwrap();

    let leaks = leaks(&masked);
    assert!(leaks.is_empty(), "{} leaks: {leaks:#?}", leaks.len());
}

/// `rest` holds fields that nobody looked at. A single event may name a host only there, where
/// it is masked if the session was told about the host before.
#[test]
fn an_inventory_covers_fields_that_are_not_marked() {
    let mut without_inventory = 0;

    for event in events() {
        let masked = serde_json::to_string(&session().mask(&event.rest_only())).unwrap();
        without_inventory += leaks(&masked).len();

        let session = session();
        for (class, values) in [
            ("user", &["pgustavo", "sbeavers", "wardog"][..]),
            (
                "host",
                &["MORDORDC", "WORKSTATION5", "WORKSTATION6", "WORKSTATION7"],
            ),
            ("domain", &["THESHIRE"]),
        ] {
            for value in values {
                session.token(class, value);
            }
        }

        let masked = serde_json::to_string(&session.mask(&event.rest_only())).unwrap();
        let leaks: Vec<_> = leaks(&masked)
            .into_iter()
            // Addresses and SIDs are not in the inventory.
            .filter(|leak| !leak.contains("172.18.") && !leak.contains("s-1-5-21-"))
            .collect();
        assert_eq!(leaks, [""; 0]);
    }

    assert!(without_inventory > 100, "the test no longer shows anything");
}

#[test]
fn every_event_is_restored() {
    let events = events();
    let session = session();

    for event in &events {
        let mut json = serde_json::to_value(session.mask(event)).unwrap();
        session.restore_json(&mut json);

        assert_eq!(json, serde_json::to_value(event).unwrap());
    }
}

/// An agent loop: events go in, the model asks for a tool, the result goes back, and the user
/// reads the answer as it is streamed. The model is scripted and sees masked text only.
#[test]
fn a_conversation_with_a_tool_call() {
    let events = events();
    let (logons, others): (Vec<_>, Vec<_>) = events.into_iter().partition(|event| event.id == 4648);
    let session = session();

    // The model picks an account and asks for its other events.
    let prompt = serde_json::to_string(&session.mask(&logons)).unwrap();
    let seen: Value = serde_json::from_str(&prompt).unwrap();
    let user = seen[0]["SubjectUserName"].as_str().unwrap();
    let mut call = json!({ "tool": "search", "arguments": { "user": user, "limit": 5 } });

    // The tool runs with the real name.
    session.restore_json(&mut call);
    let user = call["arguments"]["user"].as_str().unwrap();
    assert!(IDENTITIES.contains(&user), "{user}");

    let found: Vec<_> = others
        .into_iter()
        .filter(|event| event.subject_user_name.as_deref() == Some(user))
        .collect();
    assert!(!found.is_empty());

    // The process goes on in another request, so the session is stored in between.
    let session: Session = serde_json::from_str(&serde_json::to_string(&session).unwrap()).unwrap();
    let result = serde_json::to_string(&session.mask(&found)).unwrap();
    assert_eq!(leaks(&prompt), [""; 0]);
    assert_eq!(leaks(&result), [""; 0]);

    // The second message uses the token of the first.
    let token = session.token("user", user);
    assert!(prompt.contains(&token) && result.contains(&token));

    let answer = format!("Disable {token} and check C:\\Users\\{token}. {{\"user\": \"{token}\"}}");
    assert_eq!(session.unknown_tokens(&answer), [] as [&str; 0]);

    let mut restorer = session.restorer();
    let mut shown: String = answer
        .as_bytes()
        .chunks(3)
        .map(|chunk| restorer.push(std::str::from_utf8(chunk).unwrap()))
        .collect();
    shown += &restorer.finish();

    assert_eq!(
        shown,
        format!("Disable {user} and check C:\\Users\\{user}. {{\"user\": \"{user}\"}}")
    );
}
