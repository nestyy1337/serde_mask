//! The session: issuing tokens, finding known values in text, restoring, and storing.

use serde_json::json;
use serde_mask::{Mask, Session};

/// A session that knows some values, each as `(class, value)`.
fn session(values: &[(&str, &str)]) -> Session {
    let session = Session::new();
    for (class, value) in values {
        session.token(class, value);
    }
    session
}

#[test]
fn the_same_value_gets_the_same_token() {
    let session = Session::new();

    assert_eq!(session.token("user", "jdoe"), "<USER_1>");
    assert_eq!(session.token("user", "asmith"), "<USER_2>");
    assert_eq!(session.token("user", "jdoe"), "<USER_1>");
    assert_eq!(session.token("host", "jdoe"), "<HOST_1>");
}

#[test]
fn spellings_share_a_number_and_restore_exactly() {
    let session = session(&[("host", "DC01")]);

    assert_eq!(session.token("host", "dc01"), "<HOST_1b>");
    assert_eq!(session.mask_text("Dc01 DC01"), "<HOST_1c> <HOST_1>");
    assert_eq!(session.restore("<HOST_1b> <HOST_1c>"), "dc01 Dc01");
}

/// There are 26 letters and more ways than that to write a long name.
#[test]
fn more_spellings_than_letters() {
    let session = Session::new();
    let spellings: Vec<String> = (0..64)
        .map(|bits| {
            "abcdef"
                .char_indices()
                .map(|(i, c)| match bits >> i & 1 {
                    1 => c.to_ascii_uppercase(),
                    _ => c,
                })
                .collect()
        })
        .collect();

    let tokens: Vec<_> = spellings.iter().map(|s| session.token("x", s)).collect();

    assert_eq!(tokens[25], "<X_1z>");
    assert_eq!(tokens[26], "<X_2>");
    for (token, spelling) in tokens.iter().zip(&spellings) {
        assert_eq!(session.restore(token), *spelling);
    }
}

#[test]
fn class_names_are_normalized() {
    let session = Session::new();

    assert_eq!(session.token("internal-ip", "a"), "<INTERNAL_IP_1>");
    assert_eq!(session.token("INTERNAL_IP", "b"), "<INTERNAL_IP_2>");
    assert_eq!(session.token("", "c"), "<MASKED_1>");
    assert_eq!(session.token("ż>", "d"), "<___1>");
    assert_eq!(session.restore("<___1>"), "d");
}

#[test]
fn kept_and_empty_values_are_never_masked() {
    #[derive(Mask)]
    struct Event {
        #[mask(user)]
        users: Vec<String>,
        #[mask(port)]
        port: u16,
        message: String,
    }

    let session = Session::new().keep(["-", "System", "0"]);
    let event = Event {
        users: vec!["-".into(), "SYSTEM".into(), String::new()],
        port: 0,
        message: "system started".into(),
    };

    assert_eq!(
        serde_json::to_value(session.mask(&event)).unwrap(),
        json!({ "users": ["-", "SYSTEM", ""], "port": 0, "message": "system started" })
    );
}

#[test]
fn text_matches_are_whole_words() {
    let session = session(&[
        ("ip", "10.0.0.1"),
        ("user", "ann"),
        ("domain", "CORP"),
        ("id", "S-1-5-21"),
    ]);

    for (text, masked) in [
        ("10.0.0.1:443", "<IP_1>:443"),
        ("10.0.0.12", "10.0.0.12"),
        ("210.0.0.1", "210.0.0.1"),
        ("annual", "annual"),
        ("joann", "joann"),
        (r"corp\ann", r"<DOMAIN_1b>\<USER_1>"),
        ("ann@corp.com", "<USER_1>@<DOMAIN_1b>.com"),
        ("svc_ann", "svc_<USER_1>"),
        ("(S-1-5-21)", "(<ID_1>)"),
        ("żann", "żann"),
        ("ann", "<USER_1>"),
    ] {
        assert_eq!(session.mask_text(text), masked);
    }
}

#[test]
fn short_values_are_masked_in_their_field_only() {
    let session = session(&[("user", "al"), ("user", "bob")]);

    assert_eq!(session.token("user", "al"), "<USER_1>");
    assert_eq!(session.mask_text("al and bob"), "al and <USER_2>");
}

#[test]
fn the_longest_match_wins_but_only_if_it_is_a_whole_word() {
    let session = session(&[("user", "john"), ("name", "john sm"), ("name", "john doe")]);

    assert_eq!(session.mask_text("john doe"), "<NAME_2>");
    assert_eq!(session.mask_text("john smith"), "<USER_1> smith");
}

#[test]
fn case_is_ignored_outside_ascii() {
    let session = session(&[("name", "Głuch")]);

    assert_eq!(
        session.mask_text("GŁUCH głuch Głuch"),
        "<NAME_1b> <NAME_1c> <NAME_1>"
    );
}

#[test]
fn mixed_case_is_ignored_outside_ascii() {
    let session = session(&[("host", "ŁÓDŹ"), ("street", "Straße"), ("name", "ΟΔΟΣ")]);

    assert_eq!(
        session.mask_text("ŁÓDŹ Łódź łÓdŹ"),
        "<HOST_1> <HOST_1b> <HOST_1c>"
    );
    // The length changes: `ß` is `SS` in uppercase. `ς` is a `σ` at the end of a word.
    assert_eq!(
        session.mask_text("é STRASSE, Straßen, STRAẞE οδος"),
        "é <STREET_1b>, Straßen, <STREET_1c> <NAME_1b>"
    );

    let session = Session::new().keep(["ŁÓDŹ"]);
    assert_eq!(session.token("host", "Łódź"), "Łódź");
}

/// A match must not end inside a character, here after the first `s` of `ß`.
#[test]
fn half_a_character_does_not_match() {
    let session = session(&[("name", "-s-"), ("name", "a-s")]);

    assert_eq!(session.mask_text("a-ß -ß-"), "a-ß -ß-");
}

#[test]
fn every_character_that_has_a_case() {
    let session = Session::new();
    let mut words = Vec::new();

    for c in '\0'..=char::MAX {
        let (lower, upper) = (c.to_lowercase().to_string(), c.to_uppercase().to_string());
        if lower == upper {
            continue;
        }

        // The number makes the value unique, so that no other character can be what is found.
        let number = u32::from(c);
        session.token("x", &format!("a{c}{number}"));
        words.extend([lower, upper].map(|spelling| format!("a{spelling}{number}")));
    }

    let text = words.join(" ");
    let masked = session.mask_text(&text);

    let missed: Vec<_> = masked
        .split(' ')
        .filter(|word| !word.starts_with("<X_"))
        .collect();
    assert_eq!(missed, [""; 0]);
    assert_eq!(session.restore(&masked), text);
}

/// `LITERAL` is the class of text that looks like a token, but it is also a valid name.
#[test]
fn a_class_named_literal_is_a_class_like_any_other() {
    let session = session(&[("literal", "hunter2")]);

    assert_eq!(session.mask_text("is hunter2"), "is <LITERAL_1>");
}

/// Input that already contains something like a token must come back unchanged. Otherwise
/// whoever writes a log line decides which secret appears in the answer.
#[test]
fn text_that_looks_like_a_token_is_escaped() {
    let session = session(&[("password", "hunter2")]);

    let text = "forged <PASSWORD_1> and <password_1> and hunter2";
    let masked = session.mask_text(text);

    assert_eq!(
        masked,
        "forged <LITERAL_1> and <LITERAL_1b> and <PASSWORD_1>"
    );
    assert_eq!(session.restore(&masked), text);
}

#[test]
fn restore_accepts_changed_case_and_ignores_the_rest() {
    let session = session(&[("user", "jdoe")]);

    for (answer, restored) in [
        ("<USER_1>", "jdoe"),
        ("<user_1>", "jdoe"),
        ("<<USER_1>>", "<jdoe>"),
        (r"C:\Users\<USER_1>\", r"C:\Users\jdoe\"),
        ("<USER_1>'s", "jdoe's"),
        ("<USER_2>", "<USER_2>"),
        ("<USER_11>", "<USER_11>"),
        ("<USER_01>", "<USER_01>"),
        ("<USER_1", "<USER_1"),
        ("< USER_1>", "< USER_1>"),
        ("USER_1", "USER_1"),
        ("<_1> <1> <> <", "<_1> <1> <> <"),
    ] {
        assert_eq!(session.restore(answer), restored);
    }
}

#[test]
fn restoring_does_not_restore_twice() {
    let session = session(&[("user", "<HOST_1>"), ("host", "dc01")]);

    assert_eq!(session.restore("<USER_1>"), "<HOST_1>");
}

#[test]
fn unknown_tokens_are_reported() {
    let session = session(&[("user", "jdoe")]);

    assert_eq!(
        session.unknown_tokens("<USER_1>, <user_1>, <USER_7> and <b>"),
        ["<USER_7>"]
    );

    // None of these is a token: no class, no number, two letters, a letter before the number.
    assert_eq!(
        session.unknown_tokens("<_1> <A_> <A_b> <A_1bc> <A_b1> <A1> <A 1>"),
        [""; 0]
    );
}

#[test]
fn restoring_json_restores_types_and_keys() {
    #[derive(Mask)]
    struct Event {
        #[mask(path)]
        path: String,
        #[mask(x)]
        numbers: (u64, i8, f64, bool),
        #[mask(big)]
        big: u128,
        #[mask(port)]
        port: String,
    }

    let session = Session::new();
    let event = Event {
        path: r#"C:\a "b""#.into(),
        numbers: (u64::MAX, -1, 0.1, true),
        big: u128::MAX,
        port: "443".into(),
    };
    serde_json::to_string(&session.mask(&event)).unwrap();

    // The shape of the answer is up to the model.
    let mut answer = json!({
        "path": "<PATH_1>",
        "in text": "<X_1> at <PATH_1>",
        "numbers": ["<X_1>", "<X_2>", "<X_3>", "<X_4>"],
        "<BIG_1>": "<BIG_1>",
        "port": "<PORT_1>",
    });
    session.restore_json(&mut answer);

    // Too large for a number in a `Value`, unless `arbitrary_precision` is enabled.
    let digits = u128::MAX.to_string();
    let big = answer.as_object_mut().unwrap().remove(&digits).unwrap();
    assert_eq!(big.to_string().trim_matches('"'), digits);

    assert_eq!(
        answer,
        json!({
            "path": r#"C:\a "b""#,
            "in text": r#"18446744073709551615 at C:\a "b""#,
            "numbers": [u64::MAX, -1, 0.1, true],
            "port": "443",
        })
    );
}

#[test]
fn a_stored_session_continues() {
    let original = session(&[("user", "jdoe"), ("user", "JDOE"), ("host", "dc01")]);
    let original = original.keep(["SYSTEM"]);
    original.mask_text("<LITERAL_1>");

    let stored = serde_json::to_string(&original).unwrap();
    let session: Session = serde_json::from_str(&stored).unwrap();

    assert_eq!(serde_json::to_string(&session).unwrap(), stored);
    assert_eq!(session.restore("<USER_1b>@<HOST_1>"), "JDOE@dc01");
    assert_eq!(session.mask_text("jdoe SYSTEM"), "<USER_1> SYSTEM");
    assert_eq!(session.token("user", "Jdoe"), "<USER_1c>");
    assert_eq!(session.token("user", "asmith"), "<USER_2>");
}

/// Sessions outlive a release of this crate, so the format must not change by accident.
#[test]
fn the_stored_format() {
    #[derive(Mask)]
    struct Port(#[mask(port)] u16);

    let session = session(&[("user", "jdoe"), ("user", "JDOE")]).keep(["SYSTEM", "-"]);
    serde_json::to_string(&session.mask(&Port(443))).unwrap();

    assert_eq!(
        serde_json::to_value(&session).unwrap(),
        json!({
            "keep": ["-", "system"],
            "entries": [
                { "class": "USER", "number": 1, "value": "jdoe" },
                { "class": "USER", "number": 1, "spelling": 1, "value": "JDOE" },
                { "class": "PORT", "number": 1, "value": "443", "json": true },
            ],
        })
    );
}

#[test]
fn the_order_of_stored_entries_does_not_matter() {
    let stored = json!({
        "keep": [],
        "entries": [
            { "class": "USER", "number": 2, "value": "asmith" },
            { "class": "USER", "number": 1, "spelling": 1, "value": "JDOE" },
            { "class": "USER", "number": 1, "value": "jdoe" },
        ],
    });
    let session: Session = serde_json::from_value(stored).unwrap();

    assert_eq!(session.token("user", "Jdoe"), "<USER_1c>");
    assert_eq!(session.token("user", "bob"), "<USER_3>");
}

#[test]
fn a_damaged_stored_session_is_rejected_without_quoting_it() {
    let entry = json!({ "class": "USER", "number": 1, "value": "hunter2" });
    let lowercase = json!({ "class": "user", "number": 1, "value": "hunter2" });
    let spelling = json!({ "class": "USER", "number": 1, "spelling": 26, "value": "hunter2" });

    for entries in [json!([entry, entry]), json!([lowercase]), json!([spelling])] {
        let stored = json!({ "keep": [], "entries": entries });
        let error = serde_json::from_value::<Session>(stored).unwrap_err();

        assert!(!error.to_string().contains("hunter2"), "{error}");
    }
}

#[test]
fn debug_output_contains_no_values() {
    let session = session(&[("password", "hunter2")]);
    let masked = session.mask("hunter2");
    let mut restorer = session.restorer();
    let _ = restorer.push("<PASSWORD_1> <PASS");

    assert_eq!(format!("{session:?}"), "Session { tokens: 1, .. }");
    assert_eq!(format!("{masked:?}"), "Masked { .. }");
    assert!(!format!("{restorer:?}").contains("hunter2"));
}

#[test]
fn a_stream_with_chunks_of_any_length() {
    let session = session(&[("user", "jdoe")]);
    let long = "x".repeat(500);
    let mut restorer = session.restorer();

    // The start of a token is held back, also at the end of a long chunk.
    assert_eq!(restorer.push(&format!("{long}<USE")), long);
    assert_eq!(restorer.push("R_1>!"), "jdoe!");

    // What cannot become a token is not held back forever.
    assert_eq!(restorer.push("<"), "");
    assert_eq!(restorer.push(&long), format!("<{long}"));
    assert_eq!(restorer.push("<USER_1"), "");
    assert_eq!(restorer.finish(), "<USER_1");
}

/// The longest token there is must fit in what a stream holds back.
#[test]
fn a_stream_with_a_long_class_name() {
    let session = Session::new();
    let token = session.token(&"x".repeat(1000), "jdoe");
    let mut restorer = session.restorer();

    let mut output: String = token
        .chars()
        .map(|c| restorer.push(c.encode_utf8(&mut [0; 4])))
        .collect();
    output += &restorer.finish();

    assert_eq!(output, "jdoe");
}

#[test]
fn threads_agree_on_tokens() {
    let session = Session::new();
    let session = &session;
    let names: Vec<_> = (0..50).map(|i| format!("user{i}")).collect();

    let tokens: Vec<Vec<_>> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| names.iter().map(|n| session.token("user", n)).collect()))
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });

    assert!(tokens.iter().all(|t| *t == tokens[0]));
    for (token, name) in tokens[0].iter().zip(&names) {
        assert_eq!(session.restore(token), *name);
    }
}

/// A value masked with one session can contain a value masked with another.
#[test]
fn sessions_nest() {
    #[derive(Mask)]
    struct Outer {
        #[mask(with = inner)]
        inner: String,
        #[mask(user)]
        user: String,
    }

    #[derive(Mask)]
    struct Inner<'a> {
        #[mask(host)]
        host: &'a str,
    }

    fn inner(host: &str, _: &Session) -> serde_json::Value {
        serde_json::to_value(Session::new().mask(&Inner { host })).unwrap()
    }

    let session = Session::new();
    let value = Outer {
        inner: "dc01".into(),
        user: "jdoe".into(),
    };

    assert_eq!(
        serde_json::to_value(session.mask(&value)).unwrap(),
        json!({ "inner": { "host": "<HOST_1>" }, "user": "<USER_1>" })
    );

    // Both sessions have issued a first token, so only restoring shows which one was used.
    assert_eq!(session.restore("<HOST_1> <USER_1>"), "<HOST_1> jdoe");
}
