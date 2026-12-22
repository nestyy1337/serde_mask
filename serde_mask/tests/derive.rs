//! The derive against serde's own derive.
//!
//! `check` compares the two on types that use serde's attributes. Whatever serde writes for a
//! value, masking and restoring it has to produce the same.

// Functions for `serialize_with` get a reference to the field.
#![allow(clippy::trivially_copy_pass_by_ref)]

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    marker::PhantomData,
    net::IpAddr,
};

use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::{Value, json, to_value, value::RawValue};
use serde_mask::{Mask, Session};
use serde_test::{Configure, Token, assert_ser_tokens};

/// Masks a value, checks that restoring gives what serde writes, and returns the masked JSON.
#[track_caller]
fn check<T: Serialize + Mask>(value: &T) -> Value {
    let session = Session::new();
    let masked = to_value(session.mask(value)).unwrap();

    let mut restored = masked.clone();
    session.restore_json(&mut restored);
    assert_eq!(restored, to_value(value).unwrap());

    masked
}

#[test]
fn named_fields() {
    #[derive(Serialize, Mask)]
    struct Logon {
        #[mask(user)]
        user: String,
        #[mask(port)]
        port: u16,
        #[mask(flag)]
        admin: bool,
        attempts: u32,
        message: String,
    }

    let masked = check(&Logon {
        user: "jdoe".into(),
        port: 4444,
        admin: true,
        attempts: 3,
        message: "jdoe on 4444".into(),
    });

    assert_eq!(
        masked,
        json!({
            "user": "<USER_1>",
            "port": "<PORT_1>",
            "admin": "<FLAG_1>",
            "attempts": 3,
            "message": "<USER_1> on <PORT_1>",
        })
    );
}

#[test]
fn tuple_newtype_and_unit_structs() {
    #[derive(Serialize, Mask)]
    struct Pair(#[mask(user)] String, u8);

    #[derive(Serialize, Mask)]
    struct Newtype(#[mask(user)] String);

    #[derive(Serialize, Mask)]
    #[serde(transparent)]
    struct Transparent {
        #[mask(user)]
        name: String,
    }

    #[derive(Serialize, Mask)]
    struct Unit;

    assert_eq!(check(&Pair("jdoe".into(), 1)), json!(["<USER_1>", 1]));
    assert_eq!(check(&Newtype("jdoe".into())), json!("<USER_1>"));
    assert_eq!(
        check(&Transparent {
            name: "jdoe".into()
        }),
        json!("<USER_1>")
    );
    assert_eq!(check(&Unit), json!(null));
}

#[test]
fn renamed_and_skipped_fields() {
    #[derive(Serialize, Mask)]
    #[serde(rename_all = "camelCase")]
    struct Event {
        #[mask(user)]
        user_name: String,
        #[serde(rename = "@timestamp")]
        time: String,
        #[mask(user)]
        #[serde(skip_serializing_if = "Option::is_none")]
        absent: Option<String>,
        #[mask(user)]
        empty: Option<String>,
        // `Skipped` implements neither trait, which must not matter.
        #[serde(skip)]
        _internal: Skipped,
    }

    struct Skipped;

    let masked = check(&Event {
        user_name: "jdoe".into(),
        time: "now".into(),
        absent: None,
        empty: None,
        _internal: Skipped,
    });

    assert_eq!(
        masked,
        json!({ "userName": "<USER_1>", "@timestamp": "now", "empty": null })
    );
}

#[test]
fn flattened_fields() {
    #[derive(Serialize, Mask)]
    struct Event {
        id: u8,
        #[serde(flatten)]
        host: Host,
        #[serde(flatten)]
        optional: Option<Host2>,
        #[mask(plain)]
        #[serde(flatten)]
        rest: serde_json::Map<String, Value>,
    }

    #[derive(Serialize, Mask)]
    struct Host {
        #[mask(host)]
        name: String,
    }

    #[derive(Serialize, Mask)]
    struct Host2 {
        #[mask(host)]
        previous_name: String,
    }

    let masked = check(&Event {
        id: 1,
        host: Host {
            name: "dc01".into(),
        },
        optional: Some(Host2 {
            previous_name: "dc00".into(),
        }),
        rest: json!({ "note": "seen on dc01", "nested": [{ "dc00": 1 }] })
            .as_object()
            .unwrap()
            .clone(),
    });

    assert_eq!(
        masked,
        json!({
            "id": 1,
            "name": "<HOST_1>",
            "previous_name": "<HOST_2>",
            "note": "seen on <HOST_1>",
            "nested": [{ "<HOST_2>": 1 }],
        })
    );
}

/// Serde decides where a skipped field is left out, and in one place it is not: the derive
/// rejects `skip` on the only field of a tuple struct, see `compile_fail.rs`.
#[test]
fn a_skipped_field_is_never_written() {
    macro_rules! check_skipped {
        ($($skip:ident)*) => { $({
            #[derive(Serialize, Mask)]
            struct Named { #[serde($skip)] #[mask(secret)] _password: String }

            #[allow(dead_code)]
            #[derive(Serialize, Mask)]
            struct Pair(#[serde($skip)] #[mask(secret)] String, #[mask(user)] String);

            #[derive(Serialize, Mask)]
            #[serde(transparent)]
            struct Transparent { #[serde($skip)] #[mask(plain)] _password: String, name: String }

            check_skipped!(@enum $skip #[serde(rename = "event")]);
            check_skipped!(@enum $skip #[serde(tag = "t", content = "c")]);
            check_skipped!(@enum $skip #[serde(untagged)]);

            let secret = || "hunter2".to_owned();
            assert_eq!(check(&Named { _password: secret() }), json!({}));
            assert_eq!(check(&Pair(secret(), "jdoe".into())), json!(["<USER_1>"]));
            assert_eq!(check(&Transparent { _password: secret(), name: "x".into() }), json!("x"));
        })* };

        (@enum $skip:ident #[$attribute:meta]) => {{
            #[derive(Serialize, Mask)]
            #[$attribute]
            enum Event {
                One(#[serde($skip)] #[mask(secret)] String),
                Two(#[serde($skip)] #[mask(plain)] String, #[mask(user)] String),
                Named { #[serde($skip)] _password: String, ok: bool },
            }

            let masked = check(&[
                Event::One("hunter2".into()),
                Event::Two("hunter2".into(), "jdoe".into()),
                Event::Named { _password: "hunter2".into(), ok: true },
            ]);
            assert!(!masked.to_string().contains("hunter2"), "{masked}");
        }};
    }

    check_skipped!(skip skip_serializing);
}

#[test]
fn every_enum_representation() {
    macro_rules! check_enum {
        ($(#[$attribute:meta])* => $($expected:tt)*) => {{
            #[derive(Serialize, Mask)]
            #[serde(rename_all = "snake_case")]
            $(#[$attribute])*
            enum Event {
                Boot,
                Logon { #[mask(user)] user: String, ok: bool },
                Host(Named),
            }

            #[derive(Serialize, Mask)]
            struct Named { #[mask(host)] name: String }

            let events = vec![
                Event::Boot,
                Event::Logon { user: "jdoe".into(), ok: true },
                Event::Host(Named { name: "dc01".into() }),
            ];
            assert_eq!(check(&events), json!($($expected)*));
        }};
    }

    check_enum!(#[serde(rename = "event")] => [
        "boot",
        { "logon": { "user": "<USER_1>", "ok": true } },
        { "host": { "name": "<HOST_1>" } },
    ]);
    check_enum!(#[serde(tag = "type")] => [
        { "type": "boot" },
        { "type": "logon", "user": "<USER_1>", "ok": true },
        { "type": "host", "name": "<HOST_1>" },
    ]);
    check_enum!(#[serde(tag = "t", content = "c")] => [
        { "t": "boot" },
        { "t": "logon", "c": { "user": "<USER_1>", "ok": true } },
        { "t": "host", "c": { "name": "<HOST_1>" } },
    ]);
    check_enum!(#[serde(untagged)] => [
        null,
        { "user": "<USER_1>", "ok": true },
        { "name": "<HOST_1>" },
    ]);
}

#[test]
fn enum_tuple_variants() {
    #[derive(Serialize, Mask)]
    enum Target {
        Socket(#[mask(ip)] String, u16),
        Name(#[mask(host)] String),
    }

    let targets = [
        Target::Socket("10.0.0.7".into(), 443),
        Target::Name("dc01".into()),
    ];

    assert_eq!(
        check(&targets),
        json!([{ "Socket": ["<IP_1>", 443] }, { "Name": "<HOST_1>" }])
    );
}

#[test]
fn a_class_covers_everything_inside_the_field() {
    #[derive(Serialize)]
    enum Role {
        Admin,
        Custom(String),
    }

    #[derive(Serialize)]
    struct Inner {
        id: u64,
        ratio: f64,
        initial: char,
    }

    #[derive(Serialize, Mask)]
    struct Event {
        #[mask(role)]
        roles: Vec<Role>,
        #[mask(x)]
        inner: Inner,
        #[mask(ip)]
        ip: IpAddr,
        #[mask(count)]
        by_user: BTreeMap<String, u32>,
        #[mask(raw)]
        raw: Value,
    }

    let masked = check(&Event {
        roles: vec![Role::Admin, Role::Custom("dba".into())],
        inner: Inner {
            id: u64::MAX,
            ratio: 0.5,
            initial: 'q',
        },
        ip: [10, 0, 0, 7].into(),
        by_user: [("jdoe".into(), 7)].into(),
        raw: json!([null, -1, "s"]),
    });

    assert_eq!(
        masked,
        json!({
            "roles": ["<ROLE_1>", { "Custom": "<ROLE_2>" }],
            "inner": { "id": "<X_1>", "ratio": "<X_2>", "initial": "<X_3>" },
            "ip": "<IP_1>",
            "by_user": { "<COUNT_1>": "<COUNT_2>" },
            "raw": [null, "<RAW_1>", "<RAW_2>"],
        })
    );
}

#[test]
fn fields_with_a_custom_serializer() {
    mod hex {
        pub fn serialize<S: serde::Serializer>(
            value: &u32,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.collect_str(&format_args!("{value:#x}"))
        }
    }

    fn joined<S: Serializer>(value: &[String], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.join(","))
    }

    #[derive(Serialize, Mask)]
    struct Event {
        #[mask(logon)]
        #[serde(with = "hex")]
        logon_id: u32,
        #[mask(plain)]
        #[serde(serialize_with = "joined")]
        tags: Vec<String>,
    }

    let masked = check(&Event {
        logon_id: 0xc61d9,
        tags: vec!["a".into(), "0xC61D9".into()],
    });

    assert_eq!(
        masked,
        json!({ "logon_id": "<LOGON_1>", "tags": "a,<LOGON_1b>" })
    );
}

#[test]
fn generic_and_borrowed_types() {
    #[derive(Serialize, Mask)]
    #[serde(bound(serialize = "T: Serialize, U: Serialize"))]
    struct Event<'a, T, U: Clone, const N: usize>
    where
        T: PartialEq,
    {
        #[mask(user)]
        user: Cow<'a, str>,
        payload: T,
        #[mask(plain)]
        plain: &'a [U],
        #[mask(with = first)]
        text: &'a str,
        bytes: PhantomData<[u8; N]>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        children: Vec<Self>,
    }

    fn first(value: &str, session: &Session) -> String {
        let (first, rest) = value.split_at(1);
        session.token("first", first) + &session.mask_text(rest)
    }

    let event = |children| Event::<_, _, 4> {
        user: "jdoe".into(),
        payload: Some("jdoe".to_owned()),
        plain: &["jdoe"],
        text: "x jdoe",
        bytes: PhantomData,
        children,
    };

    let leaf = json!({
        "user": "<USER_1>",
        "payload": "<USER_1>",
        "plain": ["<USER_1>"],
        "text": "<FIRST_1> <USER_1>",
        "bytes": null,
    });
    let mut root = leaf.clone();
    root["children"] = json!([leaf]);

    assert_eq!(check(&event(vec![event(vec![])])), root);
}

/// A field of type `T::Item` needs a bound on that type. `PhantomData<T>` and skipped fields
/// need none.
#[test]
fn associated_and_phantom_types() {
    trait Source {
        type Id;
        type Payload;
    }

    // Has none of the traits that the fields need.
    struct Sysmon;

    impl Source for Sysmon {
        type Id = u32;
        type Payload = String;
    }

    #[derive(Serialize, Mask)]
    struct Record<S>
    where
        S: Source,
    {
        #[mask(id)]
        id: S::Id,
        related: Vec<S::Id>,
        payload: Option<S::Payload>,
        #[mask(plain)]
        plain: S::Payload,
        source: PhantomData<S>,
        #[serde(skip)]
        _skipped: Option<S>,
        #[serde(skip_serializing)]
        _not_serialized: Option<S>,
    }

    let masked = check(&Record::<Sysmon> {
        id: 4242,
        related: vec![1],
        payload: Some("record 4242".into()),
        plain: "4242".into(),
        source: PhantomData,
        _skipped: None,
        _not_serialized: Some(Sysmon),
    });

    assert_eq!(
        masked,
        json!({
            "id": "<ID_1>",
            "related": [1],
            "payload": "record <ID_1>",
            "plain": "<ID_1b>",
            "source": null,
        })
    );
}

/// The function gets the exact type of the field, whose parameters can be anywhere in it.
#[test]
fn functions_for_generic_fields() {
    fn first<T: AsRef<str>, const N: usize>(value: &([T; N], u8), session: &Session) -> String {
        session.token("user", value.0[0].as_ref())
    }

    #[derive(Mask)]
    struct Event<T: AsRef<str>, const N: usize> {
        #[mask(with = first)]
        users: ([T; N], u8),
    }

    let event = Event {
        users: (["jdoe", "asmith"], 2),
    };

    assert_eq!(
        to_value(Session::new().mask(&event)).unwrap(),
        json!({ "users": "<USER_1>" })
    );
}

#[test]
fn standard_containers() {
    #[derive(Serialize, Mask)]
    struct Name(#[mask(user)] String);

    let name = |s: &str| Name(s.into());

    assert_eq!(
        check(&(
            [name("ann")],
            vec![Some(name("ann")), None],
            HashMap::from([("ann", Box::new(name("bob")))]),
            Cow::Borrowed("bob"),
        )),
        json!([
            ["<USER_1>"],
            ["<USER_1>", null],
            { "<USER_1>": "<USER_2>" },
            "<USER_2>",
        ])
    );
}

/// The attribute names in a type must not collide with those in the generated code.
#[test]
fn unusual_names() {
    #[derive(Serialize, Mask)]
    struct r#Match {
        #[mask(type)]
        r#type: String,
        #[mask(with)]
        session: String,
        #[mask(user)]
        serializer: String,
        #[mask(value)]
        value: String,
    }

    assert_eq!(
        check(&r#Match {
            r#type: "aaa".into(),
            session: "bbb".into(),
            serializer: "ccc".into(),
            value: "ddd".into(),
        }),
        json!({
            "type": "<TYPE_1>",
            "session": "<WITH_1>",
            "serializer": "<USER_1>",
            "value": "<VALUE_1>",
        })
    );
}

/// Serde's own maps write whole entries. A type can also write keys and values separately.
#[test]
fn a_map_written_key_by_key() {
    struct Pairs;

    impl Serialize for Pairs {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut map = serializer.serialize_map(None)?;
            map.serialize_key("jdoe")?;
            map.serialize_value("dc01")?;
            map.end()
        }
    }

    #[derive(Serialize, Mask)]
    struct Event {
        #[mask(name)]
        class: Pairs,
        #[mask(plain)]
        plain: Pairs,
    }

    let masked = check(&Event {
        class: Pairs,
        plain: Pairs,
    });

    assert_eq!(
        masked,
        json!({ "class": { "<NAME_1>": "<NAME_2>" }, "plain": { "<NAME_1>": "<NAME_2>" } })
    );
}

/// With the feature `arbitrary_precision` of `serde_json`, its numbers reach a serializer as
/// text. CI runs the tests with and without it.
#[test]
fn json_numbers() {
    #[derive(Serialize, Mask)]
    struct Event {
        #[mask(port)]
        port: u16,
        #[mask(plain)]
        plain: Value,
        #[mask(id)]
        masked: Value,
    }

    let masked = check(&Event {
        port: 4444,
        plain: json!([4444, 4444.5, -4444, "4444"]),
        masked: json!([4444, 4444.5, null]),
    });

    assert_eq!(
        masked,
        json!({
            "port": "<PORT_1>",
            "plain": [4444, 4444.5, -4444, "<PORT_1b>"],
            "masked": ["<ID_1>", "<ID_2>", null],
        })
    );

    // A kept number is still a number.
    let event = Event {
        port: 1,
        plain: json!(null),
        masked: json!([7, 8]),
    };
    let session = Session::new().keep(["7"]);
    assert_eq!(
        to_value(session.mask(&event)).unwrap()["masked"],
        json!([7, "<ID_1>"])
    );
}

/// The strings in it are masked. Everything else is written exactly as it was.
#[test]
fn raw_json_in_a_plain_field() {
    #[derive(Mask)]
    struct Event<'a> {
        #[mask(user)]
        user: &'a str,
        #[mask(port)]
        port: u16,
        #[mask(plain)]
        raw: &'a RawValue,
    }

    let mask = |raw: &str| {
        let event = Event {
            user: r#"j"doe\"#,
            port: 4444,
            raw: serde_json::from_str(raw).unwrap(),
        };
        serde_json::to_string(&Session::new().mask(&event))
    };

    for (raw, masked) in [
        (
            r#"{ "b":4444, "a" : 4444.0 }"#,
            r#"{ "b":4444, "a" : 4444.0 }"#,
        ),
        (
            "123456789012345678901234567890.10",
            "123456789012345678901234567890.10",
        ),
        (
            r#"[ "on 4444", "\u00e9\n" ]"#,
            r#"[ "on <PORT_1>", "\u00e9\n" ]"#,
        ),
        (
            r#"{"j\"doe\\":["\u006a\"doe\\ \""]}"#,
            r#"{"<USER_1>":["<USER_1> \""]}"#,
        ),
        (r#""""#, r#""""#),
        ("null", "null"),
    ] {
        let expected = format!(r#"{{"user":"<USER_1>","port":"<PORT_1>","raw":{masked}}}"#);
        assert_eq!(mask(raw).unwrap(), expected);
    }

    // Half of a surrogate pair is valid JSON but not text that can be searched.
    let error = mask(r#""jdoe \ud800""#).unwrap_err().to_string();
    assert!(
        error.contains("not Unicode") && !error.contains("jdoe"),
        "{error}"
    );
}

#[test]
fn a_raw_json_value_with_a_class_is_an_error() {
    #[derive(Mask)]
    struct Event {
        #[mask(raw)]
        raw: Box<RawValue>,
    }

    let event = Event {
        raw: serde_json::from_str("[1]").unwrap(),
    };

    let error = serde_json::to_string(&Session::new().mask(&event)).unwrap_err();
    assert!(error.to_string().contains("RawValue"), "{error}");
}

/// JSON hides struct names, lengths and the difference between tuples and sequences. Other
/// formats do not.
#[test]
fn the_calls_to_the_serializer_are_those_of_serde() {
    #[derive(Serialize, Mask)]
    #[serde(rename(deserialize = "Other"))]
    struct Original {
        #[mask(user)]
        user: Option<String>,
        array: [u8; 2],
        #[mask(plain)]
        newtype: Newtype,
    }

    #[derive(Serialize)]
    struct Newtype(char);

    let value = Original {
        user: Some("jdoe".into()),
        array: [1, 2],
        newtype: Newtype('c'),
    };
    let calls = |user| {
        [
            Token::Struct {
                name: "Original",
                len: 3,
            },
            Token::Str("user"),
            Token::Some,
            Token::Str(user),
            Token::Str("array"),
            Token::Tuple { len: 2 },
            Token::U8(1),
            Token::U8(2),
            Token::TupleEnd,
            Token::Str("newtype"),
            Token::NewtypeStruct { name: "Newtype" },
            Token::Char('c'),
            Token::StructEnd,
        ]
    };

    assert_ser_tokens(&value, &calls("jdoe"));
    assert_ser_tokens(&Session::new().mask(&value), &calls("<USER_1>"));
}

#[test]
fn an_address_is_one_token_in_binary_formats() {
    #[derive(Mask)]
    struct Event(#[mask(ip)] IpAddr, #[mask(plain)] IpAddr);

    let address = IpAddr::from([10, 0, 0, 7]);
    let session = Session::new();
    let event = Event(address, address);

    assert_ser_tokens(
        &session.mask(&event).compact(),
        &[
            Token::TupleStruct {
                name: "Event",
                len: 2,
            },
            Token::Str("<IP_1>"),
            Token::NewtypeVariant {
                name: "IpAddr",
                variant: "V4",
            },
            Token::Tuple { len: 4 },
            Token::U8(10),
            Token::U8(0),
            Token::U8(0),
            Token::U8(7),
            Token::TupleEnd,
            Token::TupleStructEnd,
        ],
    );
}
