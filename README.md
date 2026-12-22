# serde_mask

Replace sensitive fields with stable tokens before a language model sees them, and restore the original values in its answer.

```rust
use serde_mask::{Mask, Session};

#[derive(Mask)]
struct Alert {
    rule: &'static str,
    message: String,
    #[mask(user)]
    user: String,
    #[mask(ip)]
    source_ip: std::net::IpAddr,
}

let alert = Alert {
    rule: "Brute force",
    message: "12 failed logons for JDOE from 10.0.0.7".into(),
    user: "jdoe".into(),
    source_ip: [10, 0, 0, 7].into(),
};

let session = Session::new();
let prompt = serde_json::to_string(&session.mask(&alert)).unwrap();
// {"rule":"Brute force","message":"12 failed logons for <USER_1b> from <IP_1>",
//  "user":"<USER_1>","source_ip":"<IP_1>"}

// The reply of the model, which repeats the tokens it was given.
let answer = "Reset the password of <USER_1> and block <IP_1>.";
assert_eq!(
    session.restore(answer),
    "Reset the password of jdoe and block 10.0.0.7.",
);
```

- The same value gets the same token for the whole session, so the model can relate events to each other.
- Known values are masked in every string, not only in the field that was marked.
- A field whose type does not say how it is masked is a compile error, so a nested struct cannot leak unnoticed.
- Serde's attributes work, on generic structs and enums too.

## Usage

```toml
[dependencies]
serde_mask = "0.2"
```

| Attribute | Effect |
| --- | --- |
| `#[mask(user)]` | Replaces the value with `<USER_1>`. Any name works as the class. |
| `#[mask(with = path)]` | Calls `path(&value, &session)`, for example to mask the two parts of `DOMAIN\user` separately. |
| `#[mask(plain)]` | The value is not sensitive. For types without a `Mask` implementation, such as `serde_json::Value`. |
| none | Uses the type's own `Mask` implementation. |

| To restore | Use |
| --- | --- |
| Text | `Session::restore` |
| JSON, such as the arguments of a tool call | `Session::restore_json`, which also restores numbers as numbers |
| A stream of chunks | `Session::restorer` |

Send `serde_mask::PROMPT` to the model as well. It explains the tokens. `Session::unknown_tokens` lists tokens the model made up.

[conversation.rs](https://github.com/nestyy1337/serde_mask/blob/master/serde_mask/examples/conversation.rs) shows a round with a tool call. The [API documentation](https://docs.rs/serde_mask) has the details.

## Limits

- **It does not detect sensitive data.** It masks the fields you mark and other occurrences of their values. A name that occurs only in free text is sent as it is. If you have an inventory of hosts or accounts, call `Session::token` for each of them first, and they are found everywhere.
- Other occurrences are found as whole words of at least three characters, ignoring case. Encoded, abbreviated or differently formatted values are not found, nor are names in text without spaces between words, such as Japanese.
- Tokens hide values, not relations. How often a value occurs, and what surrounds it, can be enough to identify someone.
- A serialized `Session` contains every original value in plain text.

The minimum Rust version is 1.85.

## Contributing

See [CONTRIBUTING.md](https://github.com/nestyy1337/serde_mask/blob/master/CONTRIBUTING.md).

## License

[MIT](LICENCE)
