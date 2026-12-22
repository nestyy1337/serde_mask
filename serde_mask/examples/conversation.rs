//! One round of an agent loop: mask an alert, restore the arguments of a tool call, mask the
//! result, and restore the streamed answer. The model is replaced by fixed answers.
//!
//! Run it with `cargo run --example conversation`.

use std::net::IpAddr;

use serde_json::json;
use serde_mask::{Mask, PROMPT, Session};

#[derive(Mask)]
struct Alert {
    rule: &'static str,
    #[mask(with = account)]
    account: String,
    #[mask(ip)]
    source_ip: IpAddr,
    message: String,
}

#[derive(Mask)]
struct Logon {
    #[mask(user)]
    user: String,
    #[mask(host)]
    host: String,
}

/// Keeps the structure of `DOMAIN\user` visible.
fn account(value: &str, session: &Session) -> String {
    match value.split_once('\\') {
        Some((domain, user)) => format!(
            "{}\\{}",
            session.token("domain", domain),
            session.token("user", user)
        ),
        None => session.token("user", value),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Logs use these where an account name would go. The model should see them.
    let session = Session::new().keep(["-", "SYSTEM"]);

    let alert = Alert {
        rule: "Brute force followed by a logon",
        account: r"CORP\jdoe".into(),
        source_ip: [10, 0, 0, 7].into(),
        message: "12 failed logons for JDOE from 10.0.0.7, then one that succeeded".into(),
    };

    println!("system: {PROMPT}\n");
    println!("user: {}\n", serde_json::to_string(&session.mask(&alert))?);

    // The model asks for a tool. The tool needs the real name.
    let mut call = json!({ "tool": "find_logons", "user": "<USER_1>" });
    println!("model: {call}");
    session.restore_json(&mut call);
    println!("tool receives: {call}\n");

    // The result refers to the same user, so it contains the same token.
    let result = [Logon {
        user: "jdoe".into(),
        host: "DC01".into(),
    }];
    println!(
        "tool result: {}\n",
        serde_json::to_string(&session.mask(&result))?
    );

    // Tokens can be split between the chunks of a stream.
    let chunks = [
        "<USER_1> reached <HO",
        "ST_1>. Lock the account",
        " and block <IP_1>.",
    ];
    let mut restorer = session.restorer();

    print!("answer: ");
    for chunk in chunks {
        print!("{}", restorer.push(chunk));
    }
    println!("{}", restorer.finish());

    // A model can make up a token. Check before acting on an answer.
    assert_eq!(session.unknown_tokens(&chunks.concat()), [] as [&str; 0]);

    Ok(())
}
