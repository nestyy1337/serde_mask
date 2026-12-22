//! Replace sensitive fields with stable tokens before a language model sees them, and restore
//! the original values in its answer.
//!
//! ```
//! use serde_mask::{Mask, Session};
//!
//! #[derive(Mask)]
//! struct Alert {
//!     rule: &'static str,
//!     message: String,
//!     #[mask(user)]
//!     user: String,
//!     #[mask(ip)]
//!     source_ip: std::net::IpAddr,
//! }
//!
//! let alert = Alert {
//!     rule: "Brute force",
//!     message: "12 failed logons for JDOE from 10.0.0.7".into(),
//!     user: "jdoe".into(),
//!     source_ip: [10, 0, 0, 7].into(),
//! };
//!
//! let session = Session::new();
//! let prompt = serde_json::to_string(&session.mask(&alert))?;
//!
//! assert_eq!(
//!     prompt,
//!     r#"{"rule":"Brute force","message":"12 failed logons for <USER_1b> from <IP_1>","user":"<USER_1>","source_ip":"<IP_1>"}"#,
//! );
//!
//! // The model answers with the tokens it was given.
//! let answer = "Reset the password of <USER_1> and block <IP_1>.";
//!
//! assert_eq!(session.restore(answer), "Reset the password of jdoe and block 10.0.0.7.");
//! # Ok::<(), serde_json::Error>(())
//! ```
//!
//! [`Mask`] describes the derive and its attributes. [`Session`] holds the mapping. Send
//! [`PROMPT`] to the model along with the data.
//!
//! # What this does not do
//!
//! - It does not detect sensitive data. It masks the fields you mark, and other occurrences of
//!   their values. A name that occurs only in a free-text field is sent as it is. If you have a
//!   list of names, such as an inventory of hosts or accounts, call [`Session::token`] for each
//!   of them first and they are found everywhere.
//! - Other occurrences are found as whole words, ignoring case. A value that is encoded,
//!   abbreviated or part of a longer word is not found: with `jdoe` known, `jdoe@corp.com` and
//!   `C:\Users\jdoe` are masked, but `jdoe2`, `am.doe` and Base64 are not. IPv6 addresses have
//!   several spellings, and only the one that was seen is found. The same goes for an accented
//!   letter, which can be one character or a letter and an accent. In text without spaces
//!   between words, such as Japanese, a name is part of a longer word.
//! - Tokens hide values, not relations. The model sees how often each value occurs and
//!   everything around it, which can be enough to identify someone.

extern crate self as serde_mask;

mod mask;
mod matcher;
mod restorer;
mod ser;
mod session;
mod token;

pub use mask::{Mask, Masked};
pub use restorer::Restorer;
pub use serde_mask_derive::Mask;
pub use session::Session;

/// Instructions for the model, to be added to the system prompt.
pub const PROMPT: &str = "\
Some values in the input are replaced by tokens such as <USER_1> or <IP_2>. Each token stands for \
one real value that you cannot see. The same token always means the same value. Tokens that differ \
only in a final letter, such as <USER_1> and <USER_1b>, are the same value in different spelling. \
When you refer to such a value, copy its token exactly, including the angle brackets, also inside \
code, queries and JSON strings. Never guess the real value and never make up a token.";

/// Used by the code that the derive generates. Not covered by semver.
#[doc(hidden)]
pub mod __private {
    pub use crate::mask::{class, enter, field, plain, plain_with, with};
    pub use serde;
}

#[cfg(doctest)]
mod compile_fail;

#[cfg(doctest)]
#[doc = include_str!("../../README.md")]
struct Readme;
