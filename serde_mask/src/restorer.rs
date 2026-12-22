use crate::{Session, token};

/// Restores text that arrives in chunks. Created by [`Session::restorer`].
///
/// A token can be split between two chunks, so the end of a chunk is held back while it could
/// still be the start of a token.
///
/// ```
/// let session = serde_mask::Session::new();
/// session.token("user", "jdoe");
///
/// let mut restorer = session.restorer();
/// let mut answer = String::new();
///
/// for chunk in ["Lock <US", "ER_1> now, risk <", " 5"] {
///     answer += &restorer.push(chunk);
/// }
/// answer += &restorer.finish();
///
/// assert_eq!(answer, "Lock jdoe now, risk < 5");
/// ```
#[derive(Debug)]
#[must_use]
pub struct Restorer<'a> {
    session: &'a Session,
    held: String,
}

/// More than any sensible class name needs. Without a limit, a stream of letters after a `<`
/// would be held back until it ends.
const MAX_HELD: usize = 128;

impl<'a> Restorer<'a> {
    pub(crate) fn new(session: &'a Session) -> Self {
        Self {
            session,
            held: String::new(),
        }
    }

    /// Adds a chunk and returns the text that is ready to be shown, which may be empty.
    #[must_use]
    pub fn push(&mut self, chunk: &str) -> String {
        self.held.push_str(chunk);

        let ready = token::partial_start(&self.held)
            .filter(|start| self.held.len() - start <= MAX_HELD)
            .unwrap_or(self.held.len());

        let rest = self.held.split_off(ready);
        let text = std::mem::replace(&mut self.held, rest);

        self.session.restore(&text)
    }

    /// Returns what was held back. Call it when the stream ends.
    #[must_use]
    pub fn finish(self) -> String {
        self.session.restore(&self.held)
    }
}
