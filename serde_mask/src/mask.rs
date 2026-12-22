use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    marker::PhantomData,
    rc::Rc,
    sync::Arc,
};

use serde::{
    Serialize, Serializer,
    ser::{Error as _, SerializeTuple},
};

use crate::{
    Session,
    ser::{Discard, Mode, Replace},
};

/// A type that can be serialized with its sensitive parts masked.
///
/// Derive it. The derive needs an answer for every field:
///
/// | Attribute | Effect |
/// | --- | --- |
/// | `#[mask(user)]` | Replaces the value with a token such as `<USER_1>`. Any name works as the class. Needs `Serialize` on the field's type. |
/// | `#[mask(with = path)]` | Calls `path(&value, &session)` and serializes what it returns. See [below](#masking-part-of-a-value). |
/// | `#[mask(plain)]` | The value is not sensitive. For types that implement `Serialize` but not `Mask`. |
/// | none | Uses the type's own `Mask` implementation. |
///
/// Known values are masked in **every** string, including `plain` fields and fields without an
/// attribute, so a user name does not leak through a log message.
///
/// A type without a `Mask` implementation, such as `IpAddr` or a struct that does not derive
/// it, does not compile without an attribute. This is deliberate. A nested struct with a
/// sensitive field must not pass through unnoticed.
///
/// Serde's attributes, such as `rename_all`, `flatten`, `tag` and `skip_serializing_if`, work as
/// they do for `Serialize`. The type itself does not have to implement `Serialize`.
///
/// # Masking part of a value
///
/// Use `with` when a value has structure the model should see, or when its parts occur
/// separately elsewhere:
///
/// ```
/// use serde_mask::{Mask, Session};
///
/// #[derive(Mask)]
/// struct Logon {
///     #[mask(with = account)]
///     account: String,
///     image: String,
/// }
///
/// fn account(value: &str, session: &Session) -> String {
///     match value.split_once('\\') {
///         Some((domain, user)) => {
///             format!(r"{}\{}", session.token("domain", domain), session.token("user", user))
///         }
///         None => session.token("user", value),
///     }
/// }
///
/// let logon = Logon {
///     account: r"CORP\jdoe".into(),
///     image: r"C:\Users\jdoe\run.exe".into(),
/// };
///
/// let session = Session::new();
/// assert_eq!(
///     serde_json::to_string(&session.mask(&logon))?,
///     r#"{"account":"<DOMAIN_1>\\<USER_1>","image":"C:\\Users\\<USER_1>\\run.exe"}"#,
/// );
/// # Ok::<(), serde_json::Error>(())
/// ```
///
/// What the function returns is final. Pass any part that is not a token through
/// [`Session::mask_text`].
///
/// # Implementing it by hand
///
/// ```
/// use serde::Serializer;
/// use serde_mask::{Mask, Session};
///
/// struct Email(String);
///
/// impl Mask for Email {
///     fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error> {
///         serializer.serialize_str(&session.token("email", &self.0))
///     }
/// }
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not say how it is masked",
    note = "add `#[mask(plain)]` to the field if it is not sensitive, or `#[mask(some_class)]` if it is",
    note = "for your own type, add `#[derive(Mask)]` to it"
)]
pub trait Mask {
    /// Serializes `self`, taking tokens for its sensitive parts from `session`.
    ///
    /// Call [`Session::mask`] instead of this. It runs twice for each value, and the output of
    /// the first run is discarded.
    fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error>;
}

/// A value that serializes with its sensitive parts masked. Created by [`Session::mask`].
#[must_use = "nothing is masked until this is serialized"]
pub struct Masked<'a, T: ?Sized> {
    session: &'a Session,
    value: &'a T,
}

impl<'a, T: ?Sized> Masked<'a, T> {
    pub(crate) fn new(session: &'a Session, value: &'a T) -> Self {
        Self { session, value }
    }
}

impl<T: Mask + ?Sized> Serialize for Masked<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // A log message often comes before the field that names the user in it. The first pass
        // registers all sensitive values, so the second finds them wherever they are.
        self.value
            .mask(&self.session.collecting(), Discard)
            .map_err(S::Error::custom)?;

        self.value.mask(self.session, serializer)
    }
}

/// Does not print the value.
impl<T: ?Sized> std::fmt::Debug for Masked<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Masked").finish_non_exhaustive()
    }
}

/// Serializes a value through its own `Mask` implementation with a given session.
struct Nested<'a, T: ?Sized> {
    session: &'a Session,
    value: &'a T,
}

impl<T: Mask + ?Sized> Serialize for Nested<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value.mask(self.session, serializer)
    }
}

macro_rules! mask_text {
    ($($ty:ty)*) => {
        $(
            impl Mask for $ty {
                fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error> {
                    serializer.serialize_str(&session.mask_text(self))
                }
            }
        )*
    };
}

mask_text!(str String);

// Numbers, bools and single characters cannot contain a known value worth searching for.
macro_rules! pass_through {
    ($($ty:ty)*) => {
        $(
            impl Mask for $ty {
                fn mask<S: Serializer>(&self, _: &Session, serializer: S) -> Result<S::Ok, S::Error> {
                    self.serialize(serializer)
                }
            }
        )*
    };
}

pass_through!(() bool char i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize f32 f64);

impl<T: ?Sized> Mask for PhantomData<T> {
    fn mask<S: Serializer>(&self, _: &Session, serializer: S) -> Result<S::Ok, S::Error> {
        self.serialize(serializer)
    }
}

macro_rules! mask_pointers {
    ($($ty:ty)*) => {
        $(
            impl<T: Mask + ?Sized> Mask for $ty {
                fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error> {
                    (**self).mask(session, serializer)
                }
            }
        )*
    };
}

mask_pointers!(&T &mut T Box<T> Rc<T> Arc<T>);

impl<T: Mask + ToOwned + ?Sized> Mask for Cow<'_, T> {
    fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error> {
        (**self).mask(session, serializer)
    }
}

impl<T: Mask> Mask for Option<T> {
    fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Some(value) => serializer.serialize_some(&Nested { session, value }),
            None => serializer.serialize_none(),
        }
    }
}

macro_rules! mask_sequences {
    ($([$($generics:tt)*] $ty:ty)*) => {
        $(
            impl<$($generics)*> Mask for $ty {
                fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error> {
                    serializer.collect_seq(self.iter().map(|value| Nested { session, value }))
                }
            }
        )*
    };
}

mask_sequences! {
    [T: Mask] [T]
    [T: Mask] Vec<T>
    [T: Mask] VecDeque<T>
    [T: Mask] BTreeSet<T>
    [T: Mask, H] HashSet<T, H>
}

impl<T: Mask, const N: usize> Mask for [T; N] {
    fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error> {
        // Serde treats arrays as tuples, which matters to formats that omit the length.
        let mut tuple = serializer.serialize_tuple(N)?;
        for value in self {
            tuple.serialize_element(&Nested { session, value })?;
        }
        tuple.end()
    }
}

macro_rules! mask_maps {
    ($([$($generics:tt)*] $ty:ty)*) => {
        $(
            impl<$($generics)*> Mask for $ty {
                fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error> {
                    serializer.collect_map(self.iter().map(|(key, value)| {
                        (Nested { session, value: key }, Nested { session, value })
                    }))
                }
            }
        )*
    };
}

mask_maps! {
    [K: Mask, V: Mask] BTreeMap<K, V>
    [K: Mask, V: Mask, H] HashMap<K, V, H>
}

macro_rules! mask_tuples {
    ($($len:literal => $($name:ident $index:tt)+;)*) => {
        $(
            impl<$($name: Mask),+> Mask for ($($name,)+) {
                fn mask<S: Serializer>(&self, session: &Session, serializer: S) -> Result<S::Ok, S::Error> {
                    let mut tuple = serializer.serialize_tuple($len)?;
                    $(tuple.serialize_element(&Nested { session, value: &self.$index })?;)+
                    tuple.end()
                }
            }
        )*
    };
}

mask_tuples! {
    1 => A 0;
    2 => A 0 B 1;
    3 => A 0 B 1 C 2;
    4 => A 0 B 1 C 2 D 3;
    5 => A 0 B 1 C 2 D 3 E 4;
    6 => A 0 B 1 C 2 D 3 E 4 F 5;
}

// The derive hands the work of serializing a struct to serde's own derive, whose field
// functions get a value and a serializer but no session. This passes the session along. A
// stack, because a masked value can contain one that belongs to another session.
thread_local! {
    static SESSIONS: RefCell<Vec<Session>> = const { RefCell::new(Vec::new()) };
}

struct PopOnDrop;

impl Drop for PopOnDrop {
    fn drop(&mut self) {
        SESSIONS.with_borrow_mut(Vec::pop);
    }
}

/// Called by the derive around serde's generated code.
pub fn enter<R>(session: &Session, serialize: impl FnOnce() -> R) -> R {
    SESSIONS.with_borrow_mut(|sessions| sessions.push(session.handle()));
    let _guard = PopOnDrop;

    serialize()
}

fn current<E: serde::ser::Error>() -> Result<Session, E> {
    SESSIONS
        .with_borrow(|sessions| sessions.last().map(Session::handle))
        .ok_or_else(|| E::custom("serde_mask: a masked field was serialized without a session"))
}

/// For a field without an attribute.
pub fn field<T: Mask + ?Sized, S: Serializer>(value: &T, serializer: S) -> Result<S::Ok, S::Error> {
    value.mask(&current()?, serializer)
}

/// For `#[mask(plain)]`.
pub fn plain<T: Serialize + ?Sized, S: Serializer>(
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    plain_with(serializer, |serializer| value.serialize(serializer))
}

/// For `#[mask(plain)]` on a field with its own serializer.
pub fn plain_with<S: Serializer>(
    serializer: S,
    serialize: impl FnOnce(Replace<'_, S>) -> Result<S::Ok, S::Error>,
) -> Result<S::Ok, S::Error> {
    serialize(Replace {
        inner: serializer,
        session: &current()?,
        mode: Mode::KnownValues,
    })
}

/// For `#[mask(some_class)]`.
pub fn class<S: Serializer>(
    class: &str,
    serializer: S,
    serialize: impl FnOnce(Replace<'_, S>) -> Result<S::Ok, S::Error>,
) -> Result<S::Ok, S::Error> {
    serialize(Replace {
        inner: serializer,
        session: &current()?,
        mode: Mode::Class(class),
    })
}

/// For `#[mask(with = path)]`.
pub fn with<S: Serializer, R: Serialize>(
    serializer: S,
    mask: impl FnOnce(&Session) -> R,
) -> Result<S::Ok, S::Error> {
    mask(&current()?).serialize(serializer)
}
