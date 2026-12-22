//! Mistakes that would send a sensitive value to the model have to be compile errors.

/// The nested type has a sensitive field but no `Mask`. Serializing it as it is would leak
/// the password, so the field needs a decision.
///
/// ```compile_fail,E0277
/// #[derive(serde::Serialize)]
/// struct Credentials { password: String }
///
/// #[derive(serde_mask::Mask)]
/// struct Event { credentials: Credentials }
/// ```
struct NestedTypeWithoutMask;

/// The same through a container.
///
/// ```compile_fail,E0277
/// #[derive(serde::Serialize)]
/// struct Credentials { password: String }
///
/// #[derive(serde_mask::Mask)]
/// struct Event { credentials: Vec<Option<Credentials>> }
/// ```
struct NestedTypeInContainer;

/// An address is not text, so known values are not looked for in it. It needs a decision.
///
/// ```compile_fail,E0277
/// #[derive(serde_mask::Mask)]
/// struct Event { ip: std::net::IpAddr }
/// ```
struct AddressWithoutAttribute;

/// The contents of a JSON value are unknown.
///
/// ```compile_fail,E0277
/// #[derive(serde_mask::Mask)]
/// struct Event { payload: serde_json::Value }
/// ```
struct JsonWithoutAttribute;

/// A value that is not maskable cannot be passed to the session either.
///
/// ```compile_fail,E0277
/// #[derive(serde::Serialize)]
/// struct Event { user: String }
///
/// let event = Event { user: String::new() };
/// let _ = serde_mask::Session::new().mask(&event);
/// ```
struct MaskingWithoutDerive;

/// `#[mask]` without a class would leave open what it does.
///
/// ```compile_fail
/// #[derive(serde_mask::Mask)]
/// struct Event { #[mask] user: String }
/// ```
struct AttributeWithoutClass;

/// Only one of the two could take effect.
///
/// ```compile_fail
/// #[derive(serde_mask::Mask)]
/// struct Event { #[mask(plain)] #[mask(user)] user: String }
/// ```
struct TwoAttributes;

/// On the type the attribute would have no effect.
///
/// ```compile_fail
/// #[derive(serde_mask::Mask)]
/// #[mask(user)]
/// struct User { name: String }
/// ```
struct AttributeOnType;

/// On a variant the attribute would have no effect.
///
/// ```compile_fail
/// #[derive(serde_mask::Mask)]
/// enum Event { #[mask(user)] Logon(String) }
/// ```
struct AttributeOnVariant;

/// Serde would call the function instead of the type's `Mask`.
///
/// ```compile_fail
/// fn upper<S: serde::Serializer>(value: &str, s: S) -> Result<S::Ok, S::Error> {
///     s.serialize_str(&value.to_uppercase())
/// }
///
/// #[derive(serde_mask::Mask)]
/// struct Event { #[serde(serialize_with = "upper")] user: String }
/// ```
struct CustomSerializerWithoutAttribute;

/// Serde would pass the fields of the variant to the function, marked or not.
///
/// ```compile_fail
/// fn name<S: serde::Serializer>(name: &str, s: S) -> Result<S::Ok, S::Error> {
///     s.serialize_str(name)
/// }
///
/// #[derive(serde_mask::Mask)]
/// enum Event {
///     #[serde(serialize_with = "name")]
///     Logon(#[mask(user)] String),
/// }
/// ```
struct VariantWithCustomSerializer;

/// Serde ignores `skip` on the only field of a tuple struct and writes the value.
///
/// ```compile_fail
/// #[derive(serde_mask::Mask)]
/// struct Password(#[serde(skip)] #[mask(secret)] String);
/// ```
struct SkippedNewtype;

/// The same for the other attribute with this effect.
///
/// ```compile_fail
/// #[derive(serde_mask::Mask)]
/// struct Password(#[serde(skip_serializing)] String);
/// ```
struct SkippedNewtypeForSerialization;

/// Serde would convert the type and never look at the marked field.
///
/// ```compile_fail
/// #[derive(Clone, serde_mask::Mask)]
/// #[serde(into = "String")]
/// struct User { #[mask(user)] name: String }
///
/// impl From<User> for String {
///     fn from(user: User) -> Self { user.name }
/// }
/// ```
struct ConvertedType;
