//! Two serializers: [`Replace`] masks what passes through it, [`Discard`] drops it.

use serde::{
    Serialize, Serializer,
    ser::{
        Error as _, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
        SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
    },
};

use crate::Session;

/// What to do with the values that pass through [`Replace`].
#[derive(Clone, Copy)]
pub enum Mode<'a> {
    /// Every value becomes a token of this class.
    Class(&'a str),

    /// Known values are replaced inside strings; everything else is unchanged.
    KnownValues,
}

/// A value to serialize through [`Replace`].
struct Replaced<'a, T: ?Sized> {
    value: &'a T,
    session: &'a Session,
    mode: Mode<'a>,
}

impl<T: Serialize + ?Sized> Serialize for Replaced<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value.serialize(Replace {
            inner: serializer,
            session: self.session,
            mode: self.mode,
        })
    }
}

/// Passes a value on to `inner`, masking each string, number and bool on the way.
///
/// Names of fields and enum variants are unchanged, because they come from the source code
/// rather than from the data. The exception is a unit variant, whose name is the value.
pub struct Replace<'a, S> {
    pub inner: S,
    pub session: &'a Session,
    pub mode: Mode<'a>,
}

impl<'a, S> Replace<'a, S> {
    fn wrap<'v, T: ?Sized>(&self, value: &'v T) -> Replaced<'v, T>
    where
        'a: 'v,
    {
        Replaced {
            value,
            session: self.session,
            mode: self.mode,
        }
    }

    /// Starts a compound value and keeps masking what is added to it.
    fn begin<C, E>(self, start: impl FnOnce(S) -> Result<C, E>) -> Result<Replace<'a, C>, E> {
        Ok(Replace {
            inner: start(self.inner)?,
            session: self.session,
            mode: self.mode,
        })
    }

    /// The token for a value that is not a string. It is stored as JSON, so that
    /// [`Session::restore_json`] can restore its type.
    fn json_token<T: Serialize>(&self, value: T) -> Option<String> {
        let Mode::Class(class) = self.mode else {
            return None;
        };

        let json = serde_json::to_string(&value).expect("scalars and bytes convert to JSON");
        self.session.issue(class, &json, true)
    }
}

macro_rules! mask_scalars {
    ($($method:ident($ty:ty))*) => {
        $(
            fn $method(self, v: $ty) -> Result<S::Ok, S::Error> {
                match self.json_token(v) {
                    Some(token) => self.inner.serialize_str(&token),
                    None => self.inner.$method(v),
                }
            }
        )*
    };
}

impl<'a, S: Serializer> Serializer for Replace<'a, S> {
    type Ok = S::Ok;
    type Error = S::Error;
    type SerializeSeq = Replace<'a, S::SerializeSeq>;
    type SerializeTuple = Replace<'a, S::SerializeTuple>;
    type SerializeTupleStruct = Replace<'a, S::SerializeTupleStruct>;
    type SerializeTupleVariant = Replace<'a, S::SerializeTupleVariant>;
    type SerializeMap = Replace<'a, S::SerializeMap>;
    type SerializeStruct = Replace<'a, S::SerializeStruct>;
    type SerializeStructVariant = Replace<'a, S::SerializeStructVariant>;

    mask_scalars! {
        serialize_bool(bool)
        serialize_i8(i8)
        serialize_i16(i16)
        serialize_i32(i32)
        serialize_i64(i64)
        serialize_i128(i128)
        serialize_u8(u8)
        serialize_u16(u16)
        serialize_u32(u32)
        serialize_u64(u64)
        serialize_u128(u128)
        serialize_f32(f32)
        serialize_f64(f64)
        serialize_bytes(&[u8])
    }

    fn serialize_str(self, v: &str) -> Result<S::Ok, S::Error> {
        let masked = match self.mode {
            Mode::Class(class) => self.session.token(class, v),
            Mode::KnownValues => self.session.mask_text(v),
        };

        self.inner.serialize_str(&masked)
    }

    fn serialize_char(self, v: char) -> Result<S::Ok, S::Error> {
        match self.mode {
            Mode::Class(_) => self.serialize_str(v.encode_utf8(&mut [0; 4])),
            Mode::KnownValues => self.inner.serialize_char(v),
        }
    }

    // The model needs to see that a value is absent, so none and unit are not masked.
    fn serialize_none(self) -> Result<S::Ok, S::Error> {
        self.inner.serialize_none()
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<S::Ok, S::Error> {
        let value = self.wrap(value);
        self.inner.serialize_some(&value)
    }

    fn serialize_unit(self) -> Result<S::Ok, S::Error> {
        self.inner.serialize_unit()
    }

    fn serialize_unit_struct(self, name: &'static str) -> Result<S::Ok, S::Error> {
        self.inner.serialize_unit_struct(name)
    }

    fn serialize_unit_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
    ) -> Result<S::Ok, S::Error> {
        match self.mode {
            Mode::Class(_) => self.serialize_str(variant),
            Mode::KnownValues => self.inner.serialize_unit_variant(name, index, variant),
        }
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<S::Ok, S::Error> {
        let value = self.wrap(value);
        self.inner.serialize_newtype_struct(name, &value)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<S::Ok, S::Error> {
        let value = self.wrap(value);
        self.inner
            .serialize_newtype_variant(name, index, variant, &value)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, S::Error> {
        self.begin(|inner| inner.serialize_seq(len))
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, S::Error> {
        self.begin(|inner| inner.serialize_tuple(len))
    }

    fn serialize_tuple_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, S::Error> {
        self.begin(|inner| inner.serialize_tuple_struct(name, len))
    }

    fn serialize_tuple_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, S::Error> {
        self.begin(|inner| inner.serialize_tuple_variant(name, index, variant, len))
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, S::Error> {
        self.begin(|inner| inner.serialize_map(len))
    }

    fn serialize_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, S::Error> {
        // serde_json passes `RawValue` as a struct holding JSON text, which it then writes
        // without quotes. A token there would make the output invalid.
        if matches!(self.mode, Mode::Class(_)) && name.starts_with("$serde_json::private::") {
            return Err(S::Error::custom(
                "serde_mask: a RawValue cannot be replaced by a token, use serde_json::Value",
            ));
        }

        self.begin(|inner| inner.serialize_struct(name, len))
    }

    fn serialize_struct_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, S::Error> {
        self.begin(|inner| inner.serialize_struct_variant(name, index, variant, len))
    }

    fn is_human_readable(&self) -> bool {
        match self.mode {
            // A token is text in any format. In a binary format an `IpAddr` would otherwise be
            // four bytes, each with a token of its own.
            Mode::Class(_) => true,
            Mode::KnownValues => self.inner.is_human_readable(),
        }
    }
}

macro_rules! forward_elements {
    ($($trait:ident::$method:ident)*) => {
        $(
            impl<S: $trait> $trait for Replace<'_, S> {
                type Ok = S::Ok;
                type Error = S::Error;

                fn $method<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), S::Error> {
                    let value = self.wrap(value);
                    self.inner.$method(&value)
                }

                fn end(self) -> Result<S::Ok, S::Error> {
                    self.inner.end()
                }
            }
        )*
    };
}

forward_elements! {
    SerializeSeq::serialize_element
    SerializeTuple::serialize_element
    SerializeTupleStruct::serialize_field
    SerializeTupleVariant::serialize_field
}

macro_rules! forward_fields {
    ($($trait:ident)*) => {
        $(
            impl<S: $trait> $trait for Replace<'_, S> {
                type Ok = S::Ok;
                type Error = S::Error;

                fn serialize_field<T: Serialize + ?Sized>(
                    &mut self,
                    key: &'static str,
                    value: &T,
                ) -> Result<(), S::Error> {
                    let value = self.wrap(value);
                    self.inner.serialize_field(key, &value)
                }

                fn skip_field(&mut self, key: &'static str) -> Result<(), S::Error> {
                    self.inner.skip_field(key)
                }

                fn end(self) -> Result<S::Ok, S::Error> {
                    self.inner.end()
                }
            }
        )*
    };
}

forward_fields!(SerializeStruct SerializeStructVariant);

// Keys are data, unlike field names, so they are masked too.
impl<S: SerializeMap> SerializeMap for Replace<'_, S> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), S::Error> {
        let key = self.wrap(key);
        self.inner.serialize_key(&key)
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), S::Error> {
        let value = self.wrap(value);
        self.inner.serialize_value(&value)
    }

    // Serde's `flatten` supports whole entries only.
    fn serialize_entry<K, V>(&mut self, key: &K, value: &V) -> Result<(), S::Error>
    where
        K: Serialize + ?Sized,
        V: Serialize + ?Sized,
    {
        let (key, value) = (self.wrap(key), self.wrap(value));
        self.inner.serialize_entry(&key, &value)
    }

    fn end(self) -> Result<S::Ok, S::Error> {
        self.inner.end()
    }
}

/// Visits a whole value and produces nothing.
pub(crate) struct Discard;

type Discarded = Result<(), serde::de::value::Error>;

macro_rules! discard_scalars {
    ($($method:ident($ty:ty))*) => {
        $(
            fn $method(self, _: $ty) -> Discarded {
                Ok(())
            }
        )*
    };
}

impl Serializer for Discard {
    type Ok = ();
    type Error = serde::de::value::Error;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    discard_scalars! {
        serialize_bool(bool)
        serialize_i8(i8)
        serialize_i16(i16)
        serialize_i32(i32)
        serialize_i64(i64)
        serialize_i128(i128)
        serialize_u8(u8)
        serialize_u16(u16)
        serialize_u32(u32)
        serialize_u64(u64)
        serialize_u128(u128)
        serialize_f32(f32)
        serialize_f64(f64)
        serialize_char(char)
        serialize_str(&str)
        serialize_bytes(&[u8])
        serialize_unit_struct(&'static str)
    }

    fn serialize_none(self) -> Discarded {
        Ok(())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Discarded {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Discarded {
        Ok(())
    }

    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Discarded {
        Ok(())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Discarded {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        value: &T,
    ) -> Discarded {
        value.serialize(self)
    }

    fn serialize_seq(self, _: Option<usize>) -> Result<Self, Self::Error> {
        Ok(self)
    }

    fn serialize_tuple(self, _: usize) -> Result<Self, Self::Error> {
        Ok(self)
    }

    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self, Self::Error> {
        Ok(self)
    }

    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self, Self::Error> {
        Ok(self)
    }

    fn serialize_map(self, _: Option<usize>) -> Result<Self, Self::Error> {
        Ok(self)
    }

    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self, Self::Error> {
        Ok(self)
    }

    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self, Self::Error> {
        Ok(self)
    }
}

macro_rules! discard_compounds {
    ($($trait:ident { $($method:ident($($key:ident)?))* })*) => {
        $(
            impl $trait for Discard {
                type Ok = ();
                type Error = serde::de::value::Error;

                $(
                    fn $method<T: Serialize + ?Sized>(
                        &mut self,
                        $($key: &'static str,)?
                        value: &T,
                    ) -> Discarded {
                        value.serialize(Discard)
                    }
                )*

                fn end(self) -> Discarded {
                    Ok(())
                }
            }
        )*
    };
}

discard_compounds! {
    SerializeSeq { serialize_element() }
    SerializeTuple { serialize_element() }
    SerializeTupleStruct { serialize_field() }
    SerializeTupleVariant { serialize_field() }
    SerializeMap { serialize_key() serialize_value() }
    SerializeStruct { serialize_field(_key) }
    SerializeStructVariant { serialize_field(_key) }
}
