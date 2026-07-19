// SPDX-License-Identifier: Apache-2.0

//! Serde serialization support for CBOR

mod error;

pub use error::Error;

use alloc::string::ToString;

use ciborium_io::Write;
use ciborium_ll::*;
use serde::{ser, Serialize as _};

/// `Serializer<W>` holds the CBOR encoder plus a remaining recursion budget
/// (mirrors `Deserializer::recurse` in `crate::de::mod`). Without this, a
/// deeply-nested `Value` (or any other deeply-nested `Serialize` container)
/// re-serialized via `into_writer` would recurse with zero depth accounting
/// and exhaust the stack (GHSA-qxw2-g7wc-7h4j).
struct Serializer<W>(Encoder<W>, usize);

/// Default recursion limit, matching the deserializer's default
/// (see `crate::de::from_reader`).
const DEFAULT_RECURSION_LIMIT: usize = 256;

impl<W: Write> From<W> for Serializer<W> {
    #[inline]
    fn from(writer: W) -> Self {
        Self(writer.into(), DEFAULT_RECURSION_LIMIT)
    }
}

impl<W: Write> From<Encoder<W>> for Serializer<W> {
    #[inline]
    fn from(writer: Encoder<W>) -> Self {
        Self(writer, DEFAULT_RECURSION_LIMIT)
    }
}

impl<W: Write> Serializer<W>
where
    W::Error: core::fmt::Debug,
{
    /// Runs `func` with the recursion budget decremented by one, restoring
    /// it afterwards. Returns `Error::RecursionLimitExceeded` if the budget
    /// is already exhausted. Call this at every site where serializing a
    /// caller-controlled value recurses back into this `Serializer`.
    #[inline]
    fn recurse<V, F: FnOnce(&mut Self) -> Result<V, Error<W::Error>>>(
        &mut self,
        func: F,
    ) -> Result<V, Error<W::Error>> {
        if self.1 == 0 {
            return Err(Error::RecursionLimitExceeded);
        }

        self.1 -= 1;
        let result = func(self);
        self.1 += 1;
        result
    }
}

impl<'a, W: Write> ser::Serializer for &'a mut Serializer<W>
where
    W::Error: core::fmt::Debug,
{
    type Ok = ();
    type Error = Error<W::Error>;

    type SerializeSeq = CollectionSerializer<'a, W>;
    type SerializeTuple = CollectionSerializer<'a, W>;
    type SerializeTupleStruct = CollectionSerializer<'a, W>;
    type SerializeTupleVariant = CollectionSerializer<'a, W>;
    type SerializeMap = CollectionSerializer<'a, W>;
    type SerializeStruct = CollectionSerializer<'a, W>;
    type SerializeStructVariant = CollectionSerializer<'a, W>;

    #[inline]
    fn serialize_bool(self, v: bool) -> Result<(), Self::Error> {
        Ok(self.0.push(match v {
            false => Header::Simple(simple::FALSE),
            true => Header::Simple(simple::TRUE),
        })?)
    }

    #[inline]
    fn serialize_i8(self, v: i8) -> Result<(), Self::Error> {
        self.serialize_i64(v.into())
    }

    #[inline]
    fn serialize_i16(self, v: i16) -> Result<(), Self::Error> {
        self.serialize_i64(v.into())
    }

    #[inline]
    fn serialize_i32(self, v: i32) -> Result<(), Self::Error> {
        self.serialize_i64(v.into())
    }

    #[inline]
    fn serialize_i64(self, v: i64) -> Result<(), Self::Error> {
        Ok(self.0.push(match v.is_negative() {
            false => Header::Positive(v as u64),
            true => Header::Negative(v as u64 ^ !0),
        })?)
    }

    #[inline]
    fn serialize_i128(self, v: i128) -> Result<(), Self::Error> {
        let (tag, raw) = match v.is_negative() {
            false => (tag::BIGPOS, v as u128),
            true => (tag::BIGNEG, v as u128 ^ !0),
        };

        match (tag, u64::try_from(raw)) {
            (tag::BIGPOS, Ok(x)) => return Ok(self.0.push(Header::Positive(x))?),
            (tag::BIGNEG, Ok(x)) => return Ok(self.0.push(Header::Negative(x))?),
            _ => {}
        }

        let first_non_zero_byte = raw.leading_zeros() as usize / 8;
        let slice = &raw.to_be_bytes()[first_non_zero_byte..];

        self.0.push(Header::Tag(tag))?;
        self.0.push(Header::Bytes(Some(slice.len())))?;
        Ok(self.0.write_all(slice)?)
    }

    #[inline]
    fn serialize_u8(self, v: u8) -> Result<(), Self::Error> {
        self.serialize_u64(v.into())
    }

    #[inline]
    fn serialize_u16(self, v: u16) -> Result<(), Self::Error> {
        self.serialize_u64(v.into())
    }

    #[inline]
    fn serialize_u32(self, v: u32) -> Result<(), Self::Error> {
        self.serialize_u64(v.into())
    }

    #[inline]
    fn serialize_u64(self, v: u64) -> Result<(), Self::Error> {
        Ok(self.0.push(Header::Positive(v))?)
    }

    #[inline]
    fn serialize_u128(self, v: u128) -> Result<(), Self::Error> {
        if let Ok(x) = u64::try_from(v) {
            return self.serialize_u64(x);
        }

        let first_non_zero_byte = v.leading_zeros() as usize / 8;
        let slice = &v.to_be_bytes()[first_non_zero_byte..];

        self.0.push(Header::Tag(tag::BIGPOS))?;
        self.0.push(Header::Bytes(Some(slice.len())))?;
        Ok(self.0.write_all(slice)?)
    }

    #[inline]
    fn serialize_f32(self, v: f32) -> Result<(), Self::Error> {
        self.serialize_f64(v.into())
    }

    #[inline]
    fn serialize_f64(self, v: f64) -> Result<(), Self::Error> {
        Ok(self.0.push(Header::Float(v))?)
    }

    #[inline]
    fn serialize_char(self, v: char) -> Result<(), Self::Error> {
        self.serialize_str(&v.to_string())
    }

    #[inline]
    fn serialize_str(self, v: &str) -> Result<(), Self::Error> {
        let bytes = v.as_bytes();
        self.0.push(Header::Text(bytes.len().into()))?;
        Ok(self.0.write_all(bytes)?)
    }

    #[inline]
    fn serialize_bytes(self, v: &[u8]) -> Result<(), Self::Error> {
        self.0.push(Header::Bytes(v.len().into()))?;
        Ok(self.0.write_all(v)?)
    }

    #[inline]
    fn serialize_none(self) -> Result<(), Self::Error> {
        Ok(self.0.push(Header::Simple(simple::NULL))?)
    }

    #[inline]
    fn serialize_some<U: ?Sized + ser::Serialize>(self, value: &U) -> Result<(), Self::Error> {
        value.serialize(self)
    }

    #[inline]
    fn serialize_unit(self) -> Result<(), Self::Error> {
        self.serialize_none()
    }

    #[inline]
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Self::Error> {
        self.serialize_unit()
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<(), Self::Error> {
        self.serialize_str(variant)
    }

    #[inline]
    fn serialize_newtype_struct<U: ?Sized + ser::Serialize>(
        self,
        _name: &'static str,
        value: &U,
    ) -> Result<(), Self::Error> {
        // Guarded: a self-referential newtype (e.g. `struct T(Option<Box<T>>)`)
        // recurses here on every level with zero bytes of wire input consumed,
        // exactly mirroring the `deserialize_newtype_struct` gap fixed on the
        // decode side (GHSA-gg22-wcqw-grr3, Gap 1). In practice today's release
        // build tail-call-optimizes this chain away, but that's an incidental
        // codegen property, not a guarantee (a debug build overflows the stack
        // at a shallow depth without this guard) — so it must not be relied on.
        self.recurse(|enc| value.serialize(&mut *enc))
    }

    #[inline]
    fn serialize_newtype_variant<U: ?Sized + ser::Serialize>(
        self,
        name: &'static str,
        _index: u32,
        variant: &'static str,
        value: &U,
    ) -> Result<(), Self::Error> {
        if name != "@@TAG@@" || variant != "@@UNTAGGED@@" {
            self.0.push(Header::Map(Some(1)))?;
            self.serialize_str(variant)?;
        }

        self.recurse(|enc| value.serialize(&mut *enc))
    }

    #[inline]
    fn serialize_seq(self, length: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        self.0.push(Header::Array(length))?;
        Ok(CollectionSerializer {
            encoder: self,
            ending: length.is_none(),
            tag: false,
        })
    }

    #[inline]
    fn serialize_tuple(self, length: usize) -> Result<Self::SerializeTuple, Self::Error> {
        self.serialize_seq(Some(length))
    }

    #[inline]
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        length: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        self.serialize_seq(Some(length))
    }

    #[inline]
    fn serialize_tuple_variant(
        self,
        name: &'static str,
        _index: u32,
        variant: &'static str,
        length: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        match (name, variant) {
            ("@@TAG@@", "@@TAGGED@@") => Ok(CollectionSerializer {
                encoder: self,
                ending: false,
                tag: true,
            }),

            _ => {
                self.0.push(Header::Map(Some(1)))?;
                self.serialize_str(variant)?;
                self.0.push(Header::Array(Some(length)))?;
                Ok(CollectionSerializer {
                    encoder: self,
                    ending: false,
                    tag: false,
                })
            }
        }
    }

    #[inline]
    fn serialize_map(self, length: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        self.0.push(Header::Map(length))?;
        Ok(CollectionSerializer {
            encoder: self,
            ending: length.is_none(),
            tag: false,
        })
    }

    #[inline]
    fn serialize_struct(
        self,
        _name: &'static str,
        length: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        self.0.push(Header::Map(Some(length)))?;
        Ok(CollectionSerializer {
            encoder: self,
            ending: false,
            tag: false,
        })
    }

    #[inline]
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        length: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        self.0.push(Header::Map(Some(1)))?;
        self.serialize_str(variant)?;
        self.0.push(Header::Map(Some(length)))?;
        Ok(CollectionSerializer {
            encoder: self,
            ending: false,
            tag: false,
        })
    }

    #[inline]
    fn is_human_readable(&self) -> bool {
        false
    }
}

macro_rules! end {
    () => {
        #[inline]
        fn end(self) -> Result<(), Self::Error> {
            if self.ending {
                self.encoder.0.push(Header::Break)?;
            }

            Ok(())
        }
    };
}

struct CollectionSerializer<'a, W> {
    encoder: &'a mut Serializer<W>,
    ending: bool,
    tag: bool,
}

impl<'a, W: Write> ser::SerializeSeq for CollectionSerializer<'a, W>
where
    W::Error: core::fmt::Debug,
{
    type Ok = ();
    type Error = Error<W::Error>;

    #[inline]
    fn serialize_element<U: ?Sized + ser::Serialize>(
        &mut self,
        value: &U,
    ) -> Result<(), Self::Error> {
        self.encoder.recurse(|enc| value.serialize(&mut *enc))
    }

    end!();
}

impl<'a, W: Write> ser::SerializeTuple for CollectionSerializer<'a, W>
where
    W::Error: core::fmt::Debug,
{
    type Ok = ();
    type Error = Error<W::Error>;

    #[inline]
    fn serialize_element<U: ?Sized + ser::Serialize>(
        &mut self,
        value: &U,
    ) -> Result<(), Self::Error> {
        self.encoder.recurse(|enc| value.serialize(&mut *enc))
    }

    end!();
}

impl<'a, W: Write> ser::SerializeTupleStruct for CollectionSerializer<'a, W>
where
    W::Error: core::fmt::Debug,
{
    type Ok = ();
    type Error = Error<W::Error>;

    #[inline]
    fn serialize_field<U: ?Sized + ser::Serialize>(
        &mut self,
        value: &U,
    ) -> Result<(), Self::Error> {
        self.encoder.recurse(|enc| value.serialize(&mut *enc))
    }

    end!();
}

impl<'a, W: Write> ser::SerializeTupleVariant for CollectionSerializer<'a, W>
where
    W::Error: core::fmt::Debug,
{
    type Ok = ();
    type Error = Error<W::Error>;

    #[inline]
    fn serialize_field<U: ?Sized + ser::Serialize>(
        &mut self,
        value: &U,
    ) -> Result<(), Self::Error> {
        if !self.tag {
            return self.encoder.recurse(|enc| value.serialize(&mut *enc));
        }

        self.tag = false;
        match value.serialize(crate::tag::Serializer) {
            Ok(x) => Ok(self.encoder.0.push(Header::Tag(x))?),
            _ => Err(Error::Value("expected tag".into())),
        }
    }

    end!();
}

impl<'a, W: Write> ser::SerializeMap for CollectionSerializer<'a, W>
where
    W::Error: core::fmt::Debug,
{
    type Ok = ();
    type Error = Error<W::Error>;

    #[inline]
    fn serialize_key<U: ?Sized + ser::Serialize>(&mut self, key: &U) -> Result<(), Self::Error> {
        self.encoder.recurse(|enc| key.serialize(&mut *enc))
    }

    #[inline]
    fn serialize_value<U: ?Sized + ser::Serialize>(
        &mut self,
        value: &U,
    ) -> Result<(), Self::Error> {
        self.encoder.recurse(|enc| value.serialize(&mut *enc))
    }

    end!();
}

impl<'a, W: Write> ser::SerializeStruct for CollectionSerializer<'a, W>
where
    W::Error: core::fmt::Debug,
{
    type Ok = ();
    type Error = Error<W::Error>;

    #[inline]
    fn serialize_field<U: ?Sized + ser::Serialize>(
        &mut self,
        key: &'static str,
        value: &U,
    ) -> Result<(), Self::Error> {
        key.serialize(&mut *self.encoder)?;
        self.encoder.recurse(|enc| value.serialize(&mut *enc))
    }

    end!();
}

impl<'a, W: Write> ser::SerializeStructVariant for CollectionSerializer<'a, W>
where
    W::Error: core::fmt::Debug,
{
    type Ok = ();
    type Error = Error<W::Error>;

    #[inline]
    fn serialize_field<U: ?Sized + ser::Serialize>(
        &mut self,
        key: &'static str,
        value: &U,
    ) -> Result<(), Self::Error> {
        key.serialize(&mut *self.encoder)?;
        self.encoder.recurse(|enc| value.serialize(&mut *enc))
    }

    end!();
}

/// Serializes as CBOR into a type with [`impl ciborium_io::Write`](ciborium_io::Write)
#[inline]
pub fn into_writer<T: ?Sized + ser::Serialize, W: Write>(
    value: &T,
    writer: W,
) -> Result<(), Error<W::Error>>
where
    W::Error: core::fmt::Debug,
{
    let mut encoder = Serializer::from(writer);
    value.serialize(&mut encoder)
}

/// Serializes as CBOR into a type with [`impl ciborium_io::Write`](ciborium_io::Write),
/// with a specified maximum recursion limit. Values nested beyond the specified
/// limit (e.g. a deeply-nested `Value` built from untrusted input) will result
/// in [`Error::RecursionLimitExceeded`] instead of exhausting the stack.
///
/// Set a high recursion limit at your own risk (of stack exhaustion)!
#[inline]
pub fn into_writer_with_recursion_limit<T: ?Sized + ser::Serialize, W: Write>(
    value: &T,
    writer: W,
    recurse_limit: usize,
) -> Result<(), Error<W::Error>>
where
    W::Error: core::fmt::Debug,
{
    let mut encoder = Serializer(writer.into(), recurse_limit);
    value.serialize(&mut encoder)
}

#[cfg(feature = "std")]
/// Serializes as CBOR into a new Vec<u8>
#[inline]
pub fn into_vec<T: ?Sized + ser::Serialize>(
    value: &T,
) -> Result<Vec<u8>, Error<<Vec<u8> as ciborium_io::Write>::Error>> {
    let mut vector = vec![];
    let mut encoder = Serializer::from(&mut vector);
    value.serialize(&mut encoder)?;
    Ok(vector)
}

#[cfg(feature = "std")]
/// Serializes as CBOR into a new Vec<u8>, with a specified maximum recursion limit.
/// See [`into_writer_with_recursion_limit`].
#[inline]
pub fn into_vec_with_recursion_limit<T: ?Sized + ser::Serialize>(
    value: &T,
    recurse_limit: usize,
) -> Result<Vec<u8>, Error<<Vec<u8> as ciborium_io::Write>::Error>> {
    let mut vector = vec![];
    let mut encoder = Serializer((&mut vector).into(), recurse_limit);
    value.serialize(&mut encoder)?;
    Ok(vector)
}
