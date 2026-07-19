// SPDX-License-Identifier: Apache-2.0

use alloc::{boxed::Box, string::ToString, vec::Vec};
use ciborium_io::Write;
use core::cell::OnceCell;
use core::cmp::Ordering;
use serde::{de, ser};

use crate::value::Value;

/// Manually serialize values to compare them.
fn serialized_canonical_cmp(v1: &Value, v2: &Value) -> Ordering {
    // There is an optimization to be done here, but it would take a lot more code
    // and using mixing keys, Arrays or Maps as CanonicalValue is probably not the
    // best use of this type as it is meant mainly to be used as keys.
    //
    // NOTE: for repeated pairwise comparisons of the *same* values (e.g.
    // sorting a `Vec<CanonicalValue>` or building a `BTreeSet<CanonicalValue>`,
    // the type's own stated primary use case), prefer `CanonicalValue::cmp`,
    // which caches each value's canonical encoding instead of re-serializing
    // it on every comparison (see `CanonicalValue::canonical_bytes`). This
    // free function always serializes both operands fresh and is intended
    // for one-off / non-repeated comparisons (e.g. sorting the entries of a
    // single `Value::Map` once in `canonical_value` below).
    let mut bytes1 = Vec::new();
    let _ = crate::ser::into_writer(v1, &mut bytes1);
    let mut bytes2 = Vec::new();
    let _ = crate::ser::into_writer(v2, &mut bytes2);

    cmp_canonical_bytes(&bytes1, &bytes2)
}

/// Compares two already-serialized canonical encodings using the RFC 7049 /
/// RFC 8949 length-then-lexical rule. Shared by `serialized_canonical_cmp`
/// (fresh serialization) and `CanonicalValue::cmp` (cached serialization).
fn cmp_canonical_bytes(bytes1: &[u8], bytes2: &[u8]) -> Ordering {
    match bytes1.len().cmp(&bytes2.len()) {
        Ordering::Equal => bytes1.cmp(bytes2),
        x => x,
    }
}

/// Fast-path comparison for values that don't require a full canonical
/// (re-)serialization to compare. Returns `None` when the values need the
/// slow path (`serialized_canonical_cmp` / cached canonical bytes): Array,
/// Map, Bytes, Float, or mismatched/incomparable variants.
fn cmp_value_fast(v1: &Value, v2: &Value) -> Option<Ordering> {
    use Value::*;

    match (v1, v2) {
        (Integer(i), Integer(o)) => {
            // Because of the first rule above, two numbers might be in a different
            // order than regular i128 comparison. For example, 10 < -1 in
            // canonical ordering, since 10 serializes to `0x0a` and -1 to `0x20`,
            // and -1 < -1000 because of their lengths.
            Some(i.canonical_cmp(o))
        }
        (Text(s), Text(o)) => Some(match s.len().cmp(&o.len()) {
            Ordering::Equal => s.cmp(o),
            x => x,
        }),
        (Bool(s), Bool(o)) => Some(s.cmp(o)),
        (Null, Null) => Some(Ordering::Equal),
        (Tag(t, v), Tag(ot, ov)) => match Value::from(*t).partial_cmp(&Value::from(*ot)) {
            Some(Ordering::Equal) | None => v.partial_cmp(ov),
            Some(x) => Some(x),
        },
        (_, _) => None,
    }
}

/// Compares two values uses canonical comparison, as defined in both
/// RFC 7049 Section 3.9 (regarding key sorting) and RFC 8949 4.2.3 (as errata).
///
/// In short, the comparison follow the following rules:
///   - If two keys have different lengths, the shorter one sorts earlier;
///   - If two keys have the same length, the one with the lower value in
///     (byte-wise) lexical order sorts earlier.
///
/// This specific comparison allows Maps and sorting that respect these two rules.
pub fn cmp_value(v1: &Value, v2: &Value) -> Ordering {
    cmp_value_fast(v1, v2).unwrap_or_else(|| serialized_canonical_cmp(v1, v2))
}

/// A CBOR Value that impl Ord and Eq to allow sorting of values as defined in both
/// RFC 7049 Section 3.9 (regarding key sorting) and RFC 8949 4.2.3 (as errata).
///
/// Since a regular [Value] can be
///
/// `CanonicalValue` caches its own canonical CBOR encoding (lazily, on first
/// need) alongside the value it wraps. Its documented primary use case is as
/// keys in a `BTreeMap`/`BTreeSet` or as elements sorted via `.sort()`, which
/// performs O(N log N) pairwise comparisons; without caching, comparing two
/// non-scalar values (Array, Map, Bytes, Float, or mismatched variants) would
/// re-serialize both operands from scratch on *every single comparison*,
/// making a sort/set-insertion of N such values cost O(N log N) full
/// re-serializations instead of O(N) (GHSA-qxw2-g7wc-7h4j).
#[derive(Clone)]
pub struct CanonicalValue(Value, OnceCell<Vec<u8>>);

impl core::fmt::Debug for CanonicalValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("CanonicalValue").field(&self.0).finish()
    }
}

impl CanonicalValue {
    /// Returns this value's canonical CBOR encoding, computing (and caching)
    /// it on first use. Used by `Ord`/`PartialOrd`/`PartialEq` to avoid
    /// re-serializing on every pairwise comparison during a sort or
    /// `BTreeSet`/`BTreeMap` insertion.
    fn canonical_bytes(&self) -> &[u8] {
        self.1.get_or_init(|| {
            let mut bytes = Vec::new();
            let _ = crate::ser::into_writer(&self.0, &mut bytes);
            bytes
        })
    }
}

impl PartialEq for CanonicalValue {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for CanonicalValue {}

impl From<Value> for CanonicalValue {
    fn from(v: Value) -> Self {
        Self(v, OnceCell::new())
    }
}

impl From<CanonicalValue> for Value {
    fn from(v: CanonicalValue) -> Self {
        v.0
    }
}

impl ser::Serialize for CanonicalValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de> de::Deserialize<'de> for CanonicalValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        Value::deserialize(deserializer).map(Into::into)
    }

    fn deserialize_in_place<D>(deserializer: D, place: &mut Self) -> Result<(), D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let result = Value::deserialize_in_place(deserializer, &mut place.0);
        // `place.0` may have just changed; drop any cached canonical
        // encoding of the *previous* value so `canonical_bytes` recomputes
        // it lazily against the new one instead of returning stale bytes.
        place.1 = OnceCell::new();
        result
    }
}

impl Ord for CanonicalValue {
    fn cmp(&self, other: &Self) -> Ordering {
        if let Some(ord) = cmp_value_fast(&self.0, &other.0) {
            return ord;
        }

        cmp_canonical_bytes(self.canonical_bytes(), other.canonical_bytes())
    }
}

impl PartialOrd for CanonicalValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Recursively convert a Value to its canonical form as defined in RFC 8949 "core deterministic encoding requirements".
pub fn canonical_value(value: Value) -> Value {
    match value {
        Value::Map(entries) => {
            let mut canonical_entries: Vec<(Value, Value)> = entries
                .into_iter()
                .map(|(k, v)| (canonical_value(k), canonical_value(v)))
                .collect();

            // Sort entries based on the canonical comparison of their keys.
            // cmp_value (defined in this file) implements RFC 8949 key sorting.
            canonical_entries.sort_by(|(k1, _), (k2, _)| cmp_value(k1, k2));

            Value::Map(canonical_entries)
        }
        Value::Array(elements) => {
            let canonical_elements: Vec<Value> =
                elements.into_iter().map(canonical_value).collect();
            Value::Array(canonical_elements)
        }
        Value::Tag(tag, inner_value) => {
            // The tag itself is a u64; its representation is handled by the serializer.
            // The inner value must be in canonical form.
            Value::Tag(tag, Box::new(canonical_value(*inner_value)))
        }
        // Other Value variants (Integer, Bytes, Text, Bool, Null, Float)
        // are considered "canonical" in their structure.
        _ => value,
    }
}

/// Serializes an object as CBOR into a writer using RFC 8949 Deterministic Encoding.
#[inline]
pub fn canonical_into_writer<T: ?Sized + ser::Serialize, W: Write>(
    value: &T,
    writer: W,
) -> Result<(), crate::ser::Error<W::Error>>
where
    W::Error: core::fmt::Debug,
{
    let value =
        Value::serialized(value).map_err(|err| crate::ser::Error::Value(err.to_string()))?;

    let cvalue = canonical_value(value);
    crate::into_writer(&cvalue, writer)
}

/// Serializes an object as CBOR into a new Vec<u8> using RFC 8949 Deterministic Encoding.
#[cfg(feature = "std")]
#[inline]
pub fn canonical_into_vec<T: ?Sized + ser::Serialize>(
    value: &T,
) -> Result<Vec<u8>, crate::ser::Error<<Vec<u8> as ciborium_io::Write>::Error>> {
    let value =
        Value::serialized(value).map_err(|err| crate::ser::Error::Value(err.to_string()))?;

    let cvalue = canonical_value(value);
    crate::into_vec(&cvalue)
}
