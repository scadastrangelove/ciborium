// SPDX-License-Identifier: Apache-2.0

//! This test validates that we don't get stack overflows.
//!
//! If container types cause recursion, then a long list of prefixes which
//! indicate nested container types could cause the stack to overflow. We
//! test each of these types here to ensure there is no stack overflow.

use ciborium::{
    de::{from_reader, from_reader_with_recursion_limit, Error},
    ser::{into_writer, into_writer_with_recursion_limit, Error as SerError},
    value::Value,
};
use serde::Serialize;

#[test]
fn array() {
    let bytes = [0x9f; 128 * 1024];
    match from_reader::<Value, _>(&bytes[..]).unwrap_err() {
        Error::RecursionLimitExceeded => (),
        e => panic!("incorrect error: {e:?}"),
    }
}

#[test]
fn map() {
    let bytes = [0xbf; 128 * 1024];
    match from_reader::<Value, _>(&bytes[..]).unwrap_err() {
        Error::RecursionLimitExceeded => (),
        e => panic!("incorrect error: {e:?}"),
    }
}

#[test]
fn bytes() {
    let bytes = [0x5f; 128 * 1024];
    match from_reader::<Value, _>(&bytes[..]).unwrap_err() {
        Error::Syntax(..) => (),
        e => panic!("incorrect error: {e:?}"),
    }
}

#[test]
fn text() {
    let bytes = [0x7f; 128 * 1024];
    match from_reader::<Value, _>(&bytes[..]).unwrap_err() {
        Error::Syntax(..) => (),
        e => panic!("incorrect error: {e:?}"),
    }
}

#[test]
fn array_limit() {
    let bytes = [0x9f; 128 * 1024];
    for limit in 16..256 {
        match from_reader_with_recursion_limit::<Value, _>(&bytes[..], limit).unwrap_err() {
            Error::RecursionLimitExceeded => (),
            e => panic!("incorrect error with limit {limit}: {e:?}"),
        }
        // Data that is nested beyond the limit should fail with `RecursionLimitExceeded`
        match from_reader_with_recursion_limit::<Value, _>(&bytes[..limit + 1], limit).unwrap_err()
        {
            Error::RecursionLimitExceeded => (),
            e => panic!("incorrect error with limit {limit}: {e:?}"),
        }
        // Data that is nested within the limit fails with a different error.
        match from_reader_with_recursion_limit::<Value, _>(&bytes[..limit], limit).unwrap_err() {
            Error::Io(..) => (),
            e => panic!("incorrect error with limit {limit}: {e:?}"),
        }
    }
}

#[test]
fn map_limit() {
    let bytes = [0xbf; 128 * 1024];
    for limit in 16..256 {
        match from_reader_with_recursion_limit::<Value, _>(&bytes[..], limit).unwrap_err() {
            Error::RecursionLimitExceeded => (),
            e => panic!("incorrect error with limit {limit}: {e:?}"),
        }
        // Data that is nested beyond the limit should fail with `RecursionLimitExceeded`
        match from_reader_with_recursion_limit::<Value, _>(&bytes[..limit + 1], limit).unwrap_err()
        {
            Error::RecursionLimitExceeded => (),
            e => panic!("incorrect error with limit {limit}: {e:?}"),
        }
        // Data that is nested within the limit fails with a different error.
        match from_reader_with_recursion_limit::<Value, _>(&bytes[..limit], limit).unwrap_err() {
            Error::Io(..) => (),
            e => panic!("incorrect error with limit {limit}: {e:?}"),
        }
    }
}

// --- Encode-side recursion guard (GHSA-qxw2-g7wc-7h4j, sub-claim (a)) ---
//
// Prior to the fix, `Serializer` (ciborium/src/ser/mod.rs) had zero
// recursion-depth accounting: `serialize_seq`/`serialize_map`/
// `serialize_newtype_struct` recursed via plain Rust calls with no depth
// check anywhere in the file. A `Value` tree built from untrusted input
// (e.g. one that was legitimately parsed under a raised deserialize
// recursion limit) would exhaust the native stack when re-serialized via
// `into_writer`, crashing the process (SIGABRT / exit 134) instead of
// returning an error. These tests build such a tree directly (bypassing
// deserialization entirely) and confirm `into_writer` now returns a clean
// `Error::RecursionLimitExceeded` well before any such depth is reached.

fn nested_array(depth: usize) -> Value {
    let mut v = Value::Null;
    for _ in 0..depth {
        v = Value::Array(vec![v]);
    }
    v
}

fn nested_map(depth: usize) -> Value {
    let mut v = Value::Null;
    for _ in 0..depth {
        v = Value::Map(vec![(Value::Null, v)]);
    }
    v
}

// NOTE: these tests `mem::forget` the deeply-nested `Value`/`Wrapper` they
// build instead of letting it drop normally. `Value`'s derived `Drop` impl
// is *separately* known to be unguarded recursion over tree depth (an open,
// out-of-scope issue flagged in the sibling advisory GHSA-gg22-wcqw-grr3 --
// dropping a ~100,000-level hand-built `Value::Array` chain can itself
// overflow the stack, independent of anything `Serializer` does). We
// mem::forget here to test *only* the encode-side recursion guard added by
// this fix, without tripping over that unrelated, still-open issue.

#[test]
fn serialize_array() {
    // Depth 20_000 is far beyond the default limit (256), which is all that
    // matters here (the guard fires at 256 regardless of how much deeper
    // the tree goes).
    let v = nested_array(20_000);
    let mut buf = Vec::new();
    let result = into_writer(&v, &mut buf);
    std::mem::forget(v);
    match result.unwrap_err() {
        SerError::RecursionLimitExceeded => (),
        e => panic!("incorrect error: {e:?}"),
    }
}

#[test]
fn serialize_map() {
    let v = nested_map(20_000);
    let mut buf = Vec::new();
    let result = into_writer(&v, &mut buf);
    std::mem::forget(v);
    match result.unwrap_err() {
        SerError::RecursionLimitExceeded => (),
        e => panic!("incorrect error: {e:?}"),
    }
}

#[test]
fn serialize_array_within_default_limit_succeeds() {
    // Sanity/regression guard: the fix must not reject legitimate,
    // shallow-but-nested data.
    let v = nested_array(10);
    let mut buf = Vec::new();
    into_writer(&v, &mut buf).expect("shallow nesting should serialize fine");
    let roundtrip: Value = ciborium::de::from_reader(&buf[..]).unwrap();
    assert_eq!(roundtrip, v);
}

#[test]
fn serialize_array_limit() {
    let v = nested_array(300);
    for limit in 16..256 {
        let mut buf = Vec::new();
        // Nested beyond the limit -> clean RecursionLimitExceeded.
        match into_writer_with_recursion_limit(&v, &mut buf, limit).unwrap_err() {
            SerError::RecursionLimitExceeded => (),
            e => panic!("incorrect error with limit {limit}: {e:?}"),
        }

        // Nested at/under the limit -> succeeds.
        let shallow = nested_array(limit.saturating_sub(1));
        let mut buf2 = Vec::new();
        into_writer_with_recursion_limit(&shallow, &mut buf2, limit)
            .unwrap_or_else(|e| panic!("expected success with limit {limit}: {e:?}"));
    }
}

#[test]
fn serialize_newtype_struct_recursion() {
    // Prior to the fix, a self-referential newtype (the same input shape as
    // GHSA-gg22-wcqw-grr3's Gap 1 PoC on the *decode* side) recursed through
    // `serialize_newtype_struct`/`serialize_some` with zero depth
    // accounting on the *encode* side. In a release build this chain
    // happened to be tail-call-optimized away and did not crash even at
    // very large depths, but an unoptimized (debug) build reliably
    // overflowed the stack at a shallow depth (~50,000) -- i.e. stack
    // safety was accidentally dependent on codegen, not guaranteed. This
    // test confirms the explicit guard now bounds it regardless of
    // optimization level.
    #[derive(Serialize)]
    struct Wrapper(Option<Box<Wrapper>>);

    fn nested_wrapper(depth: usize) -> Wrapper {
        let mut w = Wrapper(None);
        for _ in 0..depth {
            w = Wrapper(Some(Box::new(w)));
        }
        w
    }

    let w = nested_wrapper(20_000);
    let mut buf = Vec::new();
    let result = into_writer(&w, &mut buf);
    std::mem::forget(w); // avoid unrelated Wrapper::Drop recursion, see NOTE above
    match result.unwrap_err() {
        SerError::RecursionLimitExceeded => (),
        e => panic!("incorrect error: {e:?}"),
    }
}
