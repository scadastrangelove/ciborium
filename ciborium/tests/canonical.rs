// SPDX-License-Identifier: Apache-2.0

extern crate std;

use ciborium::cbor;
use ciborium::tag::RequireExact;
use ciborium::value::{canonical_into_writer, canonical_value, CanonicalValue, Value};
use rand::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

macro_rules! cval {
    ($x:expr) => {
        CanonicalValue::from(val!($x))
    };
}

macro_rules! val {
    ($x:expr) => {
        cbor!($x).unwrap()
    };
}

#[test]
fn rfc8949_example() {
    let mut array: Vec<CanonicalValue> = vec![
        cval!(10),
        cval!(-1),
        cval!(false),
        cval!(100),
        cval!("z"),
        cval!([-1]),
        cval!("aa"),
        cval!([100]),
    ];
    let golden = array.clone();

    // Shuffle the array.
    array.shuffle(&mut rand::rng());

    array.sort();

    assert_eq!(array, golden);
}

#[test]
fn map() {
    let mut map = BTreeMap::new();
    map.insert(cval!(false), val!(2));
    map.insert(cval!([-1]), val!(5));
    map.insert(cval!(-1), val!(1));
    map.insert(cval!(10), val!(0));
    map.insert(cval!(100), val!(3));
    map.insert(cval!([100]), val!(7));
    map.insert(cval!("z"), val!(4));
    map.insert(cval!("aa"), val!(6));

    let mut bytes1 = Vec::new();
    ciborium::ser::into_writer(&map, &mut bytes1).unwrap();

    assert_eq!(
        hex::encode(&bytes1),
        "a80a002001f402186403617a048120056261610681186407"
    );
}

#[test]
fn negative_numbers() {
    let mut array: Vec<CanonicalValue> = vec![
        cval!(10),
        cval!(-1),
        cval!(-2),
        cval!(-3),
        cval!(-4),
        cval!(false),
        cval!(100),
        cval!(-100),
        cval!(-200),
        cval!("z"),
        cval!([-1]),
        cval!(-300),
        cval!("aa"),
        cval!([100]),
    ];
    let golden = array.clone();

    // Shuffle the array.
    array.shuffle(&mut rand::rng());

    array.sort();

    assert_eq!(array, golden);
}

#[test]
fn tagged_option() {
    let mut opt = Some(RequireExact::<u64, 0xff>(2u32.into()));

    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&opt, &mut bytes).unwrap();

    let output = ciborium::de::from_reader(&bytes[..]).unwrap();
    assert_eq!(opt, output);

    opt = None;

    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&opt, &mut bytes).unwrap();

    let output = ciborium::de::from_reader(&bytes[..]).unwrap();
    assert_eq!(opt, output);
}

#[test]
fn canonical_value_example() {
    let map = Value::Map(vec![
        (val!(false), val!(2)),
        (val!([-1]), val!(5)),
        (val!(-1), val!(1)),
        (val!(10), val!(0)),
        (val!(100), val!(3)),
        (val!([100]), val!(7)),
        (val!("z"), val!(4)),
        (val!("aa"), val!(6)),
    ]);

    let mut bytes = Vec::new();
    canonical_into_writer(&map, &mut bytes).unwrap();
    assert_eq!(
        hex::encode(&bytes),
        "a80a002001f402186403617a048120056261610681186407"
    );

    bytes.clear();
    let canonical = canonical_value(map);
    ciborium::ser::into_writer(&canonical, &mut bytes).unwrap();

    assert_eq!(
        hex::encode(&bytes),
        "a80a002001f402186403617a048120056261610681186407"
    );
}

#[test]
fn canonical_value_nested_structures() {
    // Create nested structure with unsorted maps
    let nested = Value::Array(vec![
        Value::Map(vec![(val!("b"), val!(2)), (val!("a"), val!(1))]),
        Value::Tag(
            1,
            Box::new(Value::Map(vec![
                (val!(100), val!("high")),
                (val!(10), val!("low")),
            ])),
        ),
    ]);

    let canonical = canonical_value(nested);

    if let Value::Array(elements) = canonical {
        // Check first map is sorted
        if let Value::Map(entries) = &elements[0] {
            assert_eq!(entries[0].0, val!("a"));
            assert_eq!(entries[1].0, val!("b"));
        }

        // Check tagged map is sorted
        if let Value::Tag(_, inner) = &elements[1] {
            if let Value::Map(entries) = inner.as_ref() {
                assert_eq!(entries[0].0, val!(10));
                assert_eq!(entries[1].0, val!(100));
            }
        }
    } else {
        panic!("Expected Array value");
    }
}

#[test]
fn canonical_value_struct() {
    #[derive(Clone, Debug, Deserialize, Serialize)]
    struct T1 {
        a: u32,
        b: u32,
        c: u32,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    struct T2 {
        c: u32,
        b: u32,
        a: u32,
    }

    let t1 = T1 { a: 1, b: 2, c: 3 };
    let t2 = T2 { c: 3, b: 2, a: 1 };

    let mut bytes1 = Vec::new();
    canonical_into_writer(&t1, &mut bytes1).unwrap();

    let mut bytes2 = Vec::new();
    canonical_into_writer(&t2, &mut bytes2).unwrap();
    assert_eq!(bytes1, bytes2);
}

// --- CanonicalValue comparison caching (GHSA-qxw2-g7wc-7h4j, sub-claim (b)) ---
//
// Prior to the fix, `CanonicalValue::cmp` (via `serialized_canonical_cmp`)
// fully re-serialized *both* operands on every single non-scalar comparison
// (Array, Map, Bytes, Float, or mismatched variants), even though
// `CanonicalValue`'s own doc comment says it's meant to be used as keys in a
// `BTreeMap`/`BTreeSet` or sorted via `.sort()` -- exactly the workload that
// performs O(N log N) repeated pairwise comparisons of the *same* values.
// The fix caches each value's canonical encoding (lazily, on first need),
// so a sort/set-build now performs at most O(N) full serializations instead
// of O(N log N).

#[test]
fn canonical_value_cache_correctness_bytes() {
    // Bytes go through the slow (serialization-based) comparison path.
    // Build many non-scalar values, shuffle, sort, and confirm the result
    // is still correctly ordered -- i.e. caching didn't change semantics.
    let mut array: Vec<CanonicalValue> = (0u32..500)
        .map(|i| {
            let mut bytes = std::vec![0xABu8; 64];
            bytes[0] = (i % 256) as u8;
            bytes[1] = (i / 256) as u8;
            CanonicalValue::from(Value::Bytes(bytes))
        })
        .collect();
    let mut golden = array.clone();
    golden.sort_by(|a, b| {
        // Independently recompute canonical order via fresh serialization
        // (not the cached path) as an oracle.
        let av: Value = a.clone().into();
        let bv: Value = b.clone().into();
        let mut ab = Vec::new();
        let mut bb = Vec::new();
        ciborium::ser::into_writer(&av, &mut ab).unwrap();
        ciborium::ser::into_writer(&bv, &mut bb).unwrap();
        ab.len().cmp(&bb.len()).then_with(|| ab.cmp(&bb))
    });

    array.shuffle(&mut rand::rng());
    array.sort();

    assert_eq!(array, golden);
}

#[test]
fn canonical_value_cache_stable_under_repeated_comparison() {
    // Comparing the same pair repeatedly (forcing the cache to be populated
    // and then reused) must keep returning the same, correct answer.
    let a = cval!([1, 2, 3]);
    let b = cval!([1, 2, 4]);

    for _ in 0..10 {
        assert_eq!(a.cmp(&b), std::cmp::Ordering::Less);
        assert_eq!(b.cmp(&a), std::cmp::Ordering::Greater);
        assert_eq!(a.cmp(&a), std::cmp::Ordering::Equal);
    }
}

#[test]
fn canonical_value_deserialize_in_place_invalidates_cache() {
    // `deserialize_in_place` mutates the wrapped `Value` in place. If a
    // `CanonicalValue`'s cached canonical bytes were computed *before* that
    // mutation and not invalidated, subsequent comparisons would silently
    // use stale bytes belonging to the old value -- a correctness
    // regression the cache must not introduce.
    use serde::de::Deserialize;

    let mut place = cval!([9, 9, 9]);

    // Force the cache to populate against the *original* value.
    let baseline = cval!([9, 9, 9]);
    assert_eq!(place.cmp(&baseline), std::cmp::Ordering::Equal);

    // Now deserialize a *different* value into the same `place`.
    let new_value_bytes = {
        let mut b = Vec::new();
        ciborium::ser::into_writer(&val!([1, 1, 1]), &mut b).unwrap();
        b
    };
    let mut scratch = [0u8; 128];
    let mut deserializer =
        ciborium::de::deserializer_from_reader_with_buffer(&new_value_bytes[..], &mut scratch);
    CanonicalValue::deserialize_in_place(&mut deserializer, &mut place).unwrap();

    // The cache must reflect the *new* value, not the stale cached bytes
    // for the old one.
    assert_eq!(place, cval!([1, 1, 1]));
    assert_ne!(place, baseline);
}

#[test]
fn canonical_value_sort_dos_regression_guard() {
    // DoS regression guard (not a precise perf benchmark): before the fix,
    // sorting N non-scalar CanonicalValues cost O(N log N) *full
    // re-serializations*; after the fix, at most O(N). This is a loose,
    // generous bound meant to catch a gross regression back to the
    // unguarded behavior, not to pin down exact timing (which varies by
    // machine). On the fixed implementation this comfortably finishes in a
    // small fraction of the bound on ordinary hardware.
    use std::time::Instant;

    let n = 6000usize;
    let elem_kb = 4usize;
    let values: Vec<CanonicalValue> = (0..n)
        .map(|i| {
            let mut bytes = std::vec![0xABu8; elem_kb * 1024];
            bytes[0] = (i % 256) as u8; // differs early -> cheap to compare once serialized
            CanonicalValue::from(Value::Bytes(bytes))
        })
        .collect();

    let start = Instant::now();
    let mut sorted = values.clone();
    sorted.sort();
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_secs_f64() < 5.0,
        "sorting {n} CanonicalValues took {elapsed:?}, suggesting re-serialization \
         on every comparison has regressed (expected well under 1s on typical hardware)"
    );

    // Also confirm it's still correctly sorted.
    let mut golden = values;
    golden.sort_by(|a, b| {
        let av: Value = a.clone().into();
        let bv: Value = b.clone().into();
        let mut ab = Vec::new();
        let mut bb = Vec::new();
        ciborium::ser::into_writer(&av, &mut ab).unwrap();
        ciborium::ser::into_writer(&bv, &mut bb).unwrap();
        ab.len().cmp(&bb.len()).then_with(|| ab.cmp(&bb))
    });
    assert_eq!(sorted, golden);
}
