// SPDX-License-Identifier: Apache-2.0

//! This test validates that we don't get stack overflows.
//!
//! If container types cause recursion, then a long list of prefixes which
//! indicate nested container types could cause the stack to overflow. We
//! test each of these types here to ensure there is no stack overflow.

use ciborium::{
    de::{from_reader, from_reader_with_recursion_limit, Error},
    value::Value,
};

/// A self-referential newtype. Its `Deserialize` impl calls
/// `deserialize_newtype_struct`, then (via the derived `Option`/`Box`
/// handling) `deserialize_option`, which in turn calls back into
/// `Wrapper::deserialize` - forever, unless `deserialize_newtype_struct` is
/// itself recursion-guarded. A single non-null scalar (e.g. unsigned int
/// `0`) is enough to drive this: the same buffered value is replayed at
/// every nesting level without ever consuming further input.
#[derive(serde::Deserialize, Debug)]
struct Wrapper(Option<Box<Wrapper>>);

/// One non-null CBOR scalar: unsigned int 0.
const NON_NULL_SCALAR: [u8; 1] = [0x00];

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

// --- newtype_struct / Option bypass (streaming `de::Deserializer`) ---
//
// These reproduce the case where `deserialize_newtype_struct` and
// `deserialize_option` are not recursion-guarded: decoding a
// self-referential newtype from a single non-null scalar drives infinite
// native-stack recursion, and the recursion limit is completely inert
// against it (it fails even with `limit == 1`).

#[test]
fn newtype_option_cycle_default_limit() {
    match from_reader::<Wrapper, _>(&NON_NULL_SCALAR[..]) {
        Err(Error::RecursionLimitExceeded) => (),
        Ok(w) => panic!("expected RecursionLimitExceeded, got Ok({:?})", w),
        Err(e) => panic!("expected RecursionLimitExceeded, got {:?}", e),
    }
}

#[test]
fn newtype_option_cycle_limit_one() {
    // Even a recursion limit of 1 must be honored, not bypassed.
    match from_reader_with_recursion_limit::<Wrapper, _>(&NON_NULL_SCALAR[..], 1) {
        Err(Error::RecursionLimitExceeded) => (),
        Ok(w) => panic!("expected RecursionLimitExceeded, got Ok({:?})", w),
        Err(e) => panic!("expected RecursionLimitExceeded, got {:?}", e),
    }
}

// --- Value::deserialized (separate, formerly-unguarded `Deserializer<&Value>`) ---
//
// `Value::deserialized` has its own, entirely separate `Deserializer` in
// `value/de.rs`, which previously had no recursion accounting whatsoever.
// It has the identical newtype/Option gap, and also had no bound at all on
// descending through `Value::Array`/`Value::Map`/`Value::Tag` nesting built
// by hand (i.e. not parsed via `from_reader`, so not subject to its 256
// cap).

#[test]
fn value_deserialized_newtype_option_cycle() {
    // A single flat `Value`, no nesting in the `Value` tree itself: the
    // infinite recursion comes entirely from `Wrapper`'s self-referential
    // *type*, not from the depth of the `Value`.
    let value = Value::from(0);
    match value.deserialized::<Wrapper>() {
        Err(ciborium::value::Error::RecursionLimitExceeded) => (),
        Ok(w) => panic!("expected RecursionLimitExceeded, got Ok({:?})", w),
        Err(e) => panic!("expected RecursionLimitExceeded, got {:?}", e),
    }
}

#[test]
fn value_deserialized_deep_array_not_from_reader() {
    // Built by hand (iteratively, so building it cannot itself overflow the
    // stack), deliberately well beyond the streaming deserializer's 256
    // default and `from_reader`'s reach entirely.
    let mut value = Value::Array(Vec::new());
    for _ in 0..100_000 {
        value = Value::Array(alloc_vec1(value));
    }

    let result = value.deserialized::<Value>();
    // `Value`'s derived `Drop` glue is itself plain (unguarded) recursion
    // over the tree depth - unrelated to the deserialization recursion
    // guard under test here, and out of scope for this fix. Skip it so
    // *this* test only exercises (and can only fail on) the deserializer's
    // own recursion accounting, not the separate, pre-existing Drop-depth
    // limitation of `Value`.
    std::mem::forget(value);

    match result {
        Err(ciborium::value::Error::RecursionLimitExceeded) => (),
        Ok(..) => panic!("expected RecursionLimitExceeded, got Ok"),
        Err(e) => panic!("expected RecursionLimitExceeded, got {:?}", e),
    }
}

#[test]
fn value_deserialized_with_recursion_limit_respected() {
    let mut value = Value::Array(Vec::new());
    for _ in 0..1_000 {
        value = Value::Array(alloc_vec1(value));
    }

    let result = value.deserialized_with_recursion_limit::<Value>(10);
    // See the comment in `value_deserialized_deep_array_not_from_reader`:
    // avoid exercising `Value`'s separate, unguarded recursive `Drop` here.
    std::mem::forget(value);

    match result {
        Err(ciborium::value::Error::RecursionLimitExceeded) => (),
        Ok(..) => panic!("expected RecursionLimitExceeded, got Ok"),
        Err(e) => panic!("expected RecursionLimitExceeded, got {:?}", e),
    }

    // A shallow value comfortably within a small explicit limit still works.
    let shallow = Value::Array(vec![Value::Array(vec![Value::from(1)])]);
    let round_tripped = shallow
        .deserialized_with_recursion_limit::<Value>(10)
        .expect("shallow value should deserialize within a limit of 10");
    assert_eq!(shallow, round_tripped);
}

fn alloc_vec1(v: Value) -> Vec<Value> {
    let mut vec = Vec::with_capacity(1);
    vec.push(v);
    vec
}

// --- Crash-safety net ---
//
// A genuine stack overflow kills the *entire* process (Rust's guard-page
// handler prints "thread '...' has overflowed its stack" and aborts,
// regardless of which thread hit it - `catch_unwind`, `#[should_panic]`,
// and even a `std::thread::Builder` with a small stack cannot turn this
// into an observable, catchable failure from within the same process). The
// only reliable way to assert "this does not crash the process" is to
// observe a *separate* process's exit status from the outside.
//
// These tests re-invoke this same test binary as a child process (selecting
// a single `--exact` test, itself gated on an env var so it behaves
// differently as the child) and assert the child exited cleanly. If the
// recursion guards in `de/mod.rs` / `value/de.rs` were ever removed or
// bypassed again, the child process would instead die with a stack-overflow
// abort/signal, and `output.status.success()` would be `false` - a clean,
// non-hanging, CI-safe failure instead of a crashed test runner.

const CHILD_ENV: &str = "CIBORIUM_RECURSION_CHILD";

#[test]
fn newtype_option_cycle_does_not_abort_process() {
    if std::env::var_os(CHILD_ENV).is_some() {
        let streaming_default = from_reader::<Wrapper, _>(&NON_NULL_SCALAR[..]);
        let streaming_limit_one =
            from_reader_with_recursion_limit::<Wrapper, _>(&NON_NULL_SCALAR[..], 1);
        let value_based = Value::from(0).deserialized::<Wrapper>();

        let ok = matches!(streaming_default, Err(Error::RecursionLimitExceeded))
            && matches!(streaming_limit_one, Err(Error::RecursionLimitExceeded))
            && matches!(
                value_based,
                Err(ciborium::value::Error::RecursionLimitExceeded)
            );

        // Reached this line at all (rather than the process having been
        // killed) already proves the fix works; the exit code additionally
        // confirms every case above returned the *expected* clean error.
        std::process::exit(if ok { 0 } else { 2 });
    }

    run_as_child_and_assert_clean_exit("newtype_option_cycle_does_not_abort_process");
}

#[test]
fn value_deserialized_deep_array_does_not_abort_process() {
    if std::env::var_os(CHILD_ENV).is_some() {
        let mut value = Value::Array(Vec::new());
        for _ in 0..100_000 {
            value = Value::Array(alloc_vec1(value));
        }

        let result = value.deserialized::<Value>();
        // `process::exit` below skips destructors anyway, but forget
        // explicitly so this stays correct even if that changes.
        std::mem::forget(value);
        let ok = matches!(result, Err(ciborium::value::Error::RecursionLimitExceeded));
        std::process::exit(if ok { 0 } else { 2 });
    }

    run_as_child_and_assert_clean_exit("value_deserialized_deep_array_does_not_abort_process");
}

/// Re-invokes this test binary, running only `test_name` with `CHILD_ENV`
/// set, and asserts that child process exited cleanly (status 0). A crash
/// (stack overflow, abort, signal) produces a non-success exit status,
/// which we can assert on safely from out here without bringing down our
/// own test process.
fn run_as_child_and_assert_clean_exit(test_name: &str) {
    let exe = std::env::current_exe().expect("could not determine current test executable");

    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(CHILD_ENV, "1")
        .output()
        .expect("failed to spawn child test process");

    assert!(
        output.status.success(),
        "child process for `{}` did not exit cleanly (status: {:?}); this indicates a crash \
         (e.g. a stack overflow) rather than a clean `RecursionLimitExceeded` error.\n\
         --- child stdout ---\n{}\n--- child stderr ---\n{}",
        test_name,
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
