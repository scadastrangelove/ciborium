// SPDX-License-Identifier: Apache-2.0

//! Direct regression tests for `Segment::pull`'s "zero forward progress"
//! guard (CWE-835 infinite loop).
//!
//! Before the fix, if the caller-supplied scratch buffer could never hold
//! more bytes than the `Text` parser was already carrying over between
//! reads (`self.parser.saved()`), `Segment::pull` would read zero bytes,
//! never decrement `self.unread`, and return `Ok(Some(""))` forever. Any
//! `while let Some(chunk) = segment.pull(buffer)?` loop (as used throughout
//! `ciborium::de`) then spun forever.
//!
//! These tests exercise `ciborium_ll::Decoder`/`Segment` directly, bypassing
//! the additional entry-point buffer-length validation added to
//! `ciborium::de::from_reader_with_buffer` (see `ciborium/tests/hang.rs` for
//! end-to-end coverage of that public entry point). This proves the fix
//! inside `Segment::pull` itself is what stops the hang, independent of any
//! guard layered on top.
//!
//! Because a regression here reproduces as a genuine infinite loop (100%
//! CPU, no I/O blocking), every suspect call runs on a background thread
//! bounded by `recv_timeout` so a reintroduced bug fails the test instead of
//! hanging `cargo test` forever.

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use ciborium_ll::{Decoder, Header};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Runs `f` on a background thread. Returns `Some((result, elapsed))` if it
/// completes within `TIMEOUT`, or `None` if it appears to have hung.
fn call_with_timeout<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<(T, Duration)> {
    let (tx, rx) = mpsc::channel();
    let start = Instant::now();
    thread::spawn(move || {
        // If the receiver has already given up (timed out), sending fails;
        // that's fine, we just want to avoid ever blocking here.
        let _ = tx.send(f());
    });
    rx.recv_timeout(TIMEOUT).ok().map(|v| (v, start.elapsed()))
}

/// Pulls a single CBOR text item (as read by `Header::Text`) out of `data`
/// using a scratch buffer of `buf_len` bytes, draining every chunk.
fn pull_all_text(data: &'static [u8], buf_len: usize) -> Result<String, String> {
    let mut decoder = Decoder::from(data);

    let len = match decoder.pull().map_err(|e| format!("{:?}", e))? {
        Header::Text(len) => len,
        h => panic!("unexpected header: {:?}", h),
    };

    let mut segments = decoder.text(len);
    let mut buffer = vec![0u8; buf_len];
    let mut out = String::new();

    while let Some(mut segment) = segments.pull().map_err(|e| format!("{:?}", e))? {
        loop {
            match segment.pull(&mut buffer) {
                Ok(Some(chunk)) => out.push_str(chunk),
                Ok(None) => break,
                Err(e) => return Err(format!("{:?}", e)),
            }
        }
    }

    Ok(out)
}

// CBOR text(2) = "é" (0x62 = major-3/len-2 header, 0xC3 0xA9 = UTF-8 "é")
const HANG_ZERO_LEN_PAYLOAD: &[u8] = &[0x62, 0xC3, 0xA9];

// CBOR text(10) whose first 3 bytes (0xF0 0x90 0x80) are an incomplete
// 4-byte UTF-8 lead sequence, followed by 7 plain ASCII bytes.
const HANG_UTF8_BOUNDARY_PAYLOAD: &[u8] = &[
    0x6A, 0xF0, 0x90, 0x80, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
];

#[test]
fn zero_length_buffer_returns_err_not_hang() {
    let (result, elapsed) = call_with_timeout(|| pull_all_text(HANG_ZERO_LEN_PAYLOAD, 0))
        .expect("Segment::pull hung (>5s) on a zero-length buffer -- CWE-835 regression");

    assert!(
        elapsed < Duration::from_secs(1),
        "returned, but suspiciously slowly: {:?}",
        elapsed
    );

    let err = result.expect_err("expected Err (no forward progress possible), got Ok");
    assert!(
        err.contains("Syntax"),
        "expected a Syntax error from Segment::pull's guard, got {}",
        err
    );
}

#[test]
fn three_byte_buffer_at_utf8_boundary_returns_err_not_hang() {
    let (result, elapsed) = call_with_timeout(|| pull_all_text(HANG_UTF8_BOUNDARY_PAYLOAD, 3))
        .expect(
            "Segment::pull hung (>5s) on a 3-byte buffer at a UTF-8 boundary -- CWE-835 regression",
        );

    assert!(
        elapsed < Duration::from_secs(1),
        "returned, but suspiciously slowly: {:?}",
        elapsed
    );

    let err = result.expect_err("expected Err (no forward progress possible), got Ok");
    assert!(
        err.contains("Syntax"),
        "expected a Syntax error from Segment::pull's guard, got {}",
        err
    );
}

/// Control: the identical boundary payload with a 4-byte buffer (the
/// documented minimum) can always make progress, so it must still fail for
/// the *original* reason -- the payload is simply not valid UTF-8 -- and
/// must do so immediately, not via the new no-progress guard.
#[test]
fn four_byte_buffer_at_utf8_boundary_control_case() {
    let (result, elapsed) = call_with_timeout(|| pull_all_text(HANG_UTF8_BOUNDARY_PAYLOAD, 4))
        .expect("unexpectedly did not return within 5s");

    assert!(
        elapsed < Duration::from_secs(1),
        "returned, but suspiciously slowly: {:?}",
        elapsed
    );

    let err = result.expect_err("expected Err, got Ok");
    assert!(
        err.contains("Syntax"),
        "expected a Syntax error (invalid UTF-8), got {}",
        err
    );
}

/// A buffer large enough to always exceed the `Text` parser's 3-byte
/// carry-over (i.e. >= 4 bytes) must still correctly stream a legitimate,
/// non-trivial multi-byte string in chunks.
#[test]
fn small_but_sufficient_buffer_streams_multibyte_text_correctly() {
    // 'ボ' is a 3-byte UTF-8 character, so chunk boundaries are guaranteed
    // to split it for buffer sizes not divisible by 3.
    let expected: String = std::iter::repeat('ボ').take(500).collect();
    let encoded_body = expected.as_bytes();

    // Build "text(len)" header + body by hand to avoid depending on the
    // `ciborium` (high-level) crate from this low-level test.
    let mut data = Vec::new();
    let len = encoded_body.len();
    assert!(len < (1 << 16));
    data.push(0x79); // major 3 (text), additional info 25 (2-byte length)
    data.push((len >> 8) as u8);
    data.push((len & 0xff) as u8);
    data.extend_from_slice(encoded_body);

    for buf_len in [4usize, 5, 7, 8, 16, 64] {
        let data: &'static [u8] = Box::leak(data.clone().into_boxed_slice());
        let (result, _elapsed) = call_with_timeout(move || pull_all_text(data, buf_len))
            .unwrap_or_else(|| panic!("hung with buffer len {}", buf_len));
        let decoded = result.unwrap_or_else(|e| panic!("buffer len {} failed: {}", buf_len, e));
        assert_eq!(decoded, expected, "mismatch with buffer len {}", buf_len);
    }
}
