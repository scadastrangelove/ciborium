// SPDX-License-Identifier: Apache-2.0

//! Regression tests for a CWE-835 infinite-loop denial-of-service reachable
//! through the public `from_reader_with_buffer` API.
//!
//! `from_reader_with_buffer` lets a caller supply an arbitrarily small
//! scratch buffer. Internally, `ciborium_ll::seg::Segment::pull` used it to
//! read chunks of a segmented CBOR byte-string/text-string. If the buffer
//! could never hold more bytes than the parser was already carrying over
//! between reads (e.g. up to 3 bytes of an incomplete UTF-8 sequence, or
//! simply because the buffer had zero length), `Segment::pull` read zero
//! bytes, never made progress, and returned `Ok(Some(""))` forever -- so
//! `deserialize_string`/`deserialize_byte_buf`'s
//! `while let Some(chunk) = segment.pull(self.scratch)?` loop never
//! terminated.
//!
//! Because a real regression here reproduces as a genuine infinite loop
//! (100% CPU, no I/O blocking -- not a deadlock or a slow computation),
//! every hang-reproduction assertion below runs the suspect call on a
//! background thread and bounds it with `recv_timeout`, so that even if the
//! fix regresses, this test suite fails fast instead of hanging forever.

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use ciborium::de::{from_reader_with_buffer, Error};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Runs `f` on a background thread. Returns `Some((result, elapsed))` if it
/// completes within `TIMEOUT`, or `None` if it appears to have hung.
///
/// If `f` never returns, its thread is intentionally leaked (there is no
/// safe way to kill a spinning thread from outside), but the test itself
/// still fails promptly via the timeout below rather than hanging `cargo
/// test`.
fn call_with_timeout<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<(T, Duration)> {
    let (tx, rx) = mpsc::channel();
    let start = Instant::now();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(TIMEOUT).ok().map(|v| (v, start.elapsed()))
}

// CBOR text(2) = "é" (0x62 = major-3/len-2 header, 0xC3 0xA9 = UTF-8 "é")
const HANG_ZERO_LEN_PAYLOAD: &[u8] = &[0x62, 0xC3, 0xA9];

// CBOR text(10) whose first 3 bytes (0xF0 0x90 0x80) are an incomplete
// 4-byte UTF-8 lead sequence, followed by 7 plain ASCII bytes. The `Text`
// parser can carry over at most 3 such bytes between chunks, so a buffer of
// 1, 2, or 3 bytes can never advance past them.
const HANG_UTF8_BOUNDARY_PAYLOAD: &[u8] = &[
    0x6A, 0xF0, 0x90, 0x80, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
];

#[test]
fn zero_length_scratch_buffer_does_not_hang() {
    let (result, elapsed) = call_with_timeout(|| {
        let mut scratch: [u8; 0] = [];
        from_reader_with_buffer::<String, _>(HANG_ZERO_LEN_PAYLOAD, &mut scratch)
    })
    .expect(
        "from_reader_with_buffer hung (>5s) on a zero-length scratch buffer -- CWE-835 regression",
    );

    assert!(
        elapsed < Duration::from_secs(1),
        "returned, but suspiciously slowly: {:?}",
        elapsed
    );

    match result {
        Err(_) => {}
        Ok(s) => panic!("expected an Err for a zero-length buffer, got Ok({:?})", s),
    }
}

#[test]
fn three_byte_scratch_buffer_at_utf8_boundary_does_not_hang() {
    let (result, elapsed) = call_with_timeout(|| {
        let mut scratch = [0u8; 3];
        from_reader_with_buffer::<String, _>(HANG_UTF8_BOUNDARY_PAYLOAD, &mut scratch)
    })
    .expect(
        "from_reader_with_buffer hung (>5s) on a 3-byte scratch buffer at a UTF-8 \
         boundary -- CWE-835 regression",
    );

    assert!(
        elapsed < Duration::from_secs(1),
        "returned, but suspiciously slowly: {:?}",
        elapsed
    );

    match result {
        Err(_) => {}
        Ok(s) => panic!("expected an Err for a too-small buffer, got Ok({:?})", s),
    }
}

/// Control case from the bug report: the identical boundary payload with a
/// 4-byte buffer (the documented minimum) must behave exactly as before the
/// fix -- fail immediately with `Error::Syntax(0)`, because the payload is
/// simply not valid UTF-8, not because of any buffer-size guard.
#[test]
fn four_byte_scratch_buffer_at_utf8_boundary_control_case() {
    let (result, elapsed) = call_with_timeout(|| {
        let mut scratch = [0u8; 4];
        from_reader_with_buffer::<String, _>(HANG_UTF8_BOUNDARY_PAYLOAD, &mut scratch)
    })
    .expect("unexpectedly did not return within 5s");

    assert!(
        elapsed < Duration::from_secs(1),
        "returned, but suspiciously slowly: {:?}",
        elapsed
    );

    match result {
        Err(Error::Syntax(0)) => {}
        other => panic!(
            "expected Err(Syntax(0)) unchanged from before the fix, got {:?}",
            other
        ),
    }
}

/// Buffers below the documented 4-byte minimum are rejected immediately at
/// the `from_reader_with_buffer` entry point with a clear error, rather than
/// only failing deep inside the segment reader.
#[test]
fn buffers_smaller_than_four_bytes_are_rejected_up_front() {
    for len in 0..4 {
        let mut scratch = vec![0u8; len];
        // Content is irrelevant: the buffer-length check happens before any
        // byte is read from `reader`.
        let result = from_reader_with_buffer::<String, _>(&[][..], &mut scratch);
        match result {
            Err(Error::Semantic(None, msg)) => {
                assert!(
                    msg.contains("4 byte"),
                    "expected the error message to mention the minimum size, got {:?}",
                    msg
                );
            }
            other => panic!(
                "expected an upfront Semantic error for buffer len {}, got {:?}",
                len, other
            ),
        }
    }
}

/// The whole point of `from_reader_with_buffer` is to let a small-but
/// *sufficient* buffer stream a much larger string in chunks. Confirm the
/// fix does not break that: every buffer size at or above the 4-byte
/// minimum must still decode a long, multi-byte string correctly, including
/// sizes that are guaranteed to split a multi-byte UTF-8 character across
/// chunk boundaries.
#[test]
fn small_but_sufficient_buffers_stream_long_multibyte_string_correctly() {
    // 'ボ' is a 3-byte UTF-8 character; repeating it means most buffer sizes
    // will split a character across a chunk boundary at some point.
    let expected: String = std::iter::repeat('ボ').take(2000).collect();
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&expected, &mut encoded).unwrap();

    for buf_len in [4usize, 5, 7, 8, 16, 64, 4096] {
        let mut scratch = vec![0u8; buf_len];
        let decoded: String = from_reader_with_buffer(&encoded[..], &mut scratch)
            .unwrap_or_else(|e| panic!("buffer len {} failed: {:?}", buf_len, e));
        assert_eq!(decoded, expected, "mismatch with buffer len {}", buf_len);
    }
}

/// Same as above, but for the byte-string path (`deserialize_byte_buf`),
/// which shares the same `Segment::pull` machinery via the `Bytes` parser.
/// Note: the `Bytes` parser itself never carries over state (`saved()` is
/// always 0), so in principle any `buf_len >= 1` could stream bytes safely.
/// The public entry point deliberately does not special-case this, though:
/// a single scratch buffer may be reused across a document containing both
/// strings and byte strings, so the uniform >= 4 floor is the conservative,
/// always-safe choice (see `buffers_smaller_than_four_bytes_are_rejected_up_front`).
#[test]
fn small_but_sufficient_buffers_stream_long_byte_string_correctly() {
    let expected: Vec<u8> = (0u32..5000).map(|x| (x % 256) as u8).collect();
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&serde_bytes::ByteBuf::from(expected.clone()), &mut encoded)
        .unwrap();

    for buf_len in [4usize, 8, 16, 64] {
        let mut scratch = vec![0u8; buf_len];
        let decoded: serde_bytes::ByteBuf = from_reader_with_buffer(&encoded[..], &mut scratch)
            .unwrap_or_else(|e| panic!("buffer len {} failed: {:?}", buf_len, e));
        assert_eq!(
            decoded.into_vec(),
            expected,
            "mismatch with buffer len {}",
            buf_len
        );
    }
}
