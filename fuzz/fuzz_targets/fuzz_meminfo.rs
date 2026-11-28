//! Fuzz target for `/proc/meminfo` parsing.
//!
//! Tests that `parse_meminfo` handles arbitrary input without panicking.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pt_core::collect::pressure::parse_meminfo;

fuzz_target!(|data: &str| {
    // The parser should never panic, only return None for malformed input
    let _ = parse_meminfo(data);
});
