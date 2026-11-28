//! Fuzz target for `/proc/vmstat` parsing.
//!
//! Tests that `parse_vmstat` handles arbitrary input without panicking.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pt_core::collect::pressure::parse_vmstat;

fuzz_target!(|data: &str| {
    // The parser should never panic, only return None for malformed input
    let _ = parse_vmstat(data);
});
