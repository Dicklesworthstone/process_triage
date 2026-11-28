//! Fuzz target for Pressure Stall Information (`/proc/pressure/*`) parsing.
//!
//! `parse_psi` must never panic, and a reading it accepts must hold only
//! measured percentages: a malformed line makes the source unavailable rather
//! than reporting an invented or out-of-range average.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pt_core::collect::pressure::parse_psi;

fuzz_target!(|data: &str| {
    if let Some(resource) = parse_psi(data) {
        assert!(resource.some.is_some() || resource.full.is_some());
        for line in [resource.some, resource.full].into_iter().flatten() {
            assert!(line.is_valid(), "accepted an invalid PSI average: {line:?}");
        }
    }
});
