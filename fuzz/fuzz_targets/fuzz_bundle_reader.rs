//! Fuzz target for .ptb bundle reading.
//!
//! Tests that opening a bundle and verifying every listed file handle
//! arbitrary input without panicking. This is important for security as
//! bundles may come from untrusted sources.
//!
//! Seeds in corpus/bundle_reader/ are synthetic bundles with valid manifests
//! (one with provenance metadata), so mutations reach manifest validation
//! and the per-file read and checksum paths instead of failing at the ZIP
//! header.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pt_bundle::BundleReader;

fuzz_target!(|data: &[u8]| {
    // Opening and verification may fail, but never panic.
    if let Ok(mut reader) = BundleReader::from_bytes(data.to_vec()) {
        let _ = reader.verify_all();
    }
});
