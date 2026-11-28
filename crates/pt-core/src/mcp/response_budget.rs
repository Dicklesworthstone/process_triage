//! Size of JSON text after the MCP transport escapes it inside ToolContent.

use serde_json::Value;
use sha2::{Digest, Sha256};

pub(super) const DEFAULT_BYTES: usize = 64 * 1024;
pub(super) const MIN_BYTES: usize = 4096;

pub(super) fn byte_budget(params: &Value, max: usize) -> Result<usize, String> {
    match params.get("max_response_bytes") {
        None => Ok(DEFAULT_BYTES),
        Some(value) => value
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (MIN_BYTES..=max).contains(n))
            .ok_or_else(|| {
                format!("max_response_bytes must be an integer between {MIN_BYTES} and {max}")
            }),
    }
}

pub(super) fn full_commands(params: &Value) -> Result<bool, String> {
    params.get("full_cmd").map_or(Ok(false), |v| {
        v.as_bool()
            .ok_or_else(|| "full_cmd must be a boolean".into())
    })
}

/// Fingerprint the full display command before shortening it. Process birth
/// identity is supplied separately by the kernel.
pub(super) fn command_preview(cmd: &str, full: bool) -> (&str, bool, Option<String>) {
    const PREVIEW: usize = 256;
    if full || cmd.len() <= PREVIEW {
        return (cmd, false, None);
    }
    let mut end = PREVIEW;
    while !cmd.is_char_boundary(end) {
        end -= 1;
    }
    (
        &cmd[..end],
        true,
        Some(hex::encode(Sha256::digest(cmd.as_bytes()))),
    )
}

pub(super) fn escaped_len(text: &str) -> usize {
    text.len()
        + text
            .bytes()
            .map(|b| match b {
                b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 8 | 12 => 1,
                0..=31 => 5,
                _ => 0,
            })
            .sum::<usize>()
}

pub(super) fn result_size(text: &str) -> usize {
    // Reserve success-result framing. Client-supplied request IDs are echoed
    // by the transport and can independently have arbitrary length.
    128 + escaped_len(text)
}
