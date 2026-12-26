//! Recover only literal streams. No filesystem, process or network access.
use super::{Provenance, VALUE_LIMIT, Value};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io::Read;

const LAYERS: u8 = 8;
const REVIEW_BYTES: usize = 64 * 1024;
const EXPANSION_RATIO: usize = 32;

#[derive(Default, Clone, Debug)]
pub(super) struct Budget {
    input: usize,
    output: usize,
}

fn inflate(input: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut decoder = flate2::bufread::GzDecoder::new(input);
    let mut output = Vec::new();
    // Read through the trailer so truncation or a failed CRC never yields a
    // trusted prefix. Concatenated members are deliberately unsupported.
    decoder
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut output)
        .ok()?;
    (decoder.into_inner().is_empty() && output.len() <= limit).then_some(output)
}

fn decompress_zstd(input: &[u8], limit: usize) -> Option<Vec<u8>> {
    // Require one standard frame, no skippable frames, trailing bytes or
    // external dictionary. Use fixed output capacity, ignoring advertised sizes.
    if !input.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        || zstd::zstd_safe::find_frame_compressed_size(input).ok()? != input.len()
    {
        return None;
    }
    zstd::bulk::decompress(input, limit).ok()
}

fn decode(operation: &str, input: &[u8], limit: usize) -> Option<Vec<u8>> {
    match operation {
        "base64_decode" | "hex_decode" => {
            let bytes: Vec<_> = input
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            // Reject malformed encodings instead of guessing which bytes a
            // specific implementation might skip.
            if operation == "base64_decode" {
                STANDARD.decode(bytes).ok()
            } else {
                hex::decode(bytes).ok()
            }
        }
        "gzip_decompress" => inflate(input, limit),
        "zstd_decompress" => decompress_zstd(input, limit),
        _ => None,
    }
}

impl Provenance {
    /// Only known bytes qualify. The caller records a symbolic transform even
    /// on failure so subsequent consumers retain the entire dependency chain.
    pub fn recover(&mut self, operation: &str, input: &Value) -> Result<Value, &'static str> {
        let Some(bytes) = input
            .binary
            .as_deref()
            .or_else(|| input.known().then_some(input.text.as_bytes()))
        else {
            return Err("Analysis incomplete: input bytes unavailable");
        };
        if input.origin.is_none() && bytes.is_empty() {
            return Err("Analysis incomplete: input bytes unavailable");
        }
        if input.truncated
            || input.recovery_depth >= LAYERS
            || bytes.len() > VALUE_LIMIT
            || self.recovery.input + bytes.len() > REVIEW_BYTES
            || self.recovery.output >= REVIEW_BYTES
        {
            return Err("Analysis incomplete: recovery budget exceeded");
        }
        self.recovery.input += bytes.len();
        let expansion_limit = input
            .expansion_limit
            .unwrap_or(VALUE_LIMIT)
            .min(bytes.len() * EXPANSION_RATIO);
        let limit = expansion_limit.min(REVIEW_BYTES - self.recovery.output);
        let Some(decoded) = decode(operation, bytes, limit) else {
            // Failed decompression may have produced up to the full allowance.
            self.recovery.output += limit;
            return Err("Analysis incomplete: invalid stream or expansion limit exceeded");
        };
        self.recovery.output += decoded.len();
        if decoded.len() > limit {
            return Err("Analysis incomplete: recovery budget exceeded");
        }
        let mut output = match std::str::from_utf8(&decoded) {
            Ok(text) if !text.contains('\0') => Value::literal(text),
            _ => Value {
                binary: Some(decoded.into()),
                ..Value::unknown("binary output")
            },
        };
        output.recovery_depth = input.recovery_depth + 1;
        output.expansion_limit = Some(expansion_limit);
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_layers_stop_even_when_every_stage_is_valid() {
        let mut data = b"ok".to_vec();
        for _ in 0..=LAYERS {
            data = STANDARD.encode(data).into_bytes();
        }
        let mut value = Value::literal(String::from_utf8(data).unwrap());
        let mut graph = Provenance::default();
        for _ in 0..LAYERS {
            value = graph.recover("base64_decode", &value).unwrap();
        }
        assert_eq!(value.text, "b2s=");
        assert!(graph.recover("base64_decode", &value).is_err());
    }

    #[test]
    fn independent_streams_share_input_and_output_budgets() {
        let mut graph = Provenance::default();
        let value = Value::literal("61".repeat(VALUE_LIMIT / 2));
        for _ in 0..REVIEW_BYTES / VALUE_LIMIT {
            assert!(graph.recover("hex_decode", &value).is_ok());
        }
        assert!(graph.recover("hex_decode", &value).is_err());

        let mut graph = Provenance::default();
        let input = (0..VALUE_LIMIT).map(|i| i as u8).collect::<Vec<_>>();
        let value = Value {
            binary: Some(zstd::bulk::compress(&input, 1).unwrap().into()),
            ..Value::unknown("binary output")
        };
        for _ in 0..REVIEW_BYTES / VALUE_LIMIT {
            assert!(graph.recover("zstd_decompress", &value).is_ok());
        }
        assert!(graph.recover("zstd_decompress", &value).is_err());
    }

    #[test]
    fn strict_frames_reject_trailing_data() {
        let frame = zstd::bulk::compress(b"test", 1).unwrap();
        let pair = [frame.as_slice(), frame.as_slice()].concat();
        assert!(decompress_zstd(&pair, VALUE_LIMIT).is_none());
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, b"test").unwrap();
        let mut gzip = encoder.finish().unwrap();
        gzip.push(1);
        assert!(inflate(&gzip, VALUE_LIMIT).is_none());
    }
}
