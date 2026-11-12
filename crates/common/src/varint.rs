//! QUIC variable-length integers (RFC 9000 §16), used by both HTTP
//! Datagrams and capsules.
//!
//! The top two bits of the first byte give the length (1, 2, 4 or 8 bytes);
//! the remaining bits hold the value big-endian.

use crate::error::ProtocolError;

pub const MAX_VARINT: u64 = (1 << 62) - 1;

/// Appends `value` in its shortest encoding. Values above [`MAX_VARINT`]
/// cannot be represented and are a caller bug, so they are clamped in
/// debug builds only through the assert; production callers only encode
/// small protocol constants.
// Each branch has already established that `value` fits the narrower type.
#[allow(clippy::cast_possible_truncation)]
pub fn encode(value: u64, out: &mut Vec<u8>) {
    debug_assert!(
        value <= MAX_VARINT,
        "value {value} exceeds the QUIC varint range"
    );
    if value < 1 << 6 {
        out.push(value as u8);
    } else if value < 1 << 14 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

/// Decodes one varint from the front of `input`, returning the value and
/// the number of bytes it occupied.
pub fn decode(input: &[u8]) -> Result<(u64, usize), ProtocolError> {
    let first = *input.first().ok_or(ProtocolError::TruncatedCapsule)?;
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return Err(ProtocolError::TruncatedCapsule);
    }

    let mut value = u64::from(first & 0x3f);
    for byte in &input[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_rfc_examples() {
        for (value, encoded) in [
            (37u64, vec![0x25u8]),
            (15293, vec![0x7b, 0xbd]),
            (494_878_333, vec![0x9d, 0x7f, 0x3e, 0x7d]),
            (
                151_288_809_941_952_652,
                vec![0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            ),
        ] {
            let mut out = Vec::new();
            encode(value, &mut out);
            assert_eq!(out, encoded, "encoding {value}");
            assert_eq!(
                decode(&encoded),
                Ok((value, encoded.len())),
                "decoding {value}"
            );
        }
    }

    #[test]
    fn decode_reports_truncation() {
        assert_eq!(decode(&[]), Err(ProtocolError::TruncatedCapsule));
        assert_eq!(decode(&[0x7b]), Err(ProtocolError::TruncatedCapsule));
        assert_eq!(decode(&[0xc2, 0x19]), Err(ProtocolError::TruncatedCapsule));
    }

    #[test]
    fn decode_leaves_trailing_bytes_alone() {
        assert_eq!(decode(&[0x25, 0xff, 0xff]), Ok((37, 1)));
    }
}
