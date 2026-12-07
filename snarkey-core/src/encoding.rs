//! Bytes to field elements and back.
//!
//! ```text
//! encode(b) = [len(b), chunk_0, ..., chunk_{k-1}],   k = ceil(len(b) / 31)
//! ```
//!
//! Element 0 is the byte length. Each chunk holds 31 bytes, little-endian, so it is
//! below `2^248 < p` and never reduced; the last chunk is zero-padded. Decoding accepts
//! only this exact form (canonical length element, the right number of elements, every
//! chunk below `2^248`, zero padding), so every byte string has exactly one encoding.
//!
//! The circuit does not range-check message elements: it encrypts whatever field
//! elements it is given. A prover can therefore produce a valid ciphertext of elements
//! that do not decode, and `decode_bytes` will reject them after decryption. If an outer
//! statement relies on the byte structure itself, it must range-check the chunks.

use std::fmt;

use group::ff::PrimeField;
use halo2_proofs::pasta::Fp;

/// Bytes per chunk element.
pub const BYTES_PER_ELEMENT: usize = 31;

/// Number of field elements that encode `byte_len` bytes.
pub const fn encoded_len(byte_len: usize) -> usize {
    1 + byte_len.div_ceil(BYTES_PER_ELEMENT)
}

/// Why a sequence of field elements is not a valid encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// No length element.
    Empty,
    /// The length element is not below `2^64`, or does not fit in `usize` on this
    /// platform.
    LengthTooLarge,
    /// The number of chunk elements does not match the length element.
    WrongElementCount { expected: usize, got: usize },
    /// Chunk `index` (from 1) is not below `2^248`.
    ChunkTooLarge { index: usize },
    /// Chunk `index` (from 1) has non-zero bytes past the end of the data.
    NonZeroPadding { index: usize },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "no length element"),
            Self::LengthTooLarge => write!(f, "the length element is too large"),
            Self::WrongElementCount { expected, got } => {
                write!(f, "expected {expected} elements for this length, got {got}")
            }
            Self::ChunkTooLarge { index } => write!(f, "element {index} is not below 2^248"),
            Self::NonZeroPadding { index } => write!(f, "element {index} has non-zero padding"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Encodes bytes as `[length, chunks...]`.
pub fn encode_bytes(bytes: &[u8]) -> Vec<Fp> {
    let mut elements = Vec::with_capacity(encoded_len(bytes.len()));
    elements.push(Fp::from(bytes.len() as u64));
    for chunk in bytes.chunks(BYTES_PER_ELEMENT) {
        let mut repr = [0u8; 32];
        repr[..chunk.len()].copy_from_slice(chunk);
        elements.push(Fp::from_repr(repr).expect("below 2^248, so canonical"));
    }
    elements
}

/// Decodes `[length, chunks...]`, accepting only the canonical form.
pub fn decode_bytes(elements: &[Fp]) -> Result<Vec<u8>, DecodeError> {
    let (length, chunks) = elements.split_first().ok_or(DecodeError::Empty)?;
    let length_repr = length.to_repr();
    if length_repr[8..].iter().any(|b| *b != 0) {
        return Err(DecodeError::LengthTooLarge);
    }
    let length = u64::from_le_bytes(length_repr[..8].try_into().unwrap());
    // The element count check below bounds the allocation by the input size, so a huge
    // length with few chunks is rejected before anything is allocated.
    let expected = usize::try_from(length)
        .map(encoded_len)
        .map_err(|_| DecodeError::LengthTooLarge)?;
    if elements.len() != expected {
        return Err(DecodeError::WrongElementCount {
            expected,
            got: elements.len(),
        });
    }
    let length = length as usize;
    let mut bytes = Vec::with_capacity(length);
    for (i, chunk) in chunks.iter().enumerate() {
        let index = i + 1;
        let repr = chunk.to_repr();
        if repr[BYTES_PER_ELEMENT] != 0 {
            return Err(DecodeError::ChunkTooLarge { index });
        }
        let take = (length - bytes.len()).min(BYTES_PER_ELEMENT);
        if repr[take..BYTES_PER_ELEMENT].iter().any(|b| *b != 0) {
            return Err(DecodeError::NonZeroPadding { index });
        }
        bytes.extend_from_slice(&repr[..take]);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::arithmetic::Field;

    #[test]
    fn round_trips_every_length_up_to_four_chunks() {
        for len in 0..=4 * BYTES_PER_ELEMENT + 1 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let encoded = encode_bytes(&bytes);
            assert_eq!(encoded.len(), encoded_len(len), "len {len}");
            assert_eq!(decode_bytes(&encoded), Ok(bytes), "len {len}");
        }
    }

    #[test]
    fn known_answer() {
        // "hi" = 0x68 0x69, little-endian in one chunk.
        assert_eq!(encode_bytes(b"hi"), vec![Fp::from(2), Fp::from(0x6968)]);
        assert_eq!(encode_bytes(b""), vec![Fp::zero()]);
        // 31 bytes of 0xff fill a chunk exactly: 2^248 - 1.
        let full = encode_bytes(&[0xff; 31]);
        assert_eq!(full[1] + Fp::one(), Fp::from(2).pow([248, 0, 0, 0]));
    }

    #[test]
    fn rejects_every_non_canonical_form() {
        let good = encode_bytes(b"hello, world");
        assert_eq!(decode_bytes(&[]), Err(DecodeError::Empty));

        let mut big_length = good.clone();
        big_length[0] = Fp::from_u128(1u128 << 64);
        assert_eq!(decode_bytes(&big_length), Err(DecodeError::LengthTooLarge));

        let mut extra = good.clone();
        extra.push(Fp::zero());
        assert_eq!(decode_bytes(&extra), Err(DecodeError::WrongElementCount { expected: 2, got: 3 }));
        assert_eq!(
            decode_bytes(&good[..1]),
            Err(DecodeError::WrongElementCount { expected: 2, got: 1 })
        );

        let mut padding = good.clone();
        padding[1] += Fp::from(2).pow([8 * 20, 0, 0, 0]); // byte 20, past the 12 data bytes
        assert_eq!(decode_bytes(&padding), Err(DecodeError::NonZeroPadding { index: 1 }));

        let mut too_large = good.clone();
        too_large[1] += Fp::from(2).pow([248, 0, 0, 0]);
        assert_eq!(decode_bytes(&too_large), Err(DecodeError::ChunkTooLarge { index: 1 }));

        // A full chunk followed by a short one: padding is checked in the last only.
        let two = encode_bytes(&[7u8; 40]);
        let mut bad_tail = two.clone();
        bad_tail[2] += Fp::from(2).pow([8 * 9, 0, 0, 0]);
        assert_eq!(decode_bytes(&bad_tail), Err(DecodeError::NonZeroPadding { index: 2 }));
        assert_eq!(decode_bytes(&two), Ok(vec![7u8; 40]));
    }
}
