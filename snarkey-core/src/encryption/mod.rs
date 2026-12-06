//! Native (off-circuit) reference implementation of the scheme the gadget constrains.
//!
//! ```text
//! seed  = H(key, nonce)
//! pad_i = H(seed, i)          for i = 0..n
//! c_i   = m_i + pad_i
//! ```
//!
//! `H` is Poseidon `P128Pow5T3` with `ConstantLength<2>`, identical to the circuit.

use halo2_gadgets::poseidon::primitives::{ConstantLength, Hash, P128Pow5T3};
use halo2_proofs::pasta::Fp;

/// `H(a, b)`: Poseidon `P128Pow5T3`, `ConstantLength<2>`.
pub fn hash2(a: Fp, b: Fp) -> Fp {
    Hash::<Fp, P128Pow5T3, ConstantLength<2>, 3, 2>::init().hash([a, b])
}

/// The pads `H(H(key, nonce), i)` for `i = 0..n`.
pub fn keystream(key: Fp, nonce: Fp, n: usize) -> Vec<Fp> {
    let seed = hash2(key, nonce);
    (0..n).map(|i| hash2(seed, Fp::from(i as u64))).collect()
}

/// Encrypts `message` under `key` with the given `nonce`.
///
/// The nonce must never repeat under the same key: two messages encrypted with the same
/// `(key, nonce)` leak `m - m'`.
pub fn encrypt_with_nonce(key: Fp, nonce: Fp, message: &[Fp]) -> Vec<Fp> {
    keystream(key, nonce, message.len())
        .into_iter()
        .zip(message)
        .map(|(pad, m)| *m + pad)
        .collect()
}

/// Decrypts `ciphertext` under `key` and `nonce`.
pub fn decrypt(key: Fp, nonce: Fp, ciphertext: &[Fp]) -> Vec<Fp> {
    keystream(key, nonce, ciphertext.len())
        .into_iter()
        .zip(ciphertext)
        .map(|(pad, c)| *c - pad)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::arithmetic::Field;
    use rand::rngs::OsRng;

    #[test]
    fn round_trip() {
        let key = Fp::random(OsRng);
        let nonce = Fp::random(OsRng);
        let message: Vec<Fp> = (0..5).map(|_| Fp::random(OsRng)).collect();
        let ct = encrypt_with_nonce(key, nonce, &message);
        assert_ne!(ct, message);
        assert_eq!(decrypt(key, nonce, &ct), message);
    }

    #[test]
    fn single_element_is_the_vector_scheme() {
        let key = Fp::random(OsRng);
        let nonce = Fp::random(OsRng);
        let m = [Fp::random(OsRng), Fp::random(OsRng)];
        assert_eq!(
            encrypt_with_nonce(key, nonce, &m[..1])[0],
            encrypt_with_nonce(key, nonce, &m)[0]
        );
    }

    #[test]
    fn wrong_key_or_nonce_does_not_decrypt() {
        let key = Fp::random(OsRng);
        let nonce = Fp::random(OsRng);
        let message = [Fp::from(42)];
        let ct = encrypt_with_nonce(key, nonce, &message);
        assert_ne!(decrypt(key + Fp::one(), nonce, &ct), message);
        assert_ne!(decrypt(key, nonce + Fp::one(), &ct), message);
    }
}
