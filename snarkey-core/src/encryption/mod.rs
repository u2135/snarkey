//! Native (off-circuit) reference implementation of the scheme the circuit constrains.
//!
//! Symmetric layer (the gadget):
//!
//! ```text
//! seed  = H(key, nonce)
//! pad_i = H(seed, i)          for i = 0..n
//! c_i   = m_i + pad_i
//! ```
//!
//! Key agreement with the revoker (Pallas, `G` = generator, revoker key `PK = [sk] G`):
//!
//! ```text
//! r   <- uniform nonzero base field element, read as an integer (< p < q)
//! R   = [r] G                 (published)
//! key = H(KDF_TAG, x([r] PK)) (the revoker computes x([sk] R), the same value)
//! ```
//!
//! `H` is Poseidon `P128Pow5T3` with `ConstantLength<2>`, identical to the circuit.

use group::{ff::PrimeField, prime::PrimeCurveAffine, Curve, Group};
use halo2_gadgets::poseidon::primitives::{ConstantLength, Hash, P128Pow5T3};
use halo2_proofs::{
    arithmetic::{Coordinates, CurveAffine, Field},
    pasta::{pallas, Fp},
};
use rand::{CryptoRng, RngCore};

/// `H(a, b)`: Poseidon `P128Pow5T3`, `ConstantLength<2>`.
pub fn hash2(a: Fp, b: Fp) -> Fp {
    Hash::<Fp, P128Pow5T3, ConstantLength<2>, 3, 2>::init().hash([a, b])
}

/// The pads `H(H(key, nonce), i)` for `i = 0..n`.
pub fn keystream(key: Fp, nonce: Fp, n: usize) -> Vec<Fp> {
    let seed = hash2(key, nonce);
    (0..n).map(|i| hash2(seed, Fp::from(i as u64))).collect()
}

/// Samples a nonce uniformly from the field.
///
/// With uniform nonces, the chance that any two of `q` encryptions under one key share
/// a nonce is about `q^2 / 2^255`.
pub fn random_nonce(rng: impl RngCore + CryptoRng) -> Fp {
    Fp::random(rng)
}

/// Encrypts `message` under `key` with a fresh uniform nonce; returns `(nonce, ciphertext)`.
pub fn encrypt(key: Fp, message: &[Fp], rng: impl RngCore + CryptoRng) -> (Fp, Vec<Fp>) {
    let nonce = random_nonce(rng);
    (nonce, encrypt_with_nonce(key, nonce, message))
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

/// Domain tag for the key derivation `key = H(KDF_TAG, x(S))`.
pub fn kdf_tag() -> Fp {
    Fp::from_u128(u128::from_be_bytes(*b"snarkey/kdf/v1\0\0"))
}

/// Affine coordinates, with the identity mapped to `(0, 0)` as in the ECC chip.
pub fn coordinates_or_zero(point: pallas::Affine) -> (Fp, Fp) {
    Option::<Coordinates<pallas::Affine>>::from(point.coordinates())
        .map_or((Fp::zero(), Fp::zero()), |c| (*c.x(), *c.y()))
}

/// The x-coordinate of a point, with the identity mapped to 0.
pub fn x_or_zero(point: pallas::Affine) -> Fp {
    coordinates_or_zero(point).0
}

/// The symmetric key derived from a Diffie-Hellman shared point.
pub fn derive_key(shared: pallas::Affine) -> Fp {
    hash2(kdf_tag(), x_or_zero(shared))
}

/// The revoker's long-term secret key. `Debug` does not print it.
#[derive(Clone, PartialEq, Eq)]
pub struct RevokerSecretKey(pallas::Scalar);

impl std::fmt::Debug for RevokerSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RevokerSecretKey(..)")
    }
}

impl RevokerSecretKey {
    /// Samples a nonzero secret key.
    pub fn random(mut rng: impl RngCore + CryptoRng) -> Self {
        loop {
            let sk = pallas::Scalar::random(&mut rng);
            if !bool::from(sk.is_zero()) {
                return Self(sk);
            }
        }
    }

    /// Parses a canonical little-endian encoding; rejects zero.
    pub fn from_bytes(bytes: [u8; 32]) -> Option<Self> {
        Option::<pallas::Scalar>::from(pallas::Scalar::from_repr(bytes))
            .filter(|sk| !bool::from(sk.is_zero()))
            .map(Self)
    }

    /// Little-endian encoding.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_repr()
    }

    /// `PK = [sk] G`.
    pub fn public_key(&self) -> pallas::Affine {
        (pallas::Point::generator() * self.0).to_affine()
    }
}

/// A ciphertext addressed to a revoker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    /// `R = [r] G`.
    pub ephemeral: pallas::Affine,
    /// Uniform nonce.
    pub nonce: Fp,
    /// `c_i = m_i + H(H(key, nonce), i)`.
    pub body: Vec<Fp>,
}

/// Reads a base field element as a scalar. Always succeeds, since `p < q` on Pallas.
fn base_as_scalar(r: Fp) -> pallas::Scalar {
    Option::from(pallas::Scalar::from_repr(r.to_repr())).expect("p < q, so every base element is a scalar")
}

/// Encrypts `message` to the revoker's public key.
///
/// Returns the ciphertext and the ephemeral secret `r`, which is the prover's witness.
/// Returns `None` if `pk` is the identity.
pub fn encrypt_to(
    pk: pallas::Affine,
    message: &[Fp],
    mut rng: impl RngCore + CryptoRng,
) -> Option<(Ciphertext, Fp)> {
    if bool::from(pk.is_identity()) {
        return None;
    }
    let r = loop {
        let r = Fp::random(&mut rng);
        if !bool::from(r.is_zero()) {
            break r;
        }
    };
    Some((encrypt_to_with(pk, r, random_nonce(&mut rng), message), r))
}

/// Encrypts with a given ephemeral secret `r` and nonce. Deterministic; for tests and
/// for provers that derive `r` themselves. `r` must be fresh and secret.
pub fn encrypt_to_with(pk: pallas::Affine, r: Fp, nonce: Fp, message: &[Fp]) -> Ciphertext {
    let r_scalar = base_as_scalar(r);
    let ephemeral = (pallas::Point::generator() * r_scalar).to_affine();
    let key = derive_key((pallas::Point::from(pk) * r_scalar).to_affine());
    Ciphertext {
        ephemeral,
        nonce,
        body: encrypt_with_nonce(key, nonce, message),
    }
}

/// Decrypts a ciphertext with the revoker's secret key.
///
/// This does not check a proof. Verify the proof for `(pk, ciphertext)` first.
pub fn decrypt_as(sk: &RevokerSecretKey, ciphertext: &Ciphertext) -> Vec<Fp> {
    let key = derive_key((pallas::Point::from(ciphertext.ephemeral) * sk.0).to_affine());
    decrypt(key, ciphertext.nonce, &ciphertext.body)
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
    use rand::rngs::OsRng;

    #[test]
    fn encryptions_of_the_same_message_differ() {
        let key = Fp::random(OsRng);
        let message = [Fp::from(7), Fp::from(8)];
        let (n1, c1) = encrypt(key, &message, OsRng);
        let (n2, c2) = encrypt(key, &message, OsRng);
        assert_ne!(n1, n2);
        assert_ne!(c1, c2);
        assert_eq!(decrypt(key, n1, &c1), message);
        assert_eq!(decrypt(key, n2, &c2), message);
    }

    #[test]
    fn revoker_round_trip() {
        let sk = RevokerSecretKey::random(OsRng);
        let message: Vec<Fp> = (0..3).map(|_| Fp::random(OsRng)).collect();
        let (ct, _r) = encrypt_to(sk.public_key(), &message, OsRng).unwrap();
        assert_eq!(decrypt_as(&sk, &ct), message);
        let other = RevokerSecretKey::random(OsRng);
        assert_ne!(decrypt_as(&other, &ct), message);
        assert_eq!(RevokerSecretKey::from_bytes(sk.to_bytes()), Some(sk));
    }

    #[test]
    fn identity_public_key_is_rejected() {
        assert!(encrypt_to(pallas::Affine::identity(), &[Fp::one()], OsRng).is_none());
        assert!(RevokerSecretKey::from_bytes([0; 32]).is_none());
    }

    #[test]
    fn kdf_tag_is_stable() {
        assert_eq!(kdf_tag(), Fp::from_u128(0x736e_6172_6b65_792f_6b64_662f_7631_0000));
    }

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
