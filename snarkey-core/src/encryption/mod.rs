//! Native (off-circuit) reference implementation of the scheme the circuit constrains.
//!
//! Symmetric layer (the gadget): a Poseidon duplex sponge with an authentication tag,
//! modelled on the Poseidon paper's encryption mode and Dusk's PoseidonCipher but not
//! interoperable with them (one key element, capacity `2^128 + n` instead of a fixed
//! constant with padding, tag from `state[0]`). `P` is the
//! `P128Pow5T3` permutation; the state is `[rate_0, rate_1, capacity]`.
//!
//! ```text
//! state = P([key, nonce, 2^128 + n])
//! for each block of up to two elements, j = 0, 1:
//!     c = m + state[j];  state[j] = c
//!   state = P(state)
//! tag = state[0]
//! ```
//!
//! The capacity element `2^128 + n` separates this domain from the `ConstantLength`
//! hashes (whose capacity element is `L * 2^64 < 2^128`) and binds the length.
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

use group::{ff::PrimeField, Curve, CurveAffine as _, Group};
use halo2_gadgets::poseidon::primitives::{ConstantLength, Hash, P128Pow5T3, Spec};
use halo2_proofs::{
    arithmetic::{Coordinates, CurveAffine, Field},
    pasta::{pallas, Fp},
};
use rand::CryptoRng;

/// Poseidon width (`P128Pow5T3`).
pub const WIDTH: usize = 3;
/// Poseidon rate.
pub const RATE: usize = 2;

/// `H(a, b)`: Poseidon `P128Pow5T3`, `ConstantLength<2>`.
pub fn hash2(a: Fp, b: Fp) -> Fp {
    Hash::<Fp, P128Pow5T3, ConstantLength<2>, WIDTH, RATE>::init().hash([a, b])
}

/// The `P128Pow5T3` permutation (state `[rate_0, rate_1, capacity]`), as in the circuit.
/// Checked against the Poseidon reference test vectors.
pub fn permute(mut state: [Fp; WIDTH]) -> [Fp; WIDTH] {
    type Constants = (Vec<[Fp; WIDTH]>, [[Fp; WIDTH]; WIDTH]);
    static CONSTANTS: std::sync::OnceLock<Constants> = std::sync::OnceLock::new();
    let (round_constants, mds) = CONSTANTS.get_or_init(|| {
        let (round_constants, mds, _) = P128Pow5T3::constants();
        (round_constants, mds)
    });
    let half_full = <P128Pow5T3 as Spec<Fp, WIDTH, RATE>>::full_rounds() / 2;
    let partial = <P128Pow5T3 as Spec<Fp, WIDTH, RATE>>::partial_rounds();
    for (round, rc) in round_constants.iter().enumerate() {
        for (word, c) in state.iter_mut().zip(rc) {
            *word += c;
        }
        let full = round < half_full || round >= half_full + partial;
        for word in state.iter_mut().take(if full { WIDTH } else { 1 }) {
            *word = <P128Pow5T3 as Spec<Fp, WIDTH, RATE>>::sbox(*word);
        }
        let mut next = [Fp::zero(); WIDTH];
        for (i, row) in mds.iter().enumerate() {
            next[i] = row.iter().zip(&state).map(|(m, x)| *m * x).sum();
        }
        state = next;
    }
    state
}

/// The capacity element of the encryption sponge for an `n`-element message:
/// `2^128 + n`.
pub fn encryption_capacity(n: usize) -> Fp {
    let two_64 = Fp::from_u128(1u128 << 64);
    two_64 * two_64 + Fp::from(n as u64)
}

/// Runs the duplex sponge. `direction` maps `(input, keystream)` to `(output, absorbed)`:
/// for encryption the input is `m`, the output and the absorbed value are `c = m + s`;
/// for decryption the input is `c`, the output is `m = c - s` and `c` is absorbed.
fn duplex(key: Fp, nonce: Fp, input: &[Fp], direction: impl Fn(Fp, Fp) -> (Fp, Fp)) -> (Vec<Fp>, Fp) {
    let mut state = permute([key, nonce, encryption_capacity(input.len())]);
    let mut output = Vec::with_capacity(input.len());
    for block in input.chunks(RATE) {
        for (j, x) in block.iter().enumerate() {
            let (out, absorbed) = direction(*x, state[j]);
            output.push(out);
            state[j] = absorbed;
        }
        state = permute(state);
    }
    (output, state[0])
}

/// Samples a nonce uniformly from the field.
///
/// With uniform nonces, the chance that any two of `q` encryptions under one key share
/// a nonce is about `q^2 / 2^255`.
pub fn random_nonce(mut rng: impl CryptoRng) -> Fp {
    Fp::random(&mut rng)
}

/// Encrypts `message` under `key` with a fresh uniform nonce; returns
/// `(nonce, ciphertext, tag)`.
pub fn encrypt(key: Fp, message: &[Fp], rng: impl CryptoRng) -> (Fp, Vec<Fp>, Fp) {
    let nonce = random_nonce(rng);
    let (ciphertext, tag) = encrypt_with_nonce(key, nonce, message);
    (nonce, ciphertext, tag)
}

/// Encrypts `message` under `key` with the given `nonce`; returns `(ciphertext, tag)`.
///
/// The nonce must never repeat under the same key. Two messages of the same length
/// encrypted with the same `(key, nonce)` reveal whether their leading blocks are equal
/// and the differences within the first block where they differ (later blocks stay
/// hidden); equal tags reveal equal messages. Different lengths start from different
/// states and reveal nothing.
pub fn encrypt_with_nonce(key: Fp, nonce: Fp, message: &[Fp]) -> (Vec<Fp>, Fp) {
    duplex(key, nonce, message, |m, s| (m + s, m + s))
}

/// Decrypts and checks the tag; `None` if the tag does not match (wrong key, nonce,
/// length, or a modified ciphertext or tag).
pub fn decrypt(key: Fp, nonce: Fp, ciphertext: &[Fp], tag: Fp) -> Option<Vec<Fp>> {
    let (message, expected) = duplex(key, nonce, ciphertext, |c, s| (c - s, c));
    // Comparison of public values; the tag is not secret once published.
    (expected == tag).then_some(message)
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
    pub fn random(mut rng: impl CryptoRng) -> Self {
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
    /// The duplex-sponge ciphertext.
    pub body: Vec<Fp>,
    /// Authentication tag.
    pub tag: Fp,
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
    mut rng: impl CryptoRng,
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
    let (body, tag) = encrypt_with_nonce(key, nonce, message);
    Ciphertext {
        ephemeral,
        nonce,
        body,
        tag,
    }
}

/// Decrypts a ciphertext with the revoker's secret key; `None` if the tag does not
/// match.
///
/// The key depends only on `x(R)`, so `(-R, nonce, c, tag)` decrypts to the same message
/// (the usual ECIES malleability, harmless here); a proof binds `y(R)` as well. The tag
/// authenticates the ciphertext, not the sender: anyone can encrypt to `PK`.
///
/// The tag makes a modified ciphertext fail here even without a proof. It does not show
/// what was encrypted relates to anything; for that, verify the proof for
/// `(pk, ciphertext)`.
pub fn decrypt_as(sk: &RevokerSecretKey, ciphertext: &Ciphertext) -> Option<Vec<Fp>> {
    let key = derive_key((pallas::Point::from(ciphertext.ephemeral) * sk.0).to_affine());
    decrypt(key, ciphertext.nonce, &ciphertext.body, ciphertext.tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os_rng;

    #[test]
    fn permute_matches_the_hash() {
        // H(a, b) = P([a, b, 2 * 2^64])[0] for ConstantLength<2> at rate 2.
        let (a, b) = (Fp::random(&mut os_rng()), Fp::random(&mut os_rng()));
        let cap = Fp::from_u128(2u128 << 64);
        assert_eq!(permute([a, b, cap])[0], hash2(a, b));
    }

    #[test]
    fn capacity_is_two_to_the_128_plus_n() {
        let two_64 = Fp::from_u128(1u128 << 64);
        assert_eq!(encryption_capacity(0), two_64 * two_64);
        assert_eq!(encryption_capacity(5), two_64 * two_64 + Fp::from(5));
    }

    #[test]
    fn encryptions_of_the_same_message_differ() {
        let key = Fp::random(&mut os_rng());
        let message = [Fp::from(7), Fp::from(8)];
        let (n1, c1, t1) = encrypt(key, &message, os_rng());
        let (n2, c2, t2) = encrypt(key, &message, os_rng());
        assert_ne!(n1, n2);
        assert_ne!(c1, c2);
        assert_eq!(decrypt(key, n1, &c1, t1).unwrap(), message);
        assert_eq!(decrypt(key, n2, &c2, t2).unwrap(), message);
    }

    #[test]
    fn revoker_round_trip() {
        let sk = RevokerSecretKey::random(os_rng());
        let message: Vec<Fp> = (0..3).map(|_| Fp::random(&mut os_rng())).collect();
        let (ct, _r) = encrypt_to(sk.public_key(), &message, os_rng()).unwrap();
        assert_eq!(decrypt_as(&sk, &ct), Some(message));
        let other = RevokerSecretKey::random(os_rng());
        assert_eq!(decrypt_as(&other, &ct), None);
        assert_eq!(RevokerSecretKey::from_bytes(sk.to_bytes()), Some(sk));
    }

    #[test]
    fn identity_public_key_is_rejected() {
        assert!(encrypt_to(pallas::Affine::identity(), &[Fp::one()], os_rng()).is_none());
        assert!(RevokerSecretKey::from_bytes([0; 32]).is_none());
    }

    #[test]
    fn kdf_tag_is_stable() {
        assert_eq!(kdf_tag(), Fp::from_u128(0x736e_6172_6b65_792f_6b64_662f_7631_0000));
    }

    #[test]
    fn round_trip_for_every_length() {
        let key = Fp::random(&mut os_rng());
        let nonce = Fp::random(&mut os_rng());
        for n in 0..7 {
            let message: Vec<Fp> = (0..n).map(|_| Fp::random(&mut os_rng())).collect();
            let (ct, tag) = encrypt_with_nonce(key, nonce, &message);
            assert_eq!(ct.len(), n);
            assert_eq!(decrypt(key, nonce, &ct, tag), Some(message), "n = {n}");
        }
    }

    #[test]
    fn any_modification_is_detected() {
        let key = Fp::random(&mut os_rng());
        let nonce = Fp::random(&mut os_rng());
        let message: Vec<Fp> = (0..5).map(|_| Fp::random(&mut os_rng())).collect();
        let (ct, tag) = encrypt_with_nonce(key, nonce, &message);
        for i in 0..ct.len() {
            let mut modified = ct.clone();
            modified[i] += Fp::one();
            assert_eq!(decrypt(key, nonce, &modified, tag), None, "element {i}");
        }
        assert_eq!(decrypt(key, nonce, &ct, tag + Fp::one()), None);
        assert_eq!(decrypt(key + Fp::one(), nonce, &ct, tag), None);
        assert_eq!(decrypt(key, nonce + Fp::one(), &ct, tag), None);
        // Truncation and extension change the capacity element, so the tag fails.
        assert_eq!(decrypt(key, nonce, &ct[..4], tag), None);
        let mut longer = ct.clone();
        longer.push(Fp::zero());
        assert_eq!(decrypt(key, nonce, &longer, tag), None);
    }

    #[test]
    fn prefixes_do_not_share_tags_or_blocks_across_lengths() {
        // The length is in the capacity element, so a 1-element and a 2-element
        // encryption under one (key, nonce) start from different states.
        let key = Fp::random(&mut os_rng());
        let nonce = Fp::random(&mut os_rng());
        let m = [Fp::random(&mut os_rng()), Fp::random(&mut os_rng())];
        let (c1, t1) = encrypt_with_nonce(key, nonce, &m[..1]);
        let (c2, t2) = encrypt_with_nonce(key, nonce, &m);
        assert_ne!(c1[0], c2[0]);
        assert_ne!(t1, t2);
        // A 2-element ciphertext cut to one element does not verify as a 1-element one.
        assert_eq!(decrypt(key, nonce, &c2[..1], t1), None);
    }
}
