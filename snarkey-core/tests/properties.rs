//! Property tests for the native scheme, the revoker layer, the circuit against the native
//! code, and the byte encoding.

use group::ff::{FromUniformBytes, PrimeField};
use halo2_proofs::{dev::MockProver, pasta::Fp};
use proptest::{prelude::*, test_runner::Config};
use snarkey_core::{
    circuit::revocable::EncryptionCircuit,
    encoding::{decode_bytes, encode_bytes, BYTES_PER_ELEMENT},
    encryption::{decrypt, decrypt_as, encrypt_to_with, encrypt_with_nonce, RevokerSecretKey},
};

/// Field elements: the edge values 0, 1, -1 and 2^248 - 1 often, otherwise uniform over
/// the whole field (64 uniform bytes reduced, so the top of the field is reached).
fn field_element() -> impl Strategy<Value = Fp> {
    prop_oneof![
        1 => Just(Fp::zero()),
        1 => Just(Fp::one()),
        1 => Just(-Fp::one()),
        1 => Just(Fp::from_u128(1 << 124) * Fp::from_u128(1 << 124) - Fp::one()),
        8 => prop::array::uniform32(any::<u8>())
            .prop_flat_map(|lo| prop::array::uniform32(any::<u8>()).prop_map(move |hi| (lo, hi)))
            .prop_map(|(lo, hi)| {
                let mut wide = [0u8; 64];
                wide[..32].copy_from_slice(&lo);
                wide[32..].copy_from_slice(&hi);
                Fp::from_uniform_bytes(&wide)
            }),
    ]
}

/// Failures print the minimal input; no regression files are written into the tree.
fn config(cases: u32) -> Config {
    Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    }
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn decryption_inverts_encryption(
        key in field_element(),
        nonce in field_element(),
        message in prop::collection::vec(field_element(), 0..12),
    ) {
        let (ciphertext, tag) = encrypt_with_nonce(key, nonce, &message);
        prop_assert_eq!(ciphertext.len(), message.len());
        prop_assert_eq!(decrypt(key, nonce, &ciphertext, tag), Some(message));
    }

    #[test]
    fn any_changed_element_or_tag_is_rejected(
        key in field_element(),
        nonce in field_element(),
        message in prop::collection::vec(field_element(), 1..8),
        index in any::<prop::sample::Index>(),
        delta in field_element().prop_filter("nonzero", |d| *d != Fp::zero()),
    ) {
        let (ciphertext, tag) = encrypt_with_nonce(key, nonce, &message);
        let mut changed = ciphertext.clone();
        let i = index.index(changed.len());
        changed[i] += delta;
        prop_assert_eq!(decrypt(key, nonce, &changed, tag), None);
        prop_assert_eq!(decrypt(key, nonce, &ciphertext, tag + delta), None);
    }

    #[test]
    fn wrong_key_is_rejected(
        key in field_element(),
        other in field_element(),
        nonce in field_element(),
        message in prop::collection::vec(field_element(), 0..6),
    ) {
        prop_assume!(key != other);
        let (ciphertext, tag) = encrypt_with_nonce(key, nonce, &message);
        prop_assert_eq!(decrypt(other, nonce, &ciphertext, tag), None);
    }

    #[test]
    fn revoker_decrypts_and_others_do_not(
        sk_seed in any::<[u8; 32]>(),
        other_seed in any::<[u8; 32]>(),
        r in field_element().prop_filter("nonzero", |r| *r != Fp::zero()),
        nonce in field_element(),
        message in prop::collection::vec(field_element(), 0..6),
    ) {
        let key = |seed: [u8; 32]| {
            let mut repr = seed;
            repr[31] &= 0x3f;
            RevokerSecretKey::from_bytes(repr)
        };
        let (Some(sk), Some(other)) = (key(sk_seed), key(other_seed)) else {
            return Ok(());
        };
        prop_assume!(sk != other);
        let ct = encrypt_to_with(sk.public_key(), r, nonce, &message);
        prop_assert_eq!(decrypt_as(&sk, &ct), Some(message));
        prop_assert_eq!(decrypt_as(&other, &ct), None);
    }

    #[test]
    fn bytes_round_trip(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        prop_assert_eq!(decode_bytes(&encode_bytes(&bytes)), Ok(bytes));
    }

    /// Decoding is the exact inverse of encoding on its image, and rejects everything
    /// else: an element vector decodes if and only if it re-encodes to itself. The
    /// inputs are mostly near-canonical (the right element count for the length,
    /// padding mostly zero) so that both branches are exercised, with the chunk's top
    /// byte, the padding and the count sometimes wrong.
    #[test]
    fn decoding_accepts_exactly_the_canonical_encodings(
        length in 0usize..100,
        chunks in prop::collection::vec(any::<[u8; 32]>(), 4),
        wrong_count in prop::sample::select(vec![0i8, 0, 0, -1, 1]),
        dirty_top in prop::bool::weighted(0.2),
        dirty_padding in prop::bool::weighted(0.2),
    ) {
        let count = (length.div_ceil(BYTES_PER_ELEMENT) as i64 + wrong_count as i64).clamp(0, 4) as usize;
        let mut elements = vec![Fp::from(length as u64)];
        for (i, mut repr) in chunks.into_iter().take(count).enumerate() {
            let data = length.saturating_sub(i * BYTES_PER_ELEMENT).min(BYTES_PER_ELEMENT);
            if !dirty_padding {
                repr[data..BYTES_PER_ELEMENT].iter_mut().for_each(|b| *b = 0);
            }
            if !dirty_top {
                repr[31] = 0;
            }
            repr[31] &= 0x3f; // keep it a canonical field element
            elements.push(Fp::from_repr(repr).unwrap());
        }
        match decode_bytes(&elements) {
            Ok(bytes) => prop_assert_eq!(encode_bytes(&bytes), elements),
            Err(_) => {
                // Rejected: no byte string encodes to these elements.
                let canonical = count == length.div_ceil(BYTES_PER_ELEMENT)
                    && elements[1..].iter().enumerate().all(|(i, e)| {
                        let repr = e.to_repr();
                        let data = length - i * BYTES_PER_ELEMENT;
                        repr[31] == 0 && repr[data.min(BYTES_PER_ELEMENT)..31].iter().all(|b| *b == 0)
                    });
                prop_assert!(!canonical, "a canonical encoding was rejected");
            }
        }
    }
}

proptest! {
    // Each case runs MockProver (about 0.1 s).
    #![proptest_config(config(8))]

    #[test]
    fn circuit_agrees_with_native(
        sk_seed in any::<[u8; 32]>(),
        r in field_element(),
        nonce in field_element(),
        message in prop::array::uniform3(field_element()),
    ) {
        let mut repr = sk_seed;
        repr[31] &= 0x3f;
        let Some(sk) = RevokerSecretKey::from_bytes(repr) else {
            return Ok(());
        };
        prop_assume!(r != Fp::zero());
        let pk = sk.public_key();
        let ct = encrypt_to_with(pk, r, nonce, &message);
        let instance = EncryptionCircuit::<3>::instance(pk, &ct).unwrap();
        let circuit = EncryptionCircuit::new(pk, r, message);
        let prover = MockProver::run(EncryptionCircuit::<3>::k(), &circuit, vec![instance]).unwrap();
        prop_assert_eq!(prover.verify(), Ok(()));
    }
}
