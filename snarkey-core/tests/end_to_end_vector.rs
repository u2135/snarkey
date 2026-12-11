//! End-to-end known-answer vectors for encryption to a revoker: fixed secret key,
//! ephemeral `r`, nonce and message, with the public key, `R`, ciphertext and tag pinned.
//! They guard the whole format (key agreement, KDF, sponge, encodings) against silent
//! changes, and are checked natively, by decryption and by the circuit (with MockProver,
//! independently of the native code).
//!
//! Provenance: the values were produced by this crate, and are recomputed independently
//! by `tests/vectors/check_vectors.py` (plain Python: Pallas arithmetic from the curve
//! equation, the KDF and sponge from the README, the Poseidon constants in
//! `tests/vectors/p128pow5t3_fp_constants.txt` anchored on a Zcash reference vector),
//! which reads the table below. CI runs it.
//!
//! All values are 32-byte little-endian hex: field elements and scalars canonical,
//! points compressed.

use group::{ff::PrimeField, GroupEncoding};
use halo2_proofs::{
    dev::MockProver,
    pasta::{pallas, Fp},
};
use snarkey_core::{
    circuit::revocable::EncryptionCircuit,
    encryption::{decrypt_as, encrypt_to_with, Ciphertext, RevokerSecretKey},
};

struct Vector {
    name: &'static str,
    sk: &'static str,
    r: &'static str,
    nonce: &'static str,
    message: &'static [&'static str],
    pk: &'static str,
    ephemeral: &'static str,
    ciphertext: &'static [&'static str],
    tag: &'static str,
}

const VECTORS: [Vector; 2] = [
    Vector {
        name: "small scalars",
        sk: "0500000000000000000000000000000000000000000000000000000000000000",
        r: "0700000000000000000000000000000000000000000000000000000000000000",
        nonce: "0b00000000000000000000000000000000000000000000000000000000000000",
        message: &[
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0200000000000000000000000000000000000000000000000000000000000000",
            "0300000000000000000000000000000000000000000000000000000000000000",
        ],
        pk: "d10e70fdf461fb465db10c602adbd7b3fd9fdb0d492d1ecd4cbdffedecaa0ab3",
        ephemeral: "998b9d02ab10540a55a6ec55855c743ee3d8f8b10232bc22cc00abb11438a499",
        ciphertext: &[
            "6399bbef21b2ef8cc3aeb6a6ac810908c70fa6ffe72f83e1d418a1e17d017e13",
            "e36a16e865cc0b61e7c1bbc5ec8457b8e6288e3cc17b96b897984c3cd11a7d30",
            "e759ddad06f0651fdebc303637baf416534e288525155070544efce90023fe09",
        ],
        tag: "413a1aa5f3e5a65ec8ff943b5f395c74d1ef2a3d2336f63bf2944482894a5926",
    },
    Vector {
        name: "full-width values, even length",
        sk: "ffffffff20eb468cdda89409fc98462200000000000000000000000000000040",
        r: "feffffffec302d991bf94c09fc98462200000000000000000000000000000040",
        nonce: "fcffffffec302d991bf94c09fc98462200000000000000000000000000000040",
        message: &[
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "00000000ed302d991bf94c09fc98462200000000000000000000000000000040",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00",
        ],
        pk: "030000b067c50313fcac1144eee2fe0e0000000000000000000000000000009c",
        ephemeral: "03982727d5405e7860794e470fffbae86eaf45e3d8bdd10cab7f72d7ed6c5d8a",
        ciphertext: &[
            "09bf06a439af9613432afce5d9a63c011e8844c7b858c5eb0c54e7fe96e9fa14",
            "976f36965cb06d0945e190d763fc6a994a754d2e3b16a207be960e4891166e2a",
            "25cb41cca17c1b34b465b5310e024a1198c03d5e2eeeceab93c97f5ce2f72c28",
            "229eceb0c739941b5027235a7b699b8e34f6d6ccd5569d640e366e4c706e0c25",
        ],
        tag: "9b9e17a0e64474e4d7c978a14fd610f4d1c4929fee56c3b9db721c685cd11810",
    },
];

fn bytes(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn fp(hex: &str) -> Fp {
    Fp::from_repr(bytes(hex)).unwrap()
}

fn point(hex: &str) -> pallas::Affine {
    pallas::Affine::from_bytes(&bytes(hex)).unwrap()
}

impl Vector {
    fn secret_key(&self) -> RevokerSecretKey {
        RevokerSecretKey::from_bytes(bytes(self.sk)).unwrap()
    }

    fn message(&self) -> Vec<Fp> {
        self.message.iter().map(|m| fp(m)).collect()
    }

    fn expected(&self) -> Ciphertext {
        Ciphertext {
            ephemeral: point(self.ephemeral),
            nonce: fp(self.nonce),
            body: self.ciphertext.iter().map(|c| fp(c)).collect(),
            tag: fp(self.tag),
        }
    }
}

#[test]
fn encryption_matches_the_vectors() {
    for v in &VECTORS {
        assert_eq!(v.secret_key().public_key(), point(v.pk), "{}", v.name);
        let ct = encrypt_to_with(point(v.pk), fp(v.r), fp(v.nonce), &v.message());
        assert_eq!(ct, v.expected(), "{}", v.name);
    }
}

#[test]
fn the_vectors_decrypt() {
    for v in &VECTORS {
        assert_eq!(decrypt_as(&v.secret_key(), &v.expected()), Some(v.message()), "{}", v.name);
    }
}

fn circuit_accepts<const N: usize>(v: &Vector) {
    let message: [Fp; N] = v.message().try_into().unwrap();
    let circuit = EncryptionCircuit::new(point(v.pk), fp(v.r), message);
    let instance = EncryptionCircuit::<N>::instance(point(v.pk), &v.expected()).unwrap();
    let prover = MockProver::run(EncryptionCircuit::<N>::k(), &circuit, vec![instance]).unwrap();
    assert_eq!(prover.verify(), Ok(()), "{}", v.name);
}

#[test]
fn the_circuit_accepts_the_vectors() {
    circuit_accepts::<3>(&VECTORS[0]);
    circuit_accepts::<4>(&VECTORS[1]);
}
