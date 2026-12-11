//! The circuit the CLI ships: encryption of a witnessed message to a revoker's public
//! key.
//!
//! Public inputs, in one instance column:
//!
//! | row     | value                       |
//! |---------|-----------------------------|
//! | `0`     | `x(PK)`, revoker public key |
//! | `1`     | `y(PK)`                     |
//! | `2`     | `x(R)`, `R = [r] G`         |
//! | `3`     | `y(R)`                      |
//! | `4`     | `nonce`                     |
//! | `5 + i` | `c_i` for `i = 0..N`        |
//! | `5 + N` | `tag`                       |
//!
//! Private witnesses: the ephemeral secret `r` and the message. The circuit constrains
//! `R = [r] G`, `key = H(KDF_TAG, x([r] PK))` and `(c, tag)` = the duplex-sponge
//! encryption of the message under `key` and `nonce` (see [`EncryptChip`]), with
//! `PK` on the curve and not the identity, and the nonce read from the instance column.
//! So a valid proof for the revoker's `PK` guarantees that the revoker, computing
//! `x([sk] R)`, recovers exactly the message that was encrypted.
//!
//! The message itself is unconstrained here, so on its own the proof says only "this
//! ciphertext is decryptable by the revoker". It says something about a particular
//! witness once an outer circuit constrains the message cells and passes them to
//! [`EncryptChip`] (see `tests/composition.rs`).

use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    pasta::{pallas, Fp},
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Fixed, Instance},
};

use super::dh::{DhChip, DhConfig};
use super::gadget::{EncryptChip, EncryptConfig};
use super::proving::{self, ProverKeys, VerifierKeys};
use rand::CryptoRng;
use group::CurveAffine as _;

use crate::encryption::{coordinates_or_zero, Ciphertext};

/// Configuration of [`EncryptionCircuit`].
#[derive(Clone, Debug)]
pub struct EncryptionConfig {
    dh: DhConfig,
    encrypt: EncryptConfig,
    witness: Column<Advice>,
    instance: Column<Instance>,
    constants: Column<Fixed>,
}

/// Encryption of `N` field elements to a revoker's public key. See the module
/// documentation for the statement.
#[derive(Clone, Debug)]
pub struct EncryptionCircuit<const N: usize> {
    /// The revoker's public key (must equal instance rows 0 and 1).
    pub revoker_pk: Value<pallas::Affine>,
    /// The ephemeral secret `r`, a nonzero base field element.
    pub r: Value<Fp>,
    pub message: Value<[Fp; N]>,
}

impl<const N: usize> Default for EncryptionCircuit<N> {
    fn default() -> Self {
        Self {
            revoker_pk: Value::unknown(),
            r: Value::unknown(),
            message: Value::unknown(),
        }
    }
}

impl<const N: usize> EncryptionCircuit<N> {
    /// Number of public inputs.
    pub const INSTANCE_LEN: usize = 6 + N;
    /// Rows of `x(PK)`, `y(PK)` in the instance column.
    pub const PK_ROWS: [usize; 2] = [0, 1];
    /// Rows of `x(R)`, `y(R)` in the instance column.
    pub const R_ROWS: [usize; 2] = [2, 3];
    /// Row of the nonce in the instance column.
    pub const NONCE_ROW: usize = 4;

    /// Row of `c_i` in the instance column.
    pub const fn ciphertext_row(i: usize) -> usize {
        5 + i
    }

    /// Row of the authentication tag in the instance column.
    pub const TAG_ROW: usize = 5 + N;

    /// Smallest `k` (circuit has `2^k` rows) that fits `N` message elements, measured
    /// by laying out the circuit (see [`proving::min_k`]). At least 11, for the
    /// `2^10`-row range-check table.
    pub fn k() -> u32 {
        proving::min_k(&Self::default(), |config| vec![config.constants])
            .expect("this circuit lays out without witnesses")
    }

    /// The circuit for a ciphertext produced by [`crate::encryption::encrypt_to`].
    pub fn new(revoker_pk: pallas::Affine, r: Fp, message: [Fp; N]) -> Self {
        Self {
            revoker_pk: Value::known(revoker_pk),
            r: Value::known(r),
            message: Value::known(message),
        }
    }

    /// The public inputs, in instance-column order. `None` if the ciphertext body does
    /// not have `N` elements, or `revoker_pk` or the ephemeral key `R` is the identity.
    ///
    /// The circuit accepts `R = O` (from `r = 0`), and the revoker could decrypt it, but
    /// its key is public, so verifiers refuse it here; `encrypt_to` never produces it.
    pub fn instance(revoker_pk: pallas::Affine, ciphertext: &Ciphertext) -> Option<Vec<Fp>> {
        if bool::from(ciphertext.ephemeral.is_identity()) {
            return None;
        }
        Self::instance_allowing_identity_ephemeral(revoker_pk, ciphertext)
    }

    fn instance_allowing_identity_ephemeral(
        revoker_pk: pallas::Affine,
        ciphertext: &Ciphertext,
    ) -> Option<Vec<Fp>> {
        if bool::from(revoker_pk.is_identity()) || ciphertext.body.len() != N {
            return None;
        }
        let (pk_x, pk_y) = coordinates_or_zero(revoker_pk);
        let (r_x, r_y) = coordinates_or_zero(ciphertext.ephemeral);
        let mut instance = Vec::with_capacity(Self::INSTANCE_LEN);
        instance.extend([pk_x, pk_y, r_x, r_y, ciphertext.nonce]);
        instance.extend_from_slice(&ciphertext.body);
        instance.push(ciphertext.tag);
        Some(instance)
    }

    /// Prover keys for this circuit shape.
    pub fn prover_keys() -> Result<ProverKeys<Self>, proving::Error> {
        ProverKeys::generate(Self::k(), &Self::default())
    }

    /// Verifier keys for this circuit shape; needs no secret.
    pub fn verifier_keys() -> Result<VerifierKeys<Self>, proving::Error> {
        VerifierKeys::generate(Self::k(), &Self::default())
    }

    /// Proves this circuit for the given public inputs, checking their length.
    pub fn prove(
        self,
        keys: &ProverKeys<Self>,
        instance: &[Fp],
        rng: impl CryptoRng,
    ) -> Result<Vec<u8>, proving::Error> {
        proving::prove(keys, Self::INSTANCE_LEN, self, instance, rng)
    }

    /// Verifies a proof for this circuit shape, checking the instance length.
    ///
    /// Keys are typed by circuit, so keys for another message length do not compile:
    ///
    /// ```compile_fail
    /// use snarkey_core::circuit::revocable::EncryptionCircuit;
    /// let keys = EncryptionCircuit::<1>::verifier_keys().unwrap();
    /// EncryptionCircuit::<2>::verify(&keys, &[], &[]).unwrap();
    /// ```
    pub fn verify(keys: &VerifierKeys<Self>, instance: &[Fp], proof: &[u8]) -> Result<(), proving::Error> {
        proving::verify(keys, Self::INSTANCE_LEN, instance, proof)
    }
}

impl<const N: usize> Circuit<Fp> for EncryptionCircuit<N> {
    type Config = EncryptionConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        // Orchard-style sharing: Poseidon runs on the ECC chip's advice columns and uses
        // its Lagrange-coefficient fixed columns for round constants.
        let advices = [(); 10].map(|_| meta.advice_column());
        let lagrange_coeffs = [(); 8].map(|_| meta.fixed_column());
        meta.enable_constant(lagrange_coeffs[0]);
        let table = meta.lookup_table_column();
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        let dh = DhChip::configure(meta, advices, lagrange_coeffs, table);
        let encrypt = EncryptChip::configure(
            meta,
            [advices[6], advices[7], advices[8]],
            advices[5],
            [lagrange_coeffs[2], lagrange_coeffs[3], lagrange_coeffs[4]],
            [lagrange_coeffs[5], lagrange_coeffs[6], lagrange_coeffs[7]],
        );

        EncryptionConfig {
            dh,
            encrypt,
            witness: advices[0],
            instance,
            constants: lagrange_coeffs[0],
        }
    }

    fn synthesize(&self, config: Self::Config, mut layouter: impl Layouter<Fp>) -> Result<(), Error> {
        let dh = DhChip::construct(config.dh);
        dh.load_table(&mut layouter)?;
        let encrypt = EncryptChip::construct(config.encrypt);

        // PK: on the curve, not the identity, equal to the public input.
        let pk = dh.witness_public_key(layouter.namespace(|| "PK"), self.revoker_pk)?;
        layouter.constrain_instance(pk.inner().x().cell(), config.instance, Self::PK_ROWS[0])?;
        layouter.constrain_instance(pk.inner().y().cell(), config.instance, Self::PK_ROWS[1])?;

        let (r, nonce, message) = layouter.assign_region(
            || "load witnesses",
            |mut region| {
                let r = region.assign_advice(|| "r", config.witness, 0, || self.r)?;
                let nonce = region.assign_advice_from_instance(
                    || "nonce",
                    config.instance,
                    Self::NONCE_ROW,
                    config.witness,
                    1,
                )?;
                let message = (0..N)
                    .map(|i| {
                        region.assign_advice(
                            || format!("m_{i}"),
                            config.witness,
                            2 + i,
                            || self.message.map(|m| m[i]),
                        )
                    })
                    .collect::<Result<Vec<AssignedCell<Fp, Fp>>, Error>>()?;
                Ok((r, nonce, message))
            },
        )?;

        let (big_r, key) = dh.derive_key(layouter.namespace(|| "key agreement"), &encrypt, &r, &pk)?;
        layouter.constrain_instance(big_r.inner().x().cell(), config.instance, Self::R_ROWS[0])?;
        layouter.constrain_instance(big_r.inner().y().cell(), config.instance, Self::R_ROWS[1])?;

        let (ciphertext, tag) = encrypt.encrypt(layouter.namespace(|| "encrypt"), &key, &nonce, &message)?;
        for (i, c_i) in ciphertext.iter().enumerate() {
            layouter.constrain_instance(c_i.cell(), config.instance, Self::ciphertext_row(i))?;
        }
        layouter.constrain_instance(tag.cell(), config.instance, Self::TAG_ROW)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{decrypt_as, encrypt_to, encrypt_to_with, RevokerSecretKey};
    use halo2_proofs::plonk::{Any, Assigned, Assignment, FloorPlanner, Selector};
    use std::collections::HashMap;
    use halo2_proofs::{
        arithmetic::Field,
        dev::{MockProver, VerifyFailure},
    };
    use crate::os_rng;

    struct Case<const N: usize> {
        sk: RevokerSecretKey,
        message: [Fp; N],
        ciphertext: Ciphertext,
        circuit: EncryptionCircuit<N>,
        instance: Vec<Fp>,
    }

    fn case<const N: usize>() -> Case<N> {
        let sk = RevokerSecretKey::random(os_rng());
        let pk = sk.public_key();
        let message = [(); N].map(|_| Fp::random(&mut os_rng()));
        let (ciphertext, r) = encrypt_to(pk, &message, os_rng()).unwrap();
        let instance = EncryptionCircuit::<N>::instance(pk, &ciphertext).unwrap();
        Case {
            sk,
            message,
            ciphertext,
            circuit: EncryptionCircuit::new(pk, r, message),
            instance,
        }
    }

    fn mock<const N: usize>(circuit: &EncryptionCircuit<N>, instance: Vec<Fp>) -> bool {
        // A synthesis error is a bug in the test or the honest witness code, not a
        // rejection: a malicious prover does not run our witness code.
        MockProver::run(EncryptionCircuit::<N>::k(), circuit, vec![instance])
            .unwrap()
            .verify()
            .is_ok()
    }

    fn agrees_with_native<const N: usize>() {
        let c = case::<N>();
        assert!(mock(&c.circuit, c.instance), "N = {N}");
        assert_eq!(decrypt_as(&c.sk, &c.ciphertext), Some(c.message.to_vec()));
    }

    #[test]
    fn circuit_matches_native() {
        agrees_with_native::<1>();
        agrees_with_native::<2>();
        agrees_with_native::<8>();
    }

    #[test]
    fn k_is_tight_enough() {
        // k() must fit and k() - 1 must not, at the boundaries (N = 84/85, 184/185).
        // N = 1 needs k = 11 because of the table.
        fn check<const N: usize>(expected_k: u32) {
            let c = case::<N>();
            let k = EncryptionCircuit::<N>::k();
            assert_eq!(k, expected_k, "N = {N}");
            assert!(mock(&c.circuit, c.instance.clone()), "N = {N} does not fit k = {k}");
            assert!(
                MockProver::run(k - 1, &c.circuit, vec![c.instance]).is_err(),
                "N = {N} fits k - 1 = {}",
                k - 1
            );
        }
        check::<1>(11);
        check::<84>(11);
        check::<85>(12);
        check::<184>(12);
        check::<185>(13);
    }

    /// The verifying key of every pinned length, by its digest: what each proof commits
    /// to. N = 3 is the CLI fixture's length, 32 the CLI's largest, 84/85 straddle
    /// k = 11/12, and 184 is the largest at k = 12.
    ///
    /// If this fails, proofs made before the change no longer verify at that length. After
    /// an intended circuit change (or a halo2 upgrade that changes how a key is pinned),
    /// bump the CLI file-format header along with these digests, rather than only
    /// updating them.
    ///
    /// Passing does not show that old proofs still verify: other lengths are not checked,
    /// and neither is anything outside the key (the instance order, the transcript, the
    /// CLI file format). The stored CLI fixture covers those for N = 3.
    #[test]
    fn verifying_key_digests_are_pinned() {
        fn digest<const N: usize>() -> (usize, String) {
            (N, format!("{:?}", EncryptionCircuit::<N>::verifier_keys().unwrap().digest()))
        }
        let pinned = [
            (1, "0x234cc829ef9fa85db1c9176b358c5def93ddf0847c1d3a5471a9cd444d8c6003"),
            (2, "0x240764066654fe5d51160049ce94c628f3f549fc46a6d214532f13a8c71719a7"),
            (3, "0x31b61818f1a1446e7c2665e4e711a9b2caa335c7196627af0ff7a97c3e75cfb6"),
            (32, "0x2eef6662a381f09fbbbc442b8fe04c36bf24b9453f921933306651c5c3e770c6"),
            (84, "0x0339929107b03195de87a80e77f845e04284f01c54a288debe30fa39bfb8bff0"),
            (85, "0x3f64a9703d337bed2de8f50cae97926a928a1264b42a26f3b2ccbb4336edebc9"),
            (184, "0x03e5dc3be1e0ac1c4205bc981bb949c51c70de1141c1a70728a9e31b1d16b965"),
        ]
        .map(|(n, d)| (n, d.to_owned()));
        // Compared all at once, so one run shows every length that changed.
        let actual = [
            digest::<1>(),
            digest::<2>(),
            digest::<3>(),
            digest::<32>(),
            digest::<84>(),
            digest::<85>(),
            digest::<184>(),
        ];
        assert_eq!(actual, pinned);

        // The prover's copy of the key is the same key.
        let from_prover = EncryptionCircuit::<3>::prover_keys().unwrap().verifier().digest();
        assert_eq!(format!("{from_prover:?}"), pinned[2].1);
    }

    #[test]
    fn every_public_input_is_bound() {
        let c = case::<2>();
        for row in 0..c.instance.len() {
            let mut tampered = c.instance.clone();
            tampered[row] += Fp::one();
            assert!(!mock(&c.circuit, tampered), "row {row}");
        }
    }

    #[test]
    fn rejects_encryption_to_another_key() {
        // The prover encrypts to a key of its own but claims the revoker's key.
        let revoker = RevokerSecretKey::random(os_rng()).public_key();
        let own = RevokerSecretKey::random(os_rng()).public_key();
        let message = [Fp::from(42)];
        let (ct, r) = encrypt_to(own, &message, os_rng()).unwrap();
        // Witness the prover's own key, instance claims the revoker's.
        let circuit = EncryptionCircuit::new(own, r, message);
        let instance = EncryptionCircuit::<1>::instance(revoker, &ct).unwrap();
        assert!(!mock(&circuit, instance));
        // Witness the revoker's key with the same r: the ciphertext does not match.
        let circuit = EncryptionCircuit::new(revoker, r, message);
        let instance = EncryptionCircuit::<1>::instance(revoker, &ct).unwrap();
        assert!(!mock(&circuit, instance));
    }

    #[test]
    fn rejects_a_ciphertext_that_is_not_message_plus_keystream() {
        // The prover witnesses m but assigns c = m + s + 1, and publishes the honest
        // encryption of m + 1: every copy constraint and the tag match, so only the
        // addition gate can reject it.
        let sk = RevokerSecretKey::random(os_rng());
        let pk = sk.public_key();
        let message = [Fp::from(5), Fp::from(6), Fp::from(7)];
        let shifted = message.map(|m| m + Fp::one());
        let (r, nonce) = (Fp::random(&mut os_rng()), Fp::random(&mut os_rng()));
        let ct = encrypt_to_with(pk, r, nonce, &shifted);
        let instance = EncryptionCircuit::<3>::instance(pk, &ct).unwrap();
        let circuit = EncryptionCircuit::new(pk, r, message);
        let failures = crate::circuit::add_chip::tests::with_wrong_sums(|| {
            MockProver::run(EncryptionCircuit::<3>::k(), &circuit, vec![instance.clone()])
                .unwrap()
                .verify()
        })
        .expect_err("a wrong sum must be rejected");
        // Rejected by the addition gate, once per element, and by nothing else: if the
        // fault stopped applying, copy-constraint failures would show up instead.
        assert_eq!(failures.len(), 3, "{failures:?}");
        for failure in &failures {
            assert!(
                matches!(failure, VerifyFailure::ConstraintNotSatisfied { constraint, .. }
                    if constraint.to_string().contains("Field element addition")),
                "{failure:?}"
            );
        }
        // Sanity: the same instance with the shifted witness is accepted.
        assert!(mock(&EncryptionCircuit::new(pk, r, shifted), instance));
    }

    #[test]
    fn empty_message() {
        let c = case::<0>();
        assert!(mock(&c.circuit, c.instance));
        assert_eq!(decrypt_as(&c.sk, &c.ciphertext), Some(vec![]));
    }

    #[test]
    fn rejects_ephemeral_key_from_another_r() {
        let c = case::<1>();
        let pk = c.sk.public_key();
        let r2 = Fp::random(&mut os_rng());
        let other = encrypt_to_with(pk, r2, c.ciphertext.nonce, &c.message);
        // Publish R from r2 but prove with the original r.
        let mut instance = c.instance.clone();
        let (x, y) = coordinates_or_zero(other.ephemeral);
        instance[EncryptionCircuit::<1>::R_ROWS[0]] = x;
        instance[EncryptionCircuit::<1>::R_ROWS[1]] = y;
        assert!(!mock(&c.circuit, instance));
    }

    #[test]
    fn identity_public_key_is_rejected() {
        // The honest witness code refuses to witness the identity as PK. What stops a
        // malicious prover is the chip's unconditional on-curve gate y^2 = x^3 + 5, which
        // the identity's encoding (0, 0) does not satisfy.
        let circuit = EncryptionCircuit::<1>::new(pallas::Affine::identity(), Fp::one(), [Fp::one()]);
        let instance = vec![Fp::zero(); EncryptionCircuit::<1>::INSTANCE_LEN];
        let result = MockProver::run(EncryptionCircuit::<1>::k(), &circuit, vec![instance]);
        assert!(matches!(result, Err(Error::Synthesis)), "{result:?}");
    }

    #[test]
    fn zero_r_is_still_decryptable_by_the_revoker() {
        // r = 0 gives R = S = identity and a public key; the revoker still decrypts.
        let sk = RevokerSecretKey::random(os_rng());
        let pk = sk.public_key();
        let message = [Fp::from(9)];
        let ct = encrypt_to_with(pk, Fp::zero(), Fp::from(1), &message);
        assert!(bool::from(ct.ephemeral.is_identity()));
        let circuit = EncryptionCircuit::new(pk, Fp::zero(), message);
        let instance = EncryptionCircuit::<1>::instance_allowing_identity_ephemeral(pk, &ct).unwrap();
        assert!(mock(&circuit, instance));
        assert_eq!(decrypt_as(&sk, &ct), Some(message.to_vec()));
        // Verifiers refuse it anyway, since its key is public.
        assert!(EncryptionCircuit::<1>::instance(pk, &ct).is_none());
    }

    #[test]
    fn instance_rejects_wrong_length_or_identity_key() {
        let c = case::<2>();
        let pk = c.sk.public_key();
        assert!(EncryptionCircuit::<3>::instance(pk, &c.ciphertext).is_none());
        assert!(EncryptionCircuit::<2>::instance(pallas::Affine::identity(), &c.ciphertext).is_none());
    }

    #[test]
    fn real_proof_round_trip() {
        const N: usize = 2;
        type Circ = EncryptionCircuit<N>;
        let prover_keys = Circ::prover_keys().unwrap();
        let keys = prover_keys.verifier();
        let c = case::<N>();
        let proof = c.circuit.clone().prove(&prover_keys, &c.instance, os_rng()).unwrap();
        Circ::verify(&keys, &c.instance, &proof).unwrap();
        assert_eq!(decrypt_as(&c.sk, &c.ciphertext), Some(c.message.to_vec()));

        // An independent verifier regenerates the parameters and verifying key.
        Circ::verify(&Circ::verifier_keys().unwrap(), &c.instance, &proof).unwrap();

        // prove checks the instance length up front, like verify.
        let mut longer = c.instance.clone();
        longer.push(Fp::zero());
        assert!(matches!(
            c.circuit.prove(&prover_keys, &longer, os_rng()),
            Err(proving::Error::InstanceLength { .. })
        ));

        for row in 0..c.instance.len() {
            let mut tampered = c.instance.clone();
            tampered[row] += Fp::one();
            let err = Circ::verify(&keys, &tampered, &proof).unwrap_err();
            assert!(matches!(err, proving::Error::InvalidProof(_)), "row {row}: {err:?}");
            assert!(err.to_string().starts_with("invalid proof: "), "{err}");
        }
        assert!(matches!(
            Circ::verify(&keys, &longer, &proof),
            Err(proving::Error::InstanceLength { .. })
        ));

        for i in 0..proof.len() {
            for bit in [0x01u8, 0x80] {
                let mut tampered = proof.clone();
                tampered[i] ^= bit;
                assert!(Circ::verify(&keys, &c.instance, &tampered).is_err(), "byte {i}");
            }
        }
        assert!(Circ::verify(&keys, &c.instance, &proof[..proof.len() - 1]).is_err());
        let mut extended = proof.clone();
        extended.push(0);
        assert!(matches!(
            Circ::verify(&keys, &c.instance, &extended),
            Err(proving::Error::TrailingBytes(1))
        ));
    }

    #[test]
    fn too_small_k_is_a_clear_error() {
        let err = ProverKeys::generate(EncryptionCircuit::<1>::k() - 1, &EncryptionCircuit::<1>::default())
            .unwrap_err();
        assert!(err.to_string().contains("too small"), "{err}");
    }

    /// Records the equality classes the layout creates, with each cell's annotation.
    #[derive(Default)]
    struct CopyGraph {
        cells: Vec<(String, Column<Any>, usize)>,
        parent: HashMap<(Column<Any>, usize), (Column<Any>, usize)>,
    }

    impl CopyGraph {
        fn find(&mut self, cell: (Column<Any>, usize)) -> (Column<Any>, usize) {
            let parent = *self.parent.entry(cell).or_insert(cell);
            if parent == cell {
                cell
            } else {
                let root = self.find(parent);
                self.parent.insert(cell, root);
                root
            }
        }

        /// Annotations of the advice cells in the class of `cell`.
        fn class_of(&mut self, cell: (Column<Any>, usize)) -> Vec<String> {
            let root = self.find(cell);
            let cells = self.cells.clone();
            cells
                .into_iter()
                .filter(|(_, c, r)| self.find((*c, *r)) == root)
                .map(|(name, _, _)| name)
                .collect()
        }

        fn class_contains_fixed(&mut self, cell: (Column<Any>, usize)) -> bool {
            let root = self.find(cell);
            let keys: Vec<_> = self.parent.keys().copied().collect();
            keys.into_iter()
                .any(|k| *k.0.column_type() == Any::Fixed && self.find(k) == root)
        }

        fn cell_named(&self, name: &str) -> (Column<Any>, usize) {
            let found: Vec<_> = self.cells.iter().filter(|(n, _, _)| n == name).collect();
            assert_eq!(found.len(), 1, "expected one cell named {name:?}");
            (found[0].1, found[0].2)
        }

        /// The `n`-th cell (from 0, in layout order) with this annotation.
        fn nth_named(&self, name: &str, n: usize) -> (Column<Any>, usize) {
            let (_, c, r) = self
                .cells
                .iter()
                .filter(|(m, _, _)| m == name)
                .nth(n)
                .unwrap_or_else(|| panic!("no cell #{n} named {name:?}"));
            (*c, *r)
        }

        fn same_class(&mut self, a: (Column<Any>, usize), b: (Column<Any>, usize)) -> bool {
            self.find(a) == self.find(b)
        }
    }

    impl Assignment<Fp> for CopyGraph {
        fn enter_region<NR, N>(&mut self, _: N)
        where
            NR: Into<String>,
            N: FnOnce() -> NR,
        {
        }
        fn exit_region(&mut self) {}
        fn enable_selector<A, AR>(&mut self, _: A, _: &Selector, _: usize) -> Result<(), Error>
        where
            A: FnOnce() -> AR,
            AR: Into<String>,
        {
            Ok(())
        }
        fn query_instance(&self, _: Column<Instance>, _: usize) -> Result<Value<Fp>, Error> {
            Ok(Value::unknown())
        }
        fn assign_advice<V, VR, A, AR>(
            &mut self,
            name: A,
            column: Column<Advice>,
            row: usize,
            _: V,
        ) -> Result<(), Error>
        where
            V: FnOnce() -> Value<VR>,
            VR: Into<Assigned<Fp>>,
            A: FnOnce() -> AR,
            AR: Into<String>,
        {
            self.cells.push((name().into(), column.into(), row));
            Ok(())
        }
        fn assign_fixed<V, VR, A, AR>(&mut self, _: A, _: Column<Fixed>, _: usize, _: V) -> Result<(), Error>
        where
            V: FnOnce() -> Value<VR>,
            VR: Into<Assigned<Fp>>,
            A: FnOnce() -> AR,
            AR: Into<String>,
        {
            Ok(())
        }
        fn copy(&mut self, lc: Column<Any>, l: usize, rc: Column<Any>, r: usize) -> Result<(), Error> {
            let a = self.find((lc, l));
            let b = self.find((rc, r));
            self.parent.insert(a, b);
            Ok(())
        }
        fn fill_from_row(&mut self, _: Column<Fixed>, _: usize, _: Value<Assigned<Fp>>) -> Result<(), Error> {
            Ok(())
        }
        fn push_namespace<NR, N>(&mut self, _: N)
        where
            NR: Into<String>,
            N: FnOnce() -> NR,
        {
        }
        fn pop_namespace(&mut self, _: Option<String>) {}
    }

    /// Pins the copy constraints the security argument rests on, so a refactor that
    /// witnesses `r` twice, unanchors PK or frees the KDF tag fails here, even though every
    /// public-input tamper test would still pass. The annotations are halo2_gadgets' (unchanged from 0.5.0 to 0.6.0).
    #[test]
    fn security_critical_copy_constraints() {
        // N = 3: one full block and an odd tail.
        type Circ = EncryptionCircuit<3>;
        let mut cs = ConstraintSystem::default();
        let config = Circ::configure(&mut cs);
        let constants = vec![config.constants];
        let instance: Column<Any> = config.instance.into();
        let mut graph = CopyGraph::default();
        <SimpleFloorPlanner as FloorPlanner>::synthesize(
            &mut graph,
            &Circ::default(),
            config,
            constants,
        )
        .unwrap();

        // One r cell feeds the fixed-base decomposition, its canonicity check, and the
        // variable-base overflow check.
        let r = graph.cell_named("r");
        let r_class = graph.class_of(r);
        for expected in ["copy z_0 = alpha", "Copy \u{3b1}", "copy original alpha"] {
            assert!(
                r_class.iter().any(|n| n == expected),
                "r is not copied into {expected:?}: {r_class:?}"
            );
        }

        // PK is the public input and is anchored as the base of the incomplete-addition
        // loop (the halo2_gadgets 0.5.0 soundness fix).
        let pk_x = graph.class_of((instance, Circ::PK_ROWS[0]));
        assert!(pk_x.iter().any(|n| n == "anchor x_p to base"), "{pk_x:?}");
        let pk_y = graph.class_of((instance, Circ::PK_ROWS[1]));
        assert!(pk_y.iter().any(|n| n == "anchor y_p to base"), "{pk_y:?}");

        // R, the nonce and the ciphertext reach the instance column, from the cells that
        // compute them.
        let named = [
            (Circ::R_ROWS[0], "x_r"),
            (Circ::R_ROWS[1], "y_r"),
            (Circ::NONCE_ROW, "nonce"),
            (Circ::ciphertext_row(0), "c"),
        ];
        for (row, name) in named {
            let class = graph.class_of((instance, row));
            assert!(class.iter().any(|n| n == name), "instance row {row}: {class:?}");
        }

        // The KDF tag is a constant, fixed by the verifying key.
        let tag = graph.cell_named("KDF tag");
        assert!(graph.class_contains_fixed(tag), "the KDF tag is not tied to a constant");

        // Poseidon wiring, in layout order. Each permutation copies its input state into
        // "load state_0/1/2" and its output is "round_64 state_0/1/2"; the KDF hash's
        // inputs are "load input_0/1". Permutation 0 is the KDF, 1 the sponge's first
        // (key, nonce, capacity), 2 and 3 follow the two blocks. A free cell anywhere in
        // this chain would let the prover choose the key or the ciphertext.
        let input = |graph: &CopyGraph, i: usize| graph.nth_named(&format!("load input_{i}"), 0);
        let output = |graph: &CopyGraph, perm: usize, i: usize| graph.nth_named(&format!("round_64 state_{i}"), perm);
        // The sponge's permutations load their state after the KDF's absorb region and
        // permutation (two "load state" groups).
        let state_in = |graph: &CopyGraph, perm: usize, i: usize| graph.nth_named(&format!("load state_{i}"), perm + 1);

        // KDF: H(tag, x(S)), with x(S) the output of the variable-base multiplication.
        assert!(graph.same_class(input(&graph, 0), tag), "KDF input 0 is not the tag");
        let kdf_in_1 = input(&graph, 1);
        let kdf_in_1_class = graph.class_of(kdf_in_1);
        assert!(kdf_in_1_class.iter().any(|n| n == "x_r"), "KDF input 1 is not x(S): {kdf_in_1_class:?}");
        assert!(!graph.same_class(kdf_in_1, (instance, Circ::R_ROWS[0])), "KDF input 1 is x(R), not x(S)");

        // Sponge start: P(key, nonce, capacity), key = the KDF output.
        assert!(graph.same_class(state_in(&graph, 1, 0), output(&graph, 0, 0)), "sponge key is not the KDF output");
        assert!(
            graph.same_class(state_in(&graph, 1, 1), (instance, Circ::NONCE_ROW)),
            "sponge nonce is not the public nonce"
        );
        let capacity = state_in(&graph, 1, 2);
        assert!(graph.class_contains_fixed(capacity), "the capacity element is not a constant");

        // Keystream: c_0 and c_1 add the rate words of permutation 1, c_2 the first rate
        // word of permutation 2 (AddChip copies its second operand as "copy b").
        let keystream = |graph: &CopyGraph, i: usize| graph.nth_named("copy b", i);
        assert!(graph.same_class(keystream(&graph, 0), output(&graph, 1, 0)), "c_0 keystream");
        assert!(graph.same_class(keystream(&graph, 1), output(&graph, 1, 1)), "c_1 keystream");
        assert!(graph.same_class(keystream(&graph, 2), output(&graph, 2, 0)), "c_2 keystream");

        // Duplex: block 0's ciphertext replaces the rate, the capacity carries over.
        assert!(graph.same_class(state_in(&graph, 2, 0), (instance, Circ::ciphertext_row(0))), "c_0 not absorbed");
        assert!(graph.same_class(state_in(&graph, 2, 1), (instance, Circ::ciphertext_row(1))), "c_1 not absorbed");
        assert!(graph.same_class(state_in(&graph, 2, 2), output(&graph, 1, 2)), "capacity not carried");
        // Odd tail: c_2 replaces rate word 0, rate word 1 carries over.
        assert!(graph.same_class(state_in(&graph, 3, 0), (instance, Circ::ciphertext_row(2))), "c_2 not absorbed");
        assert!(graph.same_class(state_in(&graph, 3, 1), output(&graph, 2, 1)), "rate word 1 not carried");
        assert!(graph.same_class(state_in(&graph, 3, 2), output(&graph, 2, 2)), "capacity not carried");

        // Tag: the first rate word of the last permutation.
        assert!(graph.same_class((instance, Circ::TAG_ROW), output(&graph, 3, 0)), "tag is not the final squeeze");
    }
}
