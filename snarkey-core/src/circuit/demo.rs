//! A standalone circuit: encryption of a witnessed message to a revoker's public key.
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
//!
//! Private witnesses: the ephemeral secret `r` and the message. The circuit constrains
//! `R = [r] G`, `key = H(KDF_TAG, x([r] PK))` and `c_i = m_i + H(H(key, nonce), i)`, with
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
    pasta::{pallas, vesta, Fp},
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Fixed, Instance, VerifyingKey},
    poly::commitment::Params,
};

use super::dh::{DhChip, DhConfig};
use super::gadget::{EncryptChip, EncryptConfig};
use super::proving::{self, VerifyError};
use group::prime::PrimeCurveAffine;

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
    pub const INSTANCE_LEN: usize = 5 + N;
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

    /// Smallest `k` (circuit has `2^k` rows) that fits `N` message elements, measured
    /// by laying out the circuit (see [`proving::min_k`]). At least 11, for the
    /// `2^10`-row range-check table.
    pub fn k() -> u32 {
        proving::min_k(&Self::default(), |config| vec![config.constants])
            .expect("the demo circuit lays out without witnesses")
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
        Some(instance)
    }

    /// Verifies a proof for this circuit shape, checking the instance length.
    pub fn verify(
        params: &Params<vesta::Affine>,
        vk: &VerifyingKey<vesta::Affine>,
        instance: &[Fp],
        proof: &[u8],
    ) -> Result<(), VerifyError> {
        proving::verify(params, vk, Self::INSTANCE_LEN, instance, proof)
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

        let ciphertext = encrypt.encrypt(layouter.namespace(|| "encrypt"), &key, &nonce, &message)?;
        for (i, c_i) in ciphertext.iter().enumerate() {
            layouter.constrain_instance(c_i.cell(), config.instance, Self::ciphertext_row(i))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{decrypt_as, encrypt_to, encrypt_to_with, RevokerSecretKey};
    use halo2_proofs::plonk::{Any, Assigned, Assignment, FloorPlanner, Selector};
    use std::collections::HashMap;
    use halo2_proofs::{arithmetic::Field, dev::MockProver};
    use rand::rngs::OsRng;

    struct Case<const N: usize> {
        sk: RevokerSecretKey,
        message: [Fp; N],
        ciphertext: Ciphertext,
        circuit: EncryptionCircuit<N>,
        instance: Vec<Fp>,
    }

    fn case<const N: usize>() -> Case<N> {
        let sk = RevokerSecretKey::random(OsRng);
        let pk = sk.public_key();
        let message = [(); N].map(|_| Fp::random(OsRng));
        let (ciphertext, r) = encrypt_to(pk, &message, OsRng).unwrap();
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
        assert_eq!(decrypt_as(&c.sk, &c.ciphertext), c.message.to_vec());
    }

    #[test]
    fn circuit_matches_native() {
        agrees_with_native::<1>();
        agrees_with_native::<2>();
        agrees_with_native::<8>();
    }

    #[test]
    fn k_is_tight_enough() {
        // k() must fit and k() - 1 must not, at the crossings measured with MockProver
        // (N = 39/40, 85/86, 178/179). N = 1 needs k = 11 because of the table.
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
        check::<39>(11);
        check::<40>(12);
        check::<85>(12);
        check::<86>(13);
        check::<178>(13);
        check::<179>(14);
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
        let revoker = RevokerSecretKey::random(OsRng).public_key();
        let own = RevokerSecretKey::random(OsRng).public_key();
        let message = [Fp::from(42)];
        let (ct, r) = encrypt_to(own, &message, OsRng).unwrap();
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
    fn rejects_ephemeral_key_from_another_r() {
        let c = case::<1>();
        let pk = c.sk.public_key();
        let r2 = Fp::random(OsRng);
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
        let sk = RevokerSecretKey::random(OsRng);
        let pk = sk.public_key();
        let message = [Fp::from(9)];
        let ct = encrypt_to_with(pk, Fp::zero(), Fp::from(1), &message);
        assert!(bool::from(ct.ephemeral.is_identity()));
        let circuit = EncryptionCircuit::new(pk, Fp::zero(), message);
        let instance = EncryptionCircuit::<1>::instance_allowing_identity_ephemeral(pk, &ct).unwrap();
        assert!(mock(&circuit, instance));
        assert_eq!(decrypt_as(&sk, &ct), message.to_vec());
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
        let (params, pk) = proving::setup(Circ::k(), &Circ::default()).unwrap();
        let vk = pk.get_vk();
        let c = case::<N>();
        let proof = proving::prove(&params, &pk, c.circuit, &c.instance, OsRng).unwrap();
        Circ::verify(&params, vk, &c.instance, &proof).unwrap();
        assert_eq!(decrypt_as(&c.sk, &c.ciphertext), c.message.to_vec());

        // An independent verifier regenerates the parameters and verifying key.
        let params2 = proving::params(Circ::k());
        let vk2 = proving::keygen_vk(&params2, &Circ::default()).unwrap();
        Circ::verify(&params2, &vk2, &c.instance, &proof).unwrap();

        for row in 0..c.instance.len() {
            let mut tampered = c.instance.clone();
            tampered[row] += Fp::one();
            assert!(Circ::verify(&params, vk, &tampered, &proof).is_err(), "row {row}");
        }
        let mut longer = c.instance.clone();
        longer.push(Fp::zero());
        assert!(matches!(
            Circ::verify(&params, vk, &longer, &proof),
            Err(VerifyError::InstanceLength { .. })
        ));

        for i in 0..proof.len() {
            for bit in [0x01u8, 0x80] {
                let mut tampered = proof.clone();
                tampered[i] ^= bit;
                assert!(Circ::verify(&params, vk, &c.instance, &tampered).is_err(), "byte {i}");
            }
        }
        assert!(Circ::verify(&params, vk, &c.instance, &proof[..proof.len() - 1]).is_err());
        let mut extended = proof.clone();
        extended.push(0);
        assert!(matches!(
            Circ::verify(&params, vk, &c.instance, &extended),
            Err(VerifyError::TrailingBytes(1))
        ));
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
    /// public-input tamper test would still pass. The annotations are halo2_gadgets 0.5.0's.
    #[test]
    fn security_critical_copy_constraints() {
        let mut cs = ConstraintSystem::default();
        let config = EncryptionCircuit::<1>::configure(&mut cs);
        let constants = vec![config.constants];
        let instance: Column<Any> = config.instance.into();
        let mut graph = CopyGraph::default();
        <SimpleFloorPlanner as FloorPlanner>::synthesize(
            &mut graph,
            &EncryptionCircuit::<1>::default(),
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
        let pk_x = graph.class_of((instance, EncryptionCircuit::<1>::PK_ROWS[0]));
        assert!(pk_x.iter().any(|n| n == "anchor x_p to base"), "{pk_x:?}");
        let pk_y = graph.class_of((instance, EncryptionCircuit::<1>::PK_ROWS[1]));
        assert!(pk_y.iter().any(|n| n == "anchor y_p to base"), "{pk_y:?}");

        // R, the nonce and the ciphertext reach the instance column, from the cells that
        // compute them.
        let named = [
            (EncryptionCircuit::<1>::R_ROWS[0], "x_r"),
            (EncryptionCircuit::<1>::R_ROWS[1], "y_r"),
            (EncryptionCircuit::<1>::NONCE_ROW, "nonce"),
            (EncryptionCircuit::<1>::ciphertext_row(0), "c"),
        ];
        for (row, name) in named {
            let class = graph.class_of((instance, row));
            assert!(class.iter().any(|n| n == name), "instance row {row}: {class:?}");
        }

        // The KDF tag is a constant, fixed by the verifying key.
        let tag = graph.cell_named("KDF tag");
        assert!(graph.class_contains_fixed(tag), "the KDF tag is not tied to a constant");

        // Hash wiring, in layout order (Poseidon calls its inputs "load input_0/1" and
        // its output "round_64 state_0"): hash 0 is the KDF, hash 1 the seed, hash 2 the
        // first pad. A free cell anywhere in this chain would let the prover choose the key.
        let input = |graph: &CopyGraph, hash: usize, i: usize| graph.nth_named(&format!("load input_{i}"), hash);
        let output = |graph: &CopyGraph, hash: usize| graph.nth_named("round_64 state_0", hash);
        // KDF: H(tag, x(S)), with x(S) the output of the variable-base multiplication.
        let (kdf_in_0, kdf_in_1) = (input(&graph, 0, 0), input(&graph, 0, 1));
        assert!(graph.same_class(kdf_in_0, tag), "KDF input 0 is not the tag");
        let kdf_in_1_class = graph.class_of(kdf_in_1);
        assert!(kdf_in_1_class.iter().any(|n| n == "x_r"), "KDF input 1 is not x(S): {kdf_in_1_class:?}");
        assert!(
            !graph.same_class(kdf_in_1, (instance, EncryptionCircuit::<1>::R_ROWS[0])),
            "KDF input 1 is x(R), not x(S)"
        );
        // Seed: H(key, nonce), with key the KDF output.
        let (seed_in_0, seed_in_1) = (input(&graph, 1, 0), input(&graph, 1, 1));
        assert!(graph.same_class(seed_in_0, output(&graph, 0)), "seed input 0 is not the KDF output");
        assert!(
            graph.same_class(seed_in_1, (instance, EncryptionCircuit::<1>::NONCE_ROW)),
            "seed input 1 is not the public nonce"
        );
        // Pad 0: H(seed, 0), with the counter a constant.
        let (pad_in_0, pad_in_1) = (input(&graph, 2, 0), input(&graph, 2, 1));
        assert!(graph.same_class(pad_in_0, output(&graph, 1)), "pad input 0 is not the seed");
        assert!(graph.class_contains_fixed(pad_in_1), "the counter is not a constant");
    }
}
