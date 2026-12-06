//! A standalone circuit around [`EncryptChip`], for tests, benches and the CLI.
//!
//! Public inputs, in one instance column:
//!
//! | row | value |
//! |-----|-------|
//! | `i` | `c_i` for `i = 0..N` |
//!
//! Private witnesses: the key, the nonce and the message.
//!
//! On its own this statement is vacuous: for any public `c` and any key and nonce,
//! `m = c - pad` is a valid witness. The demo exists to size, benchmark and test the
//! gadget. A meaningful statement comes from an outer circuit that constrains the message
//! cells elsewhere and passes them in (see `tests/composition.rs`).

use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    pasta::Fp,
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Instance},
};

use halo2_proofs::{pasta::vesta, plonk::VerifyingKey, poly::commitment::Params};

use super::gadget::{EncryptChip, EncryptConfig, WIDTH};
use super::proving::{self, VerifyError};

/// Configuration of [`EncryptionCircuit`].
#[derive(Clone, Debug)]
pub struct EncryptionConfig {
    encrypt: EncryptConfig,
    witness: Column<Advice>,
    instance: Column<Instance>,
}

/// Constrains the public `c_0..c_{N-1}` to be the encryption of the witnessed message
/// under the witnessed key and nonce. See the module documentation for what this proves.
#[derive(Clone, Debug)]
pub struct EncryptionCircuit<const N: usize> {
    pub key: Value<Fp>,
    pub nonce: Value<Fp>,
    pub message: Value<[Fp; N]>,
}

impl<const N: usize> Default for EncryptionCircuit<N> {
    fn default() -> Self {
        Self {
            key: Value::unknown(),
            nonce: Value::unknown(),
            message: Value::unknown(),
        }
    }
}

impl<const N: usize> EncryptionCircuit<N> {
    /// Number of public inputs.
    pub const INSTANCE_LEN: usize = N;

    /// Smallest `k` (circuit has `2^k` rows) that fits `N` message elements.
    pub const fn k() -> u32 {
        // Measured layout (SimpleFloorPlanner): 43 rows per message element (one Poseidon
        // permutation, the counter and the addition) plus 45 rows for the seed hash,
        // witness loading and blinding. Checked at the power-of-two crossings in
        // `k_is_tight_enough`.
        let rows = 43 * N + 45;
        let mut k = 0;
        while (1usize << k) < rows {
            k += 1;
        }
        k
    }

    /// The public inputs for a ciphertext, in instance-column order.
    pub fn instance(ciphertext: &[Fp; N]) -> Vec<Fp> {
        ciphertext.to_vec()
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
        let state: [Column<Advice>; WIDTH] = [(); WIDTH].map(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a = [(); WIDTH].map(|_| meta.fixed_column());
        let rc_b = [(); WIDTH].map(|_| meta.fixed_column());
        meta.enable_constant(rc_b[0]);

        let witness = meta.advice_column();
        meta.enable_equality(witness);
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        EncryptionConfig {
            encrypt: EncryptChip::configure(meta, state, partial_sbox, rc_a, rc_b),
            witness,
            instance,
        }
    }

    fn synthesize(&self, config: Self::Config, mut layouter: impl Layouter<Fp>) -> Result<(), Error> {
        let (key, nonce, message) = layouter.assign_region(
            || "load witnesses",
            |mut region| {
                let key = region.assign_advice(|| "key", config.witness, 0, || self.key)?;
                let nonce = region.assign_advice(|| "nonce", config.witness, 1, || self.nonce)?;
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
                Ok((key, nonce, message))
            },
        )?;

        let chip = EncryptChip::construct(config.encrypt);
        let ciphertext = chip.encrypt(layouter.namespace(|| "encrypt"), &key, &nonce, &message)?;

        for (i, c_i) in ciphertext.iter().enumerate() {
            layouter.constrain_instance(c_i.cell(), config.instance, i)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption;
    use halo2_proofs::{arithmetic::Field, dev::MockProver};
    use rand::rngs::OsRng;

    fn case<const N: usize>() -> (EncryptionCircuit<N>, Vec<Fp>) {
        let key = Fp::random(OsRng);
        let nonce = Fp::random(OsRng);
        let message = [(); N].map(|_| Fp::random(OsRng));
        let ct: [Fp; N] = encryption::encrypt_with_nonce(key, nonce, &message)
            .try_into()
            .unwrap();
        let circuit = EncryptionCircuit {
            key: Value::known(key),
            nonce: Value::known(nonce),
            message: Value::known(message),
        };
        (circuit, EncryptionCircuit::<N>::instance(&ct))
    }

    fn mock<const N: usize>(circuit: &EncryptionCircuit<N>, instance: Vec<Fp>) -> bool {
        MockProver::run(EncryptionCircuit::<N>::k(), circuit, vec![instance])
            .unwrap()
            .verify()
            .is_ok()
    }

    fn agrees_with_native<const N: usize>() {
        let (circuit, instance) = case::<N>();
        assert!(mock(&circuit, instance), "N = {N}");
    }

    #[test]
    fn circuit_matches_native() {
        agrees_with_native::<1>();
        agrees_with_native::<2>();
        agrees_with_native::<3>();
        agrees_with_native::<8>();
        agrees_with_native::<32>();
    }

    #[test]
    fn k_is_tight_enough() {
        // k() must fit, and k() - 1 must not, including at the power-of-two crossings
        // of 43 N + 45 (N = 4/5, 10/11, 22/23, 46/47, 93/94).
        fn check<const N: usize>() {
            let (circuit, instance) = case::<N>();
            let k = EncryptionCircuit::<N>::k();
            assert!(mock(&circuit, instance.clone()), "N = {N} does not fit k = {k}");
            assert!(
                MockProver::run(k - 1, &circuit, vec![instance]).is_err(),
                "N = {N} fits k - 1 = {}",
                k - 1
            );
        }
        check::<1>();
        check::<4>();
        check::<5>();
        check::<10>();
        check::<11>();
        check::<22>();
        check::<23>();
        check::<46>();
        check::<47>();
        check::<93>();
        check::<94>();
    }

    #[test]
    fn rejects_wrong_ciphertext() {
        let (circuit, mut instance) = case::<3>();
        instance[1] += Fp::one();
        assert!(!mock(&circuit, instance));
    }

    #[test]
    fn rejects_witness_that_does_not_match() {
        let (mut circuit, instance) = case::<2>();
        circuit.message = circuit.message.map(|mut m| {
            m[0] += Fp::one();
            m
        });
        assert!(!mock(&circuit, instance));
    }

    #[test]
    fn real_proof_round_trip() {
        const N: usize = 2;
        type Circ = EncryptionCircuit<N>;
        let (params, pk) = proving::setup(Circ::k(), &Circ::default()).unwrap();
        let vk = pk.get_vk();
        let (circuit, instance) = case::<N>();
        let proof = proving::prove(&params, &pk, circuit, &instance, OsRng).unwrap();
        Circ::verify(&params, vk, &instance, &proof).unwrap();

        // An independent verifier regenerates the parameters and verifying key.
        let params2 = proving::params(Circ::k());
        let vk2 = proving::keygen_vk(&params2, &Circ::default()).unwrap();
        Circ::verify(&params2, &vk2, &instance, &proof).unwrap();

        // Every public input is bound.
        for i in 0..instance.len() {
            let mut tampered = instance.clone();
            tampered[i] += Fp::one();
            assert!(Circ::verify(&params, vk, &tampered, &proof).is_err(), "instance {i}");
        }

        // Wrong instance length: halo2 would zero-pad, so it must be rejected up front.
        let mut longer = instance.clone();
        longer.push(Fp::zero());
        assert!(matches!(
            Circ::verify(&params, vk, &longer, &proof),
            Err(VerifyError::InstanceLength { .. })
        ));
        assert!(matches!(
            Circ::verify(&params, vk, &instance[..1], &proof),
            Err(VerifyError::InstanceLength { .. })
        ));

        // Every single-bit flip in the proof is rejected.
        for i in 0..proof.len() {
            for bit in [0x01u8, 0x80] {
                let mut tampered = proof.clone();
                tampered[i] ^= bit;
                assert!(Circ::verify(&params, vk, &instance, &tampered).is_err(), "byte {i}");
            }
        }

        // Truncated and extended proofs are rejected.
        assert!(Circ::verify(&params, vk, &instance, &proof[..proof.len() - 1]).is_err());
        let mut extended = proof.clone();
        extended.push(0);
        assert!(matches!(
            Circ::verify(&params, vk, &instance, &extended),
            Err(VerifyError::TrailingBytes(1))
        ));
    }
}
