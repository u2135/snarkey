//! The gadget used from an outer circuit, and known-answer vectors.

use group::ff::PrimeField;
use halo2_proofs::{
    arithmetic::Field,
    circuit::{Layouter, SimpleFloorPlanner, Value},
    dev::MockProver,
    pasta::Fp,
    plonk::{Advice, Any, Circuit, Column, ConstraintSystem, Error, Fixed, Instance, Selector},
    poly::Rotation,
};
use snarkey_core::os_rng;
use snarkey_core::circuit::{
    gadget::{EncryptChip, EncryptConfig},
    proving,
};
use snarkey_core::encryption::{decrypt, encrypt_with_nonce, hash2};

/// Parses a big-endian hex field element as printed by `Fp`'s `Debug`.
fn fp(hex: &str) -> Fp {
    let hex = hex.trim_start_matches("0x");
    let mut repr = [0u8; 32];
    for (i, byte) in repr.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * (31 - i)..2 * (31 - i) + 2], 16).unwrap();
    }
    Fp::from_repr(repr).unwrap()
}

#[test]
fn known_answer_vectors() {
    // P128Pow5T3, ConstantLength<2>.
    assert_eq!(
        hash2(Fp::one(), Fp::one()),
        fp("0x1bb082831132a30cd0278b0577fe687187292e82ba3bf39948977ee61ebfeb22")
    );
    // key = 1, nonce = 2, m = (3, 4, 5): duplex sponge, capacity 2^128 + 3.
    let (ciphertext, tag) =
        encrypt_with_nonce(Fp::from(1), Fp::from(2), &[Fp::from(3), Fp::from(4), Fp::from(5)]);
    assert_eq!(
        ciphertext,
        vec![fp("0x35a24adb935c7bb7e1c3d107a80bfa545689bc8bcaba3f137c3f65f4da8e8a97"), fp("0x35e039909bfcb68a49b00bd58c279cb9368dbdd79643243c142a7a12d7affb5c"), fp("0x177c4d3e200200e3ed6d898c3b44c9fbcf0c67e02b9d88bdf124927c1b19d549")]
    );
    assert_eq!(tag, fp("0x30c43fb4c70dcd924b93ef0832d4e24871ccef5765890fd5fc297c285b6679d4"));
    assert_eq!(
        decrypt(Fp::from(1), Fp::from(2), &ciphertext, tag),
        Some(vec![Fp::from(3), Fp::from(4), Fp::from(5)])
    );
}

/// An outer circuit with its own gate `x2 = x^2`. It encrypts the constrained cells `x`
/// and `x2` under one key, encrypts `x2` again under a second key, and exposes a key
/// commitment made with the gadget's hash. Public inputs, in one instance column:
/// `[nonce, H(key, key), c(x), c(x2), tag, c'(x2), tag']`.
#[derive(Clone, Debug)]
struct OuterConfig {
    encrypt: EncryptConfig,
    witness: Column<Advice>,
    square: Selector,
    instance: Column<Instance>,
    constants: Column<Fixed>,
}

#[derive(Clone, Debug, Default)]
struct Outer<const CONSTANTS: bool, const EQUALITY: bool> {
    key: Value<Fp>,
    key2: Value<Fp>,
    nonce: Value<Fp>,
    x: Value<Fp>,
}

impl<const CONSTANTS: bool, const EQUALITY: bool> Circuit<Fp> for Outer<CONSTANTS, EQUALITY> {
    type Config = OuterConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> OuterConfig {
        let state = [(); 3].map(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a = [(); 3].map(|_| meta.fixed_column());
        let rc_b = [(); 3].map(|_| meta.fixed_column());
        if CONSTANTS {
            meta.enable_constant(rc_b[0]);
        }
        let witness = meta.advice_column();
        if EQUALITY {
            meta.enable_equality(witness);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        let square = meta.selector();
        meta.create_gate("x2 = x^2", |meta| {
            let q = meta.query_selector(square);
            let x = meta.query_advice(witness, Rotation::cur());
            let x2 = meta.query_advice(witness, Rotation::next());
            vec![q * (x.clone() * x - x2)]
        });

        OuterConfig {
            encrypt: EncryptChip::configure(meta, state, partial_sbox, rc_a, rc_b),
            witness,
            square,
            instance,
            constants: rc_b[0],
        }
    }

    fn synthesize(&self, config: OuterConfig, mut layouter: impl Layouter<Fp>) -> Result<(), Error> {
        let (key, key2, nonce, x, x2) = layouter.assign_region(
            || "witnesses",
            |mut region| {
                config.square.enable(&mut region, 3)?;
                let w = config.witness;
                Ok((
                    region.assign_advice(|| "key", w, 0, || self.key)?,
                    region.assign_advice(|| "key2", w, 1, || self.key2)?,
                    region.assign_advice(|| "nonce", w, 2, || self.nonce)?,
                    region.assign_advice(|| "x", w, 3, || self.x)?,
                    region.assign_advice(|| "x2", w, 4, || self.x.map(|x| x * x))?,
                ))
            },
        )?;

        let chip = EncryptChip::construct(config.encrypt);
        let commitment = chip.hash2(layouter.namespace(|| "commitment"), &key, &key)?;
        let (ct1, tag1) = chip.encrypt(layouter.namespace(|| "enc 1"), &key, &nonce, &[x, x2.clone()])?;
        let (ct2, tag2) = chip.encrypt(layouter.namespace(|| "enc 2"), &key2, &nonce, &[x2])?;

        layouter.constrain_instance(nonce.cell(), config.instance, 0)?;
        layouter.constrain_instance(commitment.cell(), config.instance, 1)?;
        let public = ct1.iter().chain([&tag1]).chain(&ct2).chain([&tag2]);
        for (i, c) in public.enumerate() {
            layouter.constrain_instance(c.cell(), config.instance, 2 + i)?;
        }
        Ok(())
    }
}

/// Checked against `proving::min_k` in `gadget_composes_into_outer_circuit`.
const OUTER_K: u32 = 8;

fn push_sealed(instance: &mut Vec<Fp>, (ciphertext, tag): (Vec<Fp>, Fp)) {
    instance.extend(ciphertext);
    instance.push(tag);
}
/// `[nonce, H(key, key), c(x), c(x2), tag, c'(x2), tag']`.
const OUTER_INSTANCE_LEN: usize = 7;

fn outer_case<const C: bool, const E: bool>() -> (Outer<C, E>, Vec<Fp>, Fp) {
    let (key, key2, nonce, x) = (
        Fp::random(&mut os_rng()),
        Fp::random(&mut os_rng()),
        Fp::random(&mut os_rng()),
        Fp::random(&mut os_rng()),
    );
    let mut instance = vec![nonce, hash2(key, key)];
    push_sealed(&mut instance, encrypt_with_nonce(key, nonce, &[x, x * x]));
    push_sealed(&mut instance, encrypt_with_nonce(key2, nonce, &[x * x]));
    let circuit = Outer {
        key: Value::known(key),
        key2: Value::known(key2),
        nonce: Value::known(nonce),
        x: Value::known(x),
    };
    (circuit, instance, x)
}

#[test]
fn gadget_composes_into_outer_circuit() {
    let (circuit, instance, _) = outer_case::<true, true>();
    assert_eq!(
        MockProver::run(OUTER_K, &circuit, vec![instance.clone()]).unwrap().verify(),
        Ok(())
    );
    for i in 0..instance.len() {
        let mut tampered = instance.clone();
        tampered[i] += Fp::one();
        let prover = MockProver::run(OUTER_K, &circuit, vec![tampered]).unwrap();
        assert!(prover.verify().is_err(), "instance {i}");
    }

    let keys = proving::ProverKeys::generate(OUTER_K, &Outer::<true, true>::default()).unwrap();
    let proof = proving::prove(&keys, OUTER_INSTANCE_LEN, circuit, &instance, os_rng()).unwrap();
    proving::verify(&keys.verifier(), OUTER_INSTANCE_LEN, &instance, &proof).unwrap();
    assert_eq!(
        proving::min_k(&Outer::<true, true>::default(), |config| vec![config.constants]).unwrap(),
        OUTER_K
    );
}

#[test]
fn outer_constraint_reaches_the_ciphertext() {
    // A witness that breaks the outer gate (x2 != x^2) but encrypts consistently fails:
    // the gadget's message cells are the outer circuit's cells.
    let (mut circuit, _, x) = outer_case::<true, true>();
    let (key, key2, nonce) = (Fp::random(&mut os_rng()), Fp::random(&mut os_rng()), Fp::random(&mut os_rng()));
    circuit.key = Value::known(key);
    circuit.key2 = Value::known(key2);
    circuit.nonce = Value::known(nonce);
    let fake_x2 = x * x + Fp::one();
    let mut instance = vec![nonce, hash2(key, key)];
    push_sealed(&mut instance, encrypt_with_nonce(key, nonce, &[x, fake_x2]));
    push_sealed(&mut instance, encrypt_with_nonce(key2, nonce, &[fake_x2]));
    let prover = MockProver::run(OUTER_K, &circuit, vec![instance]).unwrap();
    assert!(prover.verify().is_err());
}

#[test]
fn missing_constant_column_fails_loudly() {
    let (circuit, instance, _) = outer_case::<false, true>();
    let mock = MockProver::run(OUTER_K, &circuit, vec![instance]);
    assert!(matches!(mock, Err(Error::NotEnoughColumnsForConstants)), "{mock:?}");
    let keygen = proving::ProverKeys::generate(OUTER_K, &Outer::<false, true>::default());
    assert!(matches!(keygen, Err(proving::Error::Plonk(Error::NotEnoughColumnsForConstants))));
}

#[test]
fn missing_equality_on_caller_column_fails_loudly() {
    let (circuit, instance, _) = outer_case::<true, false>();
    let mock = MockProver::run(OUTER_K, &circuit, vec![instance]);
    assert!(matches!(mock, Err(Error::ColumnNotInPermutation(c)) if c.column_type() == &Any::Advice), "{mock:?}");
}
