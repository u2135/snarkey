//! Real proving and verification (IPA over Vesta, no trusted setup).
//!
//! Verification needs only the parameters, the verifying key, the public inputs and the
//! proof bytes: never a secret key or a witness. Parameters are transparent and
//! deterministic in `k`, so a verifier regenerates them and the verifying key from the
//! circuit shape alone.

use std::fmt;

use halo2_proofs::{
    circuit::Value,
    pasta::{vesta, Fp},
    plonk::{
        self, create_proof, verify_proof, Advice, Any, Assigned, Assignment, Circuit, Column,
        ConstraintSystem, Fixed, FloorPlanner, Instance, ProvingKey, Selector, SingleVerifier,
        VerifyingKey,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use rand::{CryptoRng, RngCore};

/// Why a proof was rejected.
#[derive(Debug)]
pub enum VerifyError {
    /// The public inputs do not have the length the circuit expects. halo2 zero-pads the
    /// instance column, so without this check `[c]` and `[c, 0]` would both verify.
    InstanceLength { expected: usize, got: usize },
    /// The proof verified but had bytes left over. Without this check one proof would
    /// have unboundedly many valid encodings.
    TrailingBytes(usize),
    /// The proof is invalid for these public inputs.
    Proof(plonk::Error),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InstanceLength { expected, got } => {
                write!(f, "expected {expected} public inputs, got {got}")
            }
            Self::TrailingBytes(n) => write!(f, "{n} trailing bytes after the proof"),
            Self::Proof(e) => write!(f, "invalid proof: {e:?}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Records the highest row the floor planner touches; assigns nothing.
struct RowCounter {
    max_row: Option<usize>,
}

impl RowCounter {
    fn touch(&mut self, row: usize) {
        self.max_row = Some(self.max_row.map_or(row, |m| m.max(row)));
    }
}

impl Assignment<Fp> for RowCounter {
    fn enter_region<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
    }

    fn exit_region(&mut self) {}

    fn enable_selector<A, AR>(&mut self, _: A, _: &Selector, row: usize) -> Result<(), plonk::Error>
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        self.touch(row);
        Ok(())
    }

    fn query_instance(&self, _: Column<Instance>, _: usize) -> Result<Value<Fp>, plonk::Error> {
        Ok(Value::unknown())
    }

    fn assign_advice<V, VR, A, AR>(
        &mut self,
        _: A,
        _: Column<Advice>,
        row: usize,
        _: V,
    ) -> Result<(), plonk::Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Assigned<Fp>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        self.touch(row);
        Ok(())
    }

    fn assign_fixed<V, VR, A, AR>(
        &mut self,
        _: A,
        _: Column<Fixed>,
        row: usize,
        _: V,
    ) -> Result<(), plonk::Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Assigned<Fp>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        self.touch(row);
        Ok(())
    }

    fn copy(&mut self, _: Column<Any>, l: usize, _: Column<Any>, r: usize) -> Result<(), plonk::Error> {
        self.touch(l);
        self.touch(r);
        Ok(())
    }

    fn fill_from_row(&mut self, _: Column<Fixed>, _: usize, _: Value<Assigned<Fp>>) -> Result<(), plonk::Error> {
        // Fills unused table rows with a default; does not extend the layout.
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

/// Smallest `k` such that `circuit` fits in `2^k` rows, found by laying it out with its
/// own floor planner (no witnesses needed) and adding the rows halo2 reserves for
/// blinding.
///
/// `constants` must return the fixed columns the circuit passed to
/// `meta.enable_constant`, in the same order (halo2 does not expose them).
pub fn min_k<C: Circuit<Fp>>(
    circuit: &C,
    constants: impl FnOnce(&C::Config) -> Vec<Column<Fixed>>,
) -> Result<u32, plonk::Error> {
    let mut cs = ConstraintSystem::default();
    let config = C::configure(&mut cs);
    let constants = constants(&config);
    let mut counter = RowCounter { max_row: None };
    C::FloorPlanner::synthesize(&mut counter, circuit, config, constants)?;
    let used = counter.max_row.map_or(0, |m| m + 1);
    let needed = (used + cs.blinding_factors() + 1).max(cs.minimum_rows());
    Ok(needed.next_power_of_two().trailing_zeros())
}

/// Transparent commitment parameters for circuits of `2^k` rows.
pub fn params(k: u32) -> Params<vesta::Affine> {
    Params::new(k)
}

/// Verifying key for a circuit shape. `circuit` may carry no witnesses.
pub fn keygen_vk<C: Circuit<Fp>>(
    params: &Params<vesta::Affine>,
    circuit: &C,
) -> Result<VerifyingKey<vesta::Affine>, plonk::Error> {
    plonk::keygen_vk(params, circuit)
}

/// Proving key for a circuit shape. `circuit` may carry no witnesses.
pub fn keygen_pk<C: Circuit<Fp>>(
    params: &Params<vesta::Affine>,
    vk: VerifyingKey<vesta::Affine>,
    circuit: &C,
) -> Result<ProvingKey<vesta::Affine>, plonk::Error> {
    plonk::keygen_pk(params, vk, circuit)
}

/// Parameters and proving key in one call (the verifying key is `pk.get_vk()`).
pub fn setup<C: Circuit<Fp>>(
    k: u32,
    circuit: &C,
) -> Result<(Params<vesta::Affine>, ProvingKey<vesta::Affine>), plonk::Error> {
    let params = params(k);
    let vk = keygen_vk(&params, circuit)?;
    let pk = keygen_pk(&params, vk, circuit)?;
    Ok((params, pk))
}

/// Proves `circuit` against the public inputs in its single instance column.
///
/// This does not check that the witness satisfies the circuit for these public inputs:
/// if it does not, it returns `Ok` with a proof that fails verification. Run
/// `MockProver` first when debugging.
pub fn prove<C: Circuit<Fp>>(
    params: &Params<vesta::Affine>,
    pk: &ProvingKey<vesta::Affine>,
    circuit: C,
    instance: &[Fp],
    rng: impl RngCore + CryptoRng,
) -> Result<Vec<u8>, plonk::Error> {
    let mut transcript = Blake2bWrite::<_, _, Challenge255<_>>::init(vec![]);
    create_proof(params, pk, &[circuit], &[&[instance]], rng, &mut transcript)?;
    Ok(transcript.finalize())
}

/// Verifies `proof` against the public inputs, which must have exactly
/// `expected_instance_len` elements, and rejects trailing bytes.
pub fn verify(
    params: &Params<vesta::Affine>,
    vk: &VerifyingKey<vesta::Affine>,
    expected_instance_len: usize,
    instance: &[Fp],
    proof: &[u8],
) -> Result<(), VerifyError> {
    if instance.len() != expected_instance_len {
        return Err(VerifyError::InstanceLength {
            expected: expected_instance_len,
            got: instance.len(),
        });
    }
    let mut rest = proof;
    let strategy = SingleVerifier::new(params);
    let mut transcript = Blake2bRead::<_, _, Challenge255<_>>::init(&mut rest);
    verify_proof(params, vk, strategy, &[&[instance]], &mut transcript)
        .map_err(VerifyError::Proof)?;
    if !rest.is_empty() {
        return Err(VerifyError::TrailingBytes(rest.len()));
    }
    Ok(())
}
