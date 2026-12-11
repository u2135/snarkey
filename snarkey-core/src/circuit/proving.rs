//! Real proving and verification (IPA over Vesta, no trusted setup).
//!
//! Verification needs only the parameters, the verifying key, the public inputs and the
//! proof bytes: never a secret key or a witness. Parameters are transparent and
//! deterministic in `k`, so a verifier regenerates them and the verifying key from the
//! circuit shape alone.

use std::{fmt, io, marker::PhantomData};

use halo2_proofs::{
    circuit::Value,
    pasta::{vesta, Fp},
    plonk::{
        self, create_proof, verify_proof, Advice, Any, Assigned, Assignment, Circuit, Column,
        ConstraintSystem, Fixed, FloorPlanner, Instance, ProvingKey, Selector, SingleVerifier,
        VerifyingKey,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255, Transcript},
};
use rand::CryptoRng;

/// Why proving or verification failed.
#[derive(Debug)]
pub enum Error {
    /// The public inputs do not have the length the circuit expects. Trailing zeros do not
    /// change halo2's instance commitment, so without this check `[c]` and `[c, 0]` would
    /// both verify.
    InstanceLength { expected: usize, got: usize },
    /// The proof verified but had bytes left over. Without this check one proof would
    /// have unboundedly many valid encodings.
    TrailingBytes(usize),
    /// The proof does not verify for these public inputs (halo2's reason attached).
    InvalidProof(plonk::Error),
    /// An error from halo2 during key generation or proving: a circuit that does not
    /// fit, a witness that cannot be synthesized.
    Plonk(plonk::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InstanceLength { expected, got } => {
                write!(f, "expected {expected} public inputs, got {got}")
            }
            Self::TrailingBytes(n) => write!(f, "{n} trailing bytes after the proof"),
            Self::InvalidProof(e) => write!(f, "invalid proof: {e}"),
            Self::Plonk(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidProof(e) | Self::Plonk(e) => Some(e),
            _ => None,
        }
    }
}

impl From<plonk::Error> for Error {
    fn from(e: plonk::Error) -> Self {
        Self::Plonk(e)
    }
}

fn check_instance_len(expected: usize, instance: &[Fp]) -> Result<(), Error> {
    if instance.len() == expected {
        Ok(())
    } else {
        Err(Error::InstanceLength {
            expected,
            got: instance.len(),
        })
    }
}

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
) -> Result<u32, Error> {
    let mut cs = ConstraintSystem::default();
    let config = C::configure(&mut cs);
    let constants = constants(&config);
    let mut counter = RowCounter { max_row: None };
    C::FloorPlanner::synthesize(&mut counter, circuit, config, constants)?;
    let used = counter.max_row.map_or(0, |m| m + 1);
    let needed = (used + cs.blinding_factors() + 1).max(cs.minimum_rows());
    Ok(needed.next_power_of_two().trailing_zeros())
}

/// Parameters and proving key for the circuit type `C`, generated together so they always
/// match (a mismatch would make halo2 panic). Typed by circuit, so keys for one circuit
/// (for example one message length) cannot be used with another.
pub struct ProverKeys<C> {
    params: Params<vesta::Affine>,
    pk: ProvingKey<vesta::Affine>,
    _circuit: PhantomData<fn() -> C>,
}

/// Parameters and verifying key for the circuit type `C`. Needs no secret: the
/// parameters are transparent and deterministic in `k`, so any verifier regenerates them.
pub struct VerifierKeys<C> {
    params: Params<vesta::Affine>,
    vk: VerifyingKey<vesta::Affine>,
    _circuit: PhantomData<fn() -> C>,
}

impl<C> Clone for ProverKeys<C> {
    fn clone(&self) -> Self {
        Self {
            params: self.params.clone(),
            pk: self.pk.clone(),
            _circuit: PhantomData,
        }
    }
}

impl<C> Clone for VerifierKeys<C> {
    fn clone(&self) -> Self {
        Self {
            params: self.params.clone(),
            vk: self.vk.clone(),
            _circuit: PhantomData,
        }
    }
}

impl<C> fmt::Debug for ProverKeys<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProverKeys").field("k", &self.params.k()).finish_non_exhaustive()
    }
}

impl<C> fmt::Debug for VerifierKeys<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifierKeys").field("k", &self.params.k()).finish_non_exhaustive()
    }
}

impl<C: Circuit<Fp>> ProverKeys<C> {
    /// Generates parameters and keys for `C` at `2^k` rows. `circuit` may carry no
    /// witnesses. Fails with `NotEnoughRowsAvailable` if `k` is too small (see
    /// [`min_k`]).
    pub fn generate(k: u32, circuit: &C) -> Result<Self, Error> {
        let params = Params::new(k);
        let vk = plonk::keygen_vk(&params, circuit)?;
        let pk = plonk::keygen_pk(&params, vk, circuit)?;
        Ok(Self {
            params,
            pk,
            _circuit: PhantomData,
        })
    }

    /// `k`: the circuit has `2^k` rows.
    pub fn k(&self) -> u32 {
        self.params.k()
    }

    /// The matching verifier keys.
    pub fn verifier(&self) -> VerifierKeys<C> {
        VerifierKeys {
            params: self.params.clone(),
            vk: self.pk.get_vk().clone(),
            _circuit: PhantomData,
        }
    }
}

impl<C: Circuit<Fp>> VerifierKeys<C> {
    /// Generates parameters and the verifying key for `C` at `2^k` rows.
    pub fn generate(k: u32, circuit: &C) -> Result<Self, Error> {
        let params = Params::new(k);
        let vk = plonk::keygen_vk(&params, circuit)?;
        Ok(Self {
            params,
            vk,
            _circuit: PhantomData,
        })
    }

    /// `k`: the circuit has `2^k` rows.
    pub fn k(&self) -> u32 {
        self.params.k()
    }

    /// The verifying key's digest: the field element halo2 hashes into the transcript of
    /// every proof for this key, so a proof verifies only against a key with the same
    /// digest. It is a BLAKE2b hash of the key's pinned form (the evaluation domain, the
    /// constraint system, and the fixed and permutation commitments, which also depend
    /// on the parameters), so it changes whenever the key halo2 derives from the circuit
    /// does, even for a rewrite that proves the same statement.
    ///
    /// It covers the key, not the verifier: with the same snarkey and halo2 versions, two
    /// verifiers with the same digest accept the same proofs. Pinning it in tests catches
    /// a change, to the circuit or to how halo2 describes it, that would invalidate
    /// existing proofs.
    pub fn digest(&self) -> Fp {
        let mut capture = DigestCapture::default();
        self.vk
            .hash_into(&mut capture)
            .expect("the capturing transcript does not fail");
        match (capture.scalars.as_slice(), capture.points) {
            ([digest], 0) => *digest,
            _ => panic!("VerifyingKey::hash_into no longer writes exactly one scalar"),
        }
    }
}

/// A transcript that records what a verifying key hashes into it. halo2 keeps the key's
/// digest private but writes it with `common_scalar`.
#[derive(Default)]
struct DigestCapture {
    scalars: Vec<Fp>,
    points: usize,
}

impl Transcript<vesta::Affine, Challenge255<vesta::Affine>> for DigestCapture {
    fn squeeze_challenge(&mut self) -> Challenge255<vesta::Affine> {
        // A made-up challenge would make the digest silently wrong; fail instead.
        unreachable!("VerifyingKey::hash_into squeezed a challenge")
    }

    fn common_point(&mut self, _: vesta::Affine) -> io::Result<()> {
        self.points += 1;
        Ok(())
    }

    fn common_scalar(&mut self, scalar: Fp) -> io::Result<()> {
        self.scalars.push(scalar);
        Ok(())
    }
}

/// Proves `circuit` against the public inputs in its single instance column, which must
/// have exactly `expected_instance_len` elements.
///
/// This does not check that the witness satisfies the circuit for these public inputs:
/// if it does not, it returns `Ok` with a proof that fails verification. Run
/// `MockProver` first when debugging.
pub fn prove<C: Circuit<Fp>>(
    keys: &ProverKeys<C>,
    expected_instance_len: usize,
    circuit: C,
    instance: &[Fp],
    rng: impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    check_instance_len(expected_instance_len, instance)?;
    let mut transcript = Blake2bWrite::<_, _, Challenge255<_>>::init(vec![]);
    create_proof(&keys.params, &keys.pk, &[circuit], &[&[instance]], rng, &mut transcript)?;
    Ok(transcript.finalize())
}

/// Verifies `proof` against the public inputs, which must have exactly
/// `expected_instance_len` elements, and rejects trailing bytes.
pub fn verify<C: Circuit<Fp>>(
    keys: &VerifierKeys<C>,
    expected_instance_len: usize,
    instance: &[Fp],
    proof: &[u8],
) -> Result<(), Error> {
    check_instance_len(expected_instance_len, instance)?;
    let mut rest = proof;
    let strategy = SingleVerifier::new(&keys.params);
    let mut transcript = Blake2bRead::<_, _, Challenge255<_>>::init(&mut rest);
    verify_proof(&keys.params, &keys.vk, strategy, &[&[instance]], &mut transcript)
        .map_err(Error::InvalidProof)?;
    if !rest.is_empty() {
        return Err(Error::TrailingBytes(rest.len()));
    }
    Ok(())
}
