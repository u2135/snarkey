//! In-circuit encryption gadget.
//!
//! Given cells for a key, a nonce and a message `m_0..m_{n-1}`, the gadget constrains
//!
//! ```text
//! seed  = H(key, nonce)
//! pad_i = H(seed, i)          for i = 0..n
//! c_i   = m_i + pad_i
//! ```
//!
//! where `H` is Poseidon (`P128Pow5T3`, `ConstantLength<2>`). The same scheme is used for
//! every `n`, including `n = 1`.
//!
//! The gadget takes the caller's own cells, so an outer circuit passes in the very cells
//! it constrains elsewhere, and gets back the ciphertext cells to expose or constrain.
//! The gadget does not decide what is public: that is the caller's job.

use halo2_gadgets::poseidon::{
    primitives::{ConstantLength, P128Pow5T3},
    Hash, Pow5Chip, Pow5Config,
};
use halo2_proofs::{
    circuit::{AssignedCell, Layouter},
    pasta::Fp,
    plonk::{Advice, Column, ConstraintSystem, Error, Fixed},
};

use super::add_chip::{AddChip, AddConfig, AddInstruction};

/// Poseidon width used by the gadget.
pub const WIDTH: usize = 3;
/// Poseidon rate used by the gadget.
pub const RATE: usize = 2;

/// Configuration of [`EncryptChip`].
#[derive(Clone, Debug)]
pub struct EncryptConfig {
    poseidon: Pow5Config<Fp, WIDTH, RATE>,
    add: AddConfig,
    counter: Column<Advice>,
}

/// Chip constraining `c_i = m_i + H(H(key, nonce), i)`.
#[derive(Clone, Debug)]
pub struct EncryptChip {
    config: EncryptConfig,
}

impl EncryptChip {
    /// Configures the chip on the given columns.
    ///
    /// Requirement: the caller has enabled a fixed column with `meta.enable_constant`.
    /// The Poseidon initial state and the counters `i` are loaded as constants, so they
    /// are fixed by the verifying key; without it, keygen fails with
    /// `NotEnoughColumnsForConstants`. Cells passed to [`EncryptChip::encrypt`] must live
    /// in equality-enabled columns. Equality is enabled here on the state columns
    /// (Pow5Chip also does this; it is repeated so the requirement is visible).
    pub fn configure(
        meta: &mut ConstraintSystem<Fp>,
        state: [Column<Advice>; WIDTH],
        partial_sbox: Column<Advice>,
        rc_a: [Column<Fixed>; WIDTH],
        rc_b: [Column<Fixed>; WIDTH],
    ) -> EncryptConfig {
        for column in state {
            meta.enable_equality(column);
        }
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial_sbox, rc_a, rc_b);
        let add = AddChip::configure(meta, state[0], state[1], state[2]);
        EncryptConfig {
            poseidon,
            add,
            counter: state[0],
        }
    }

    /// Constructs the chip from its configuration.
    pub fn construct(config: EncryptConfig) -> Self {
        Self { config }
    }

    /// Constrains and returns `H(a, b)`.
    pub fn hash2(
        &self,
        mut layouter: impl Layouter<Fp>,
        a: &AssignedCell<Fp, Fp>,
        b: &AssignedCell<Fp, Fp>,
    ) -> Result<AssignedCell<Fp, Fp>, Error> {
        let chip = Pow5Chip::construct(self.config.poseidon.clone());
        let hasher = Hash::<_, _, P128Pow5T3, ConstantLength<2>, WIDTH, RATE>::init(
            chip,
            layouter.namespace(|| "init"),
        )?;
        hasher.hash(layouter.namespace(|| "hash"), [a.clone(), b.clone()])
    }

    /// Constrains and returns the ciphertext cells `c_i = m_i + H(H(key, nonce), i)`.
    pub fn encrypt(
        &self,
        mut layouter: impl Layouter<Fp>,
        key: &AssignedCell<Fp, Fp>,
        nonce: &AssignedCell<Fp, Fp>,
        message: &[AssignedCell<Fp, Fp>],
    ) -> Result<Vec<AssignedCell<Fp, Fp>>, Error> {
        let seed = self.hash2(layouter.namespace(|| "seed"), key, nonce)?;
        let add = AddChip::construct(self.config.add.clone());

        message
            .iter()
            .enumerate()
            .map(|(i, m_i)| {
                let counter = layouter.assign_region(
                    || format!("counter {i}"),
                    |mut region| {
                        region.assign_advice_from_constant(
                            || "i",
                            self.config.counter,
                            0,
                            Fp::from(i as u64),
                        )
                    },
                )?;
                let pad = self.hash2(layouter.namespace(|| format!("pad {i}")), &seed, &counter)?;
                add.add(&mut layouter.namespace(|| format!("c {i}")), m_i, &pad)
            })
            .collect()
    }
}
