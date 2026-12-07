//! In-circuit encryption gadget.
//!
//! Given cells for a key, a nonce and a message `m_0..m_{n-1}`, the gadget constrains a
//! Poseidon duplex sponge with an authentication tag (`P` = the `P128Pow5T3`
//! permutation, state `[rate_0, rate_1, capacity]`):
//!
//! ```text
//! state = P([key, nonce, 2^128 + n])
//! for each block of up to two elements, j = 0, 1:
//!     c = m + state[j];  state[j] = c
//!   state = P(state)
//! tag = state[0]
//! ```
//!
//! The capacity element is a constant fixed by the verifying key; it separates this
//! domain from the `ConstantLength` hashes and binds the length. This costs
//! `ceil(n / 2) + 1` permutations. [`crate::encryption`] computes the same natively.
//!
//! The gadget takes the caller's own cells, so an outer circuit passes in the very cells
//! it constrains elsewhere, and gets back the ciphertext and tag cells to expose or
//! constrain. The gadget does not decide what is public: that is the caller's job. The
//! tag cell must be constrained to a public input along with the ciphertext: otherwise
//! the published tag is unbound, a prover can publish a wrong one, and the recipient's
//! tag check then refuses to decrypt.

use halo2_gadgets::poseidon::{
    primitives::{ConstantLength, P128Pow5T3},
    Hash, PoseidonInstructions, Pow5Chip, Pow5Config, StateWord,
};
use halo2_proofs::{
    circuit::{AssignedCell, Layouter},
    pasta::Fp,
    plonk::{Advice, Column, ConstraintSystem, Error, Fixed},
};

use super::add_chip::{AddChip, AddConfig};
use crate::encryption::encryption_capacity;

pub use crate::encryption::{RATE, WIDTH};

/// Ciphertext cells and the tag cell returned by [`EncryptChip::encrypt`].
pub type EncryptedCells = (Vec<AssignedCell<Fp, Fp>>, AssignedCell<Fp, Fp>);

/// Configuration of [`EncryptChip`].
#[derive(Clone, Debug)]
pub struct EncryptConfig {
    poseidon: Pow5Config<Fp, WIDTH, RATE>,
    add: AddConfig,
    constant_column: Column<Advice>,
}

/// Chip constraining the duplex-sponge encryption described in the module documentation.
#[derive(Clone, Debug)]
pub struct EncryptChip {
    config: EncryptConfig,
}

impl EncryptChip {
    /// Configures the chip on the given columns.
    ///
    /// Requirement: the caller has enabled a fixed column with `meta.enable_constant`.
    /// The Poseidon hash's initial state and the encryption capacity element are loaded
    /// as constants, so they are fixed by the verifying key; without it, keygen fails
    /// with `NotEnoughColumnsForConstants`. Cells passed to [`EncryptChip::encrypt`] must live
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
            constant_column: state[0],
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

    /// One `P128Pow5T3` permutation of `state`.
    fn permute(
        chip: &Pow5Chip<Fp, WIDTH, RATE>,
        layouter: &mut impl Layouter<Fp>,
        state: &[StateWord<Fp>; WIDTH],
    ) -> Result<[StateWord<Fp>; WIDTH], Error> {
        <Pow5Chip<Fp, WIDTH, RATE> as PoseidonInstructions<Fp, P128Pow5T3, WIDTH, RATE>>::permute(
            chip, layouter, state,
        )
    }

    /// Constrains the duplex-sponge encryption of `message`; returns the ciphertext
    /// cells and the tag cell. Expose the tag with the ciphertext (see the module
    /// documentation).
    pub fn encrypt(
        &self,
        mut layouter: impl Layouter<Fp>,
        key: &AssignedCell<Fp, Fp>,
        nonce: &AssignedCell<Fp, Fp>,
        message: &[AssignedCell<Fp, Fp>],
    ) -> Result<EncryptedCells, Error> {
        let poseidon = Pow5Chip::construct(self.config.poseidon.clone());
        let add = AddChip::construct(self.config.add.clone());

        let capacity = layouter.assign_region(
            || "capacity",
            |mut region| {
                region.assign_advice_from_constant(
                    || "capacity 2^128 + n",
                    self.config.constant_column,
                    0,
                    encryption_capacity(message.len()),
                )
            },
        )?;
        let initial: [StateWord<Fp>; WIDTH] = [key.clone().into(), nonce.clone().into(), capacity.into()];
        let mut state = Self::permute(&poseidon, &mut layouter.namespace(|| "P(key, nonce, cap)"), &initial)?;

        let mut ciphertext = Vec::with_capacity(message.len());
        for (b, block) in message.chunks(RATE).enumerate() {
            for (j, m) in block.iter().enumerate() {
                let keystream: AssignedCell<Fp, Fp> = state[j].clone().into();
                let c = add.add(&mut layouter.namespace(|| format!("c {}", RATE * b + j)), m, &keystream)?;
                state[j] = c.clone().into();
                ciphertext.push(c);
            }
            state = Self::permute(&poseidon, &mut layouter.namespace(|| format!("P after block {b}")), &state)?;
        }
        let tag: AssignedCell<Fp, Fp> = state[0].clone().into();
        Ok((ciphertext, tag))
    }
}
