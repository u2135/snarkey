//! In-circuit Diffie-Hellman with the revoker's public key, on Pallas.
//!
//! Given a private scalar `r` (a cell holding a base field element, read as an integer)
//! and the revoker's public key `PK`, the gadget constrains
//!
//! ```text
//! R = [r] G           (G = the Pallas generator; R is published)
//! S = [r] PK
//! k = H(KDF_TAG, x(S))
//! ```
//!
//! [`crate::encryption`] computes the same values natively (`encrypt_to`, `decrypt_as`).
//!
//! The revoker recovers `S = [sk] R` and hence `k`. The same `r` cell feeds both
//! multiplications, so a prover cannot publish an `R` that does not match the key it
//! encrypted under. The identity is encoded as `(0, 0)`, so `r = 0` gives `R = S = O`
//! and `x(S) = 0`; that ciphertext is decryptable by anyone, which only hurts the prover
//! who chose it, and the revoker can still decrypt it.
//!
//! Variable-base multiplication needs halo2_gadgets 0.5.0 or later with
//! [`CircuitVersion::AnchoredBase`]: earlier versions had a soundness bug that let a
//! prover use a different base in the incomplete-addition loop.

mod generator_tables;

use group::{Curve, Group};
use halo2_gadgets::{
    ecc::{
        chip::{
            BaseFieldElem, EccChip, EccConfig, FixedPoint, FullScalar, ShortScalar, H,
        },
        CircuitVersion, FixedPointBaseField, FixedPoints, NonIdentityPoint, Point, ScalarVar,
    },
    utilities::lookup_range_check::{LookupRangeCheck, PallasLookupRangeCheckConfig},
};
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, Value},
    pasta::{pallas, Fp},
    plonk::{Advice, Column, ConstraintSystem, Error, Fixed, TableColumn},
};

use super::gadget::EncryptChip;
use crate::encryption::kdf_tag;

/// Number of bits per range-check lookup word (the table has `2^LOOKUP_K` rows). Taken
/// from the library: the ECC chip's range checks assume this table size.
const LOOKUP_K: usize = halo2_gadgets::sinsemilla::primitives::K;

/// The fixed bases used by the ECC chip: only the generator, multiplied by a base
/// field element. The full-width and short scalar kinds are uninhabited, so they cannot
/// be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhBases;

/// The Pallas generator, as a fixed base for multiplication by a base field element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhGenerator;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoFullScalarBase {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoShortScalarBase {}

impl FixedPoints<pallas::Affine> for DhBases {
    type FullScalar = NoFullScalarBase;
    type ShortScalar = NoShortScalarBase;
    type Base = DhGenerator;
}

/// The generator `G` of `R = [r] G`.
pub fn generator() -> pallas::Affine {
    pallas::Point::generator().to_affine()
}

impl FixedPoint<pallas::Affine> for DhGenerator {
    type FixedScalarKind = BaseFieldElem;

    fn generator(&self) -> pallas::Affine {
        generator()
    }

    fn u(&self) -> Vec<[[u8; 32]; H]> {
        generator_tables::GENERATOR_U.to_vec()
    }

    fn z(&self) -> Vec<u64> {
        generator_tables::GENERATOR_Z.to_vec()
    }
}

impl FixedPoint<pallas::Affine> for NoFullScalarBase {
    type FixedScalarKind = FullScalar;
    fn generator(&self) -> pallas::Affine {
        match *self {}
    }
    fn u(&self) -> Vec<[[u8; 32]; H]> {
        match *self {}
    }
    fn z(&self) -> Vec<u64> {
        match *self {}
    }
}

impl FixedPoint<pallas::Affine> for NoShortScalarBase {
    type FixedScalarKind = ShortScalar;
    fn generator(&self) -> pallas::Affine {
        match *self {}
    }
    fn u(&self) -> Vec<[[u8; 32]; H]> {
        match *self {}
    }
    fn z(&self) -> Vec<u64> {
        match *self {}
    }
}

/// The ECC chip specialised to [`DhBases`].
pub type DhEccChip = EccChip<DhBases>;
/// A Pallas point in the circuit.
pub type DhPoint = Point<pallas::Affine, DhEccChip>;
/// A Pallas point in the circuit, known not to be the identity.
pub type DhNonIdentityPoint = NonIdentityPoint<pallas::Affine, DhEccChip>;

/// Configuration of [`DhChip`].
#[derive(Clone, Debug)]
pub struct DhConfig {
    ecc: EccConfig<DhBases>,
    table: TableColumn,
    tag_column: Column<Advice>,
}

/// Chip deriving the encryption key from the revoker's public key.
#[derive(Clone, Debug)]
pub struct DhChip {
    config: DhConfig,
    ecc: DhEccChip,
}

impl DhChip {
    /// Configures the ECC chip and its range-check lookup on the given columns.
    ///
    /// Requirement: the caller has enabled a fixed column with `meta.enable_constant`.
    /// All ten advice columns become equality-enabled.
    pub fn configure(
        meta: &mut ConstraintSystem<Fp>,
        advices: [Column<Advice>; 10],
        lagrange_coeffs: [Column<Fixed>; 8],
        table: TableColumn,
    ) -> DhConfig {
        for column in advices {
            meta.enable_equality(column);
        }
        let range_check = PallasLookupRangeCheckConfig::configure(meta, advices[9], table);
        let ecc = DhEccChip::configure(meta, advices, lagrange_coeffs, range_check);
        DhConfig {
            ecc,
            table,
            tag_column: advices[0],
        }
    }

    /// Constructs the chip, always with the anchored-base (fixed) circuit version.
    pub fn construct(config: DhConfig) -> Self {
        let ecc = DhEccChip::construct(config.ecc.clone(), CircuitVersion::AnchoredBase);
        Self { config, ecc }
    }

    /// The underlying ECC chip, for witnessing points.
    pub fn ecc(&self) -> &DhEccChip {
        &self.ecc
    }

    /// Fills the `2^10`-row range-check table. Call once per circuit.
    pub fn load_table(&self, layouter: &mut impl Layouter<Fp>) -> Result<(), Error> {
        layouter.assign_table(
            || "range check table",
            |mut table| {
                for index in 0..(1usize << LOOKUP_K) {
                    table.assign_cell(
                        || "table_idx",
                        self.config.table,
                        index,
                        || Value::known(Fp::from(index as u64)),
                    )?;
                }
                Ok(())
            },
        )
    }

    /// Witnesses a public key, constrained to be on the curve and not the identity.
    pub fn witness_public_key(
        &self,
        layouter: impl Layouter<Fp>,
        pk: Value<pallas::Affine>,
    ) -> Result<DhNonIdentityPoint, Error> {
        NonIdentityPoint::new(self.ecc.clone(), layouter, pk)
    }

    /// Constrains `R = [r] G` and `k = H(KDF_TAG, x([r] PK))`; returns `(R, k)`.
    ///
    /// The tag is loaded here as a constant, so it is fixed by the verifying key.
    pub fn derive_key(
        &self,
        mut layouter: impl Layouter<Fp>,
        hasher: &EncryptChip,
        r: &AssignedCell<Fp, Fp>,
        pk: &DhNonIdentityPoint,
    ) -> Result<(DhPoint, AssignedCell<Fp, Fp>), Error> {
        let g = FixedPointBaseField::from_inner(self.ecc.clone(), DhGenerator);
        let big_r = g.mul(layouter.namespace(|| "R = [r]G"), r.clone())?;

        let r_scalar = ScalarVar::from_base(self.ecc.clone(), layouter.namespace(|| "r"), r)?;
        let (shared, _) = pk.mul(layouter.namespace(|| "S = [r]PK"), r_scalar)?;

        let tag = layouter.assign_region(
            || "KDF tag",
            |mut region| {
                region.assign_advice_from_constant(|| "KDF tag", self.config.tag_column, 0, kdf_tag())
            },
        )?;
        let key = hasher.hash2(layouter.namespace(|| "k = H(tag, x(S))"), &tag, &shared.inner().x())?;
        Ok((big_r, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use group::ff::PrimeField;
    use halo2_gadgets::ecc::chip::{find_zs_and_us, NUM_WINDOWS};

    /// The soundness condition the fixed-base chip relies on, checked directly: for every
    /// window point `(x, y)`, `z + y = u^2` and `z - y` is not a square. A wrong `z` here
    /// could let a prover publish an `R` that is not `[r] G`. Fast, so not ignored.
    #[test]
    fn generator_tables_satisfy_the_z_u_invariant() {
        use group::ff::Field;
        use halo2_proofs::arithmetic::CurveAffine;
        let g = pallas::Point::generator();
        let eight = pallas::Scalar::from(8);
        let windows = generator_tables::GENERATOR_Z.len();
        assert_eq!(windows, NUM_WINDOWS);
        // The last window is offset by -sum_{j < NUM_WINDOWS - 1} 2^(3j + 1), as in
        // halo2_gadgets' window table.
        let offset = (0..(NUM_WINDOWS as u64 - 1)).fold(pallas::Scalar::zero(), |acc, j| {
            acc + pallas::Scalar::from(2).pow([3 * j + 1, 0, 0, 0])
        });
        for w in 0..windows {
            let z = Fp::from(generator_tables::GENERATOR_Z[w]);
            for k in 0..H {
                let scalar = if w < NUM_WINDOWS - 1 {
                    pallas::Scalar::from(k as u64 + 2) * eight.pow([w as u64, 0, 0, 0])
                } else {
                    pallas::Scalar::from(k as u64) * eight.pow([w as u64, 0, 0, 0]) - offset
                };
                let y = *(g * scalar).to_affine().coordinates().unwrap().y();
                let u = Fp::from_repr(generator_tables::GENERATOR_U[w][k]).unwrap();
                assert_eq!(z + y, u * u, "window {w}, point {k}");
                assert!(bool::from((z - y).sqrt().is_none()), "window {w}, point {k}");
            }
        }
    }

    #[test]
    #[ignore = "recomputes the generator tables; takes about two minutes in release"]
    fn generator_tables_match() {
        let computed = find_zs_and_us(generator(), NUM_WINDOWS).unwrap();
        assert_eq!(computed.len(), generator_tables::GENERATOR_Z.len());
        for (w, (z, us)) in computed.iter().enumerate() {
            assert_eq!(*z, generator_tables::GENERATOR_Z[w], "z, window {w}");
            assert_eq!(us.map(|u| u.to_repr()), generator_tables::GENERATOR_U[w], "u, window {w}");
        }
    }

}
