// After https://github.com/zcash/orchard/blob/main/src/circuit/gadget/add_chip.rs
use halo2_proofs::{
    circuit::{AssignedCell, Layouter},
    pasta::Fp,
    plonk::{self, Advice, Column, ConstraintSystem, Constraints, Selector},
    poly::Rotation,
};

#[derive(Clone, Debug)]
pub(crate) struct AddConfig {
    a: Column<Advice>,
    b: Column<Advice>,
    c: Column<Advice>,
    q_add: Selector,
}

/// A chip implementing a single addition constraint `c = a + b` on a single row.
pub(crate) struct AddChip {
    config: AddConfig,
}

impl AddChip {
    pub(crate) fn configure(
        meta: &mut ConstraintSystem<Fp>,
        a: Column<Advice>,
        b: Column<Advice>,
        c: Column<Advice>,
    ) -> AddConfig {
        let q_add = meta.selector();
        meta.create_gate("Field element addition: c = a + b", |meta| {
            let q_add = meta.query_selector(q_add);
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            let c = meta.query_advice(c, Rotation::cur());

            Constraints::with_selector(q_add, Some(a + b - c))
        });

        AddConfig { a, b, c, q_add }
    }

    pub(crate) fn construct(config: AddConfig) -> Self {
        Self { config }
    }

    /// Constrains and returns `a + b`. Both operands are copied into the row.
    pub(crate) fn add(
        &self,
        layouter: &mut impl Layouter<Fp>,
        a: &AssignedCell<Fp, Fp>,
        b: &AssignedCell<Fp, Fp>,
    ) -> Result<AssignedCell<Fp, Fp>, plonk::Error> {
        layouter.assign_region(
            || "c = a + b",
            |mut region| {
                self.config.q_add.enable(&mut region, 0)?;

                a.copy_advice(|| "copy a", &mut region, self.config.a, 0)?;
                b.copy_advice(|| "copy b", &mut region, self.config.b, 0)?;

                let sum = a.value().zip(b.value()).map(|(a, b)| *a + *b);
                #[cfg(test)]
                let sum = sum.map(|c| if tests::fault() { c + Fp::one() } else { c });
                region.assign_advice(|| "c", self.config.c, 0, || sum)
            },
        )
    }
}

/// Test-only fault injection: makes `add` assign `a + b + 1`, to check that the gate, not
/// only the copy constraints, rejects a wrong sum.
#[cfg(test)]
pub(crate) mod tests {
    use std::cell::Cell;

    thread_local! {
        static FAULT: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn fault() -> bool {
        FAULT.with(Cell::get)
    }

    /// Runs `f` with every `add` on this thread assigning `a + b + 1`.
    pub(crate) fn with_wrong_sums<T>(f: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                FAULT.with(|fault| fault.set(false));
            }
        }
        FAULT.with(|fault| fault.set(true));
        let _reset = Reset;
        f()
    }
}
