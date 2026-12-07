//! Native (off-circuit) encryption and decryption.
use criterion::{criterion_group, criterion_main, Criterion};
use halo2_proofs::{arithmetic::Field, pasta::Fp};
use rand::rngs::OsRng;
use snarkey_core::encryption::{decrypt, encrypt_with_nonce};

fn native(c: &mut Criterion) {
    for n in [1usize, 4, 16] {
        let key = Fp::random(OsRng);
        let nonce = Fp::random(OsRng);
        let message: Vec<Fp> = (0..n).map(|_| Fp::random(OsRng)).collect();
        c.bench_function(&format!("native encrypt+decrypt, n = {n}"), |b| {
            b.iter(|| {
                let (ct, tag) = encrypt_with_nonce(key, nonce, &message);
                assert_eq!(decrypt(key, nonce, &ct, tag).unwrap(), message);
            })
        });
    }
}

criterion_group!(benches, native);
criterion_main!(benches);
