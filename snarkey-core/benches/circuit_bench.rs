//! Real proving and verification of the encryption-to-revoker circuit.
use criterion::{criterion_group, criterion_main, Criterion};
use halo2_proofs::{arithmetic::Field, pasta::Fp};
use snarkey_core::os_rng;
use snarkey_core::circuit::revocable::EncryptionCircuit;
use snarkey_core::encryption::{encrypt_to, RevokerSecretKey};

fn bench<const N: usize>(c: &mut Criterion) {
    let k = EncryptionCircuit::<N>::k();
    let prover_keys = EncryptionCircuit::<N>::prover_keys().unwrap();
    let keys = prover_keys.verifier();

    let revoker_pk = RevokerSecretKey::random(os_rng()).public_key();
    let message = [(); N].map(|_| Fp::random(&mut os_rng()));
    let (ct, r) = encrypt_to(revoker_pk, &message, os_rng()).unwrap();
    let instance = EncryptionCircuit::<N>::instance(revoker_pk, &ct).unwrap();
    let circuit = EncryptionCircuit::new(revoker_pk, r, message);

    c.bench_function(&format!("prove, N = {N}, k = {k}"), |b| {
        b.iter(|| circuit.clone().prove(&prover_keys, &instance, os_rng()).unwrap())
    });
    let proof = circuit.prove(&prover_keys, &instance, os_rng()).unwrap();
    c.bench_function(&format!("verify, N = {N}, k = {k}"), |b| {
        b.iter(|| EncryptionCircuit::<N>::verify(&keys, &instance, &proof).unwrap())
    });
}

fn circuit(c: &mut Criterion) {
    bench::<1>(c);
    bench::<8>(c);
    bench::<32>(c);
}

criterion_group!(benches, circuit);
criterion_main!(benches);
