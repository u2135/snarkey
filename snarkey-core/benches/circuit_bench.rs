//! Real proving and verification of the encryption-to-revoker circuit.
use criterion::{criterion_group, criterion_main, Criterion};
use halo2_proofs::{arithmetic::Field, pasta::Fp};
use rand::rngs::OsRng;
use snarkey_core::circuit::{demo::EncryptionCircuit, proving};
use snarkey_core::encryption::{encrypt_to, RevokerSecretKey};

fn bench<const N: usize>(c: &mut Criterion) {
    let k = EncryptionCircuit::<N>::k();
    let (params, pk) = proving::setup(k, &EncryptionCircuit::<N>::default()).unwrap();

    let revoker_pk = RevokerSecretKey::random(OsRng).public_key();
    let message = [(); N].map(|_| Fp::random(OsRng));
    let (ct, r) = encrypt_to(revoker_pk, &message, OsRng).unwrap();
    let instance = EncryptionCircuit::<N>::instance(revoker_pk, &ct).unwrap();
    let circuit = EncryptionCircuit::new(revoker_pk, r, message);

    c.bench_function(&format!("prove, N = {N}, k = {k}"), |b| {
        b.iter(|| proving::prove(&params, &pk, circuit.clone(), &instance, OsRng).unwrap())
    });
    let proof = proving::prove(&params, &pk, circuit, &instance, OsRng).unwrap();
    c.bench_function(&format!("verify, N = {N}, k = {k}"), |b| {
        b.iter(|| EncryptionCircuit::<N>::verify(&params, pk.get_vk(), &instance, &proof).unwrap())
    });
}

fn circuit(c: &mut Criterion) {
    bench::<1>(c);
    bench::<8>(c);
    bench::<32>(c);
}

criterion_group!(benches, circuit);
criterion_main!(benches);
