//! Real proving and verification of the demo encryption circuit.
use criterion::{criterion_group, criterion_main, Criterion};
use halo2_proofs::{arithmetic::Field, circuit::Value, pasta::Fp};
use rand::rngs::OsRng;
use snarkey_core::circuit::{demo::EncryptionCircuit, proving};
use snarkey_core::encryption::encrypt;

fn bench<const N: usize>(c: &mut Criterion) {
    let k = EncryptionCircuit::<N>::k();
    let (params, pk) = proving::setup(k, &EncryptionCircuit::<N>::default()).unwrap();

    let key = Fp::random(OsRng);
    let message = [(); N].map(|_| Fp::random(OsRng));
    let (nonce, ct) = encrypt(key, &message, OsRng);
    let instance = EncryptionCircuit::<N>::instance(nonce, &ct.try_into().unwrap());
    let circuit = EncryptionCircuit {
        key: Value::known(key),
        message: Value::known(message),
    };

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
    bench::<2>(c);
    bench::<4>(c);
    bench::<8>(c);
}

criterion_group!(benches, circuit);
criterion_main!(benches);
