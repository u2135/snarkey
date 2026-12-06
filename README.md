# winner of the [AlephZero](https://zk-hack-krakow.devfolio.co/prizes?partner=Aleph+Zero) [hacker track](https://zk-hack-krakow.devfolio.co/projects) at [ZK Hack Krakow 2024](https://www.zkkrakow.com/)
In-circuit data encryption: In the context of privacy systems with anonymity revokers (see for instance this [example](https://docs.alephzero.org/aleph-zero/protocol-details/shielder/anonymity-revokers)) one must provide encryptions of in-circuit witnesses, thus really implement in-circuit encryption. In this bounty we would like you to implement and benchmark a symmetric encryption scheme as a Halo2 circuit. An example basic design is provided here in [this doc](https://docs.alephzero.org/aleph-zero/protocol-details/shielder/snark-friendly-symmetric-encryption), and other useful resources include this [paper](https://eprint.iacr.org/2023/520.pdf), and this [blog article](https://blog.taceo.io/how-to-choose-your-zk-friendly-hash-function/).

# [SNARKey](https://devfolio.co/projects/snarkey-77dd)
CPA-secure zk-friendly encryption, developed during ZK Hack Kraków 2024.

## Encryption algorithm
We base the algorithm on the assumption that the zk-friendly hash function Poseidon is pseudorandom. 
However, the use of the hash function is black-box and any other zk-friendly pseudorandom function could be used in its place.

To compute $\mathsf{Enc}(k, m)$ for $k \in \mathbb{F}$ and $m = (m_0, \dots, m_{n-1}) \in \mathbb{F}^n$:
1. Sample $\mathsf{nonce} \in \mathbb{F}$ uniformly at random
2. Compute $\mathsf{seed} := H(k, \mathsf{nonce})$
3. For $i := 0, \dots, n-1$, compute $\mathsf{pad}_i := H(\mathsf{seed}, i)$
4. Output $\left(\mathsf{nonce}, m_0 + \mathsf{pad}_0, \dots, m_{n-1} + \mathsf{pad}_{n-1}\right)$

CPA security assumes the nonce is never reused under a key. Sampling it uniformly from the field makes a collision negligible. The circuit cannot stop a prover from reusing a nonce, but a repeated nonce is visible to anyone, and reuse under one key only harms the prover's own confidentiality.

The same scheme is used for every $n$, including $n = 1$. $H$ is Poseidon with the `P128Pow5T3` parameters (width 3, rate 2) and `ConstantLength<2>`, as in `halo2_gadgets`.

This algorithm is very similar to the one published by [AlephZero](https://docs.alephzero.org/aleph-zero/protocol-details/shielder/snark-friendly-symmetric-encryption), however, we arrived at it independently.

## Key agreement with the revoker
The symmetric key is not chosen by the prover. It is derived in the circuit from the revoker's public key $\mathsf{PK} = [\mathsf{sk}]G$ on Pallas, with $G$ the Pallas generator:
1. Sample a nonzero $r \in \mathbb{F}$ (a Pallas base field element, read as an integer; $p < q$, so it is a valid scalar)
2. Publish $R := [r]G$
3. Compute $k := H(\mathsf{tag}, x([r]\mathsf{PK}))$, with $\mathsf{tag}$ the constant `snarkey/kdf/v1`
4. Encrypt with $k$ as above

The revoker computes $x([\mathsf{sk}]R)$, which is the same value, and so the same $k$.

## What a proof guarantees
The public inputs of `EncryptionCircuit<N>` are, in one instance column, $[x(\mathsf{PK}), y(\mathsf{PK}), x(R), y(R), \mathsf{nonce}, c_0, \dots, c_{N-1}]$. A verifier that checks the proof against the revoker's own $\mathsf{PK}$ knows that the revoker can decrypt $(R, \mathsf{nonce}, c)$, and recovers exactly the message the prover encrypted: one $r$ cell feeds both $[r]G$ and $[r]\mathsf{PK}$, $\mathsf{PK}$ is constrained to be on the curve and not the identity, and the nonce is read from the instance. Changing any public input, or any byte of the proof, makes verification fail; the ciphertext is malleable only for someone who does not check the proof.

On its own the demo circuit leaves the message unconstrained, so it proves "this is decryptable by the revoker", not "this encrypts my witness". The second statement comes from an outer circuit that constrains the message cells and passes them to `EncryptChip`, as in `snarkey-core/tests/composition.rs`.

Notes:
- The ECC chip needs `halo2_gadgets` 0.5.0 or later with `CircuitVersion::AnchoredBase`: earlier versions had a soundness bug in variable-base scalar multiplication. Every earlier `halo2_gadgets` release is yanked.
- $r = 0$ gives $R = [r]\mathsf{PK} = \mathcal{O}$ (encoded as $(0, 0)$), so the key is public. The circuit accepts it and the revoker can still decrypt, but `EncryptionCircuit::instance` refuses it, so verifiers using it reject such ciphertexts. `encrypt_to` never samples it.
- The fixed-base tables for $G$ are checked on every `cargo test` against the condition the chip relies on ($z + y = u^2$, $z - y$ not a square); a test also pins the copy constraints the argument above rests on (one $r$ cell in both multiplications, $\mathsf{PK}$ anchored, the tag a constant).

## Code
- `snarkey_core::circuit::gadget::EncryptChip`: the symmetric gadget. It takes the caller's cells for the key, the nonce and the message and returns the ciphertext cells, so an outer circuit can encrypt its own witnesses. `hash2` exposes the Poseidon hash.
- `snarkey_core::circuit::dh::DhChip`: in-circuit key agreement with the revoker (`R = [r]G`, `k = H(tag, x([r]PK))`), on halo2_gadgets' ECC chip. The fixed-base tables for $G$ are precomputed in `dh/generator_tables.rs`; an ignored test regenerates and compares them.
- `snarkey_core::circuit::demo::EncryptionCircuit<N>`: both chips together, with the public inputs above and `k()` giving the smallest circuit size for `N` elements (11 up to 39 elements, measured with `proving::min_k`).
- `snarkey_core::circuit::proving`: real proving and verification (IPA over Vesta, no trusted setup). Verification checks the instance length and rejects trailing proof bytes.
- `snarkey_core::encryption`: the native reference implementation: `RevokerSecretKey`, `encrypt_to`, `decrypt_as`, and the symmetric layer.

## Command line
```sh
cargo build --release
B=target/release/snarkey-cli
$B keygen --secret-out revoker.key            # writes the secret key (mode 0600), prints public-key <hex>
$B encrypt --pk <public-key> --out ct.txt 42 7 0x1234abcd
$B verify  --pk <public-key> ct.txt           # valid
$B decrypt --sk-file revoker.key ct.txt       # verifies, then prints 42 7 305441741
```
Messages are 1 to 16 field elements, in decimal or as `0x`-prefixed big-endian hex; values at or above the field modulus are rejected, not reduced. `verify` and `decrypt` refuse ciphertexts addressed to another key and ciphertexts with $R = \mathcal{O}$.

## Tests and benchmarks
```sh
cargo test --release                 # all tests
cargo test --release -- --include-ignored   # also regenerate the generator tables (about 2 minutes)
cargo bench -p snarkey-core
```

## Not done yet
- Domain separation between the seed hash $H(k, \mathsf{nonce})$ and the pad hash $H(\mathsf{seed}, i)$ (the key derivation is tagged).
- Encoding bytes into field elements.
- An authenticated mode (a Poseidon sponge with a tag) for ciphertexts handled without their proof.
