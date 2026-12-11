# winner of the [AlephZero](https://zk-hack-krakow.devfolio.co/prizes?partner=Aleph+Zero) [hacker track](https://zk-hack-krakow.devfolio.co/projects) at [ZK Hack Krakow 2024](https://www.zkkrakow.com/)
In-circuit data encryption: In the context of privacy systems with anonymity revokers (see for instance this [example](https://docs.alephzero.org/aleph-zero/protocol-details/shielder/anonymity-revokers)) one must provide encryptions of in-circuit witnesses, thus really implement in-circuit encryption. In this bounty we would like you to implement and benchmark a symmetric encryption scheme as a Halo2 circuit. An example basic design is provided here in [this doc](https://docs.alephzero.org/aleph-zero/protocol-details/shielder/snark-friendly-symmetric-encryption), and other useful resources include this [paper](https://eprint.iacr.org/2023/520.pdf), and this [blog article](https://blog.taceo.io/how-to-choose-your-zk-friendly-hash-function/).

# [SNARKey](https://devfolio.co/projects/snarkey-77dd)
CPA-secure zk-friendly encryption, developed during ZK Hack Kraków 2024.

## Encryption algorithm
We base the algorithm on the assumption that the zk-friendly hash function Poseidon is pseudorandom. 
However, the use of the hash function is black-box and any other zk-friendly pseudorandom function could be used in its place.

To compute $\mathsf{Enc}(k, m)$ for $k \in \mathbb{F}$ and $m = (m_0, \dots, m_{n-1}) \in \mathbb{F}^n$, with $P$ the Poseidon permutation on a state $(s_0, s_1, s_2)$ of rate 2 and capacity 1 (a duplex sponge modelled on the Poseidon paper's encryption mode and Dusk's PoseidonCipher, but not interoperable with them: one key element, the length in the capacity instead of padding, the tag from $s_0$):
1. Sample $\mathsf{nonce} \in \mathbb{F}$ uniformly at random
2. Set $s := P(k, \mathsf{nonce}, 2^{128} + n)$
3. For each block of up to two elements $m_{2b}, m_{2b+1}$: set $c_{2b+j} := m_{2b+j} + s_j$ and $s_j := c_{2b+j}$ for each element present, then $s := P(s)$
4. Output $\left(\mathsf{nonce}, c_0, \dots, c_{n-1}, \mathsf{tag} := s_0\right)$

Decryption recomputes the same sponge from the ciphertext ($m_i = c_i - s_j$, then $s_j := c_i$) and rejects unless the tag matches, so a modified, truncated or extended ciphertext is detected without a proof. The tag authenticates the ciphertext, not the sender: anyone can encrypt to a public key. One modification passes the tag by design: replacing $R$ by $-R$ gives the same shared $x$-coordinate and so the same key and message (the usual ECIES malleability); a proof binds $y(R)$ and rejects it.

Confidentiality assumes the nonce is never reused under a key; if it is, two same-length messages reveal whether their leading blocks are equal and the differences within the first block where they differ. Sampling it uniformly from the field makes a collision negligible. The circuit cannot stop a prover from reusing a nonce, but a repeated nonce is visible to anyone, and reuse under one key only harms the prover's own confidentiality.

The capacity element $2^{128} + n$ separates this domain from the `ConstantLength` hashes, whose capacity element is $L \cdot 2^{64} < 2^{128}$, and binds the length. The scheme costs $\lceil n/2 \rceil + 1$ permutations. $P$ is `P128Pow5T3` (width 3, rate 2), checked against the Zcash reference test vectors; $H$ below is the `ConstantLength<2>` hash over the same permutation.

The first version of this project used a counter mode ($\mathsf{pad}_i = H(H(k, \mathsf{nonce}), i)$), very similar to the one published by [AlephZero](https://docs.alephzero.org/aleph-zero/protocol-details/shielder/snark-friendly-symmetric-encryption), which we arrived at independently. The duplex sponge replaces it: half the permutations, and a tag.

## Key agreement with the revoker
The symmetric key is not chosen by the prover. It is derived in the circuit from the revoker's public key $\mathsf{PK} = [\mathsf{sk}]G$ on Pallas, with $G$ the Pallas generator:
1. Sample a nonzero $r \in \mathbb{F}$ (a Pallas base field element, read as an integer; $p < q$, so it is a valid scalar)
2. Publish $R := [r]G$
3. Compute $k := H(\mathsf{tag}, x([r]\mathsf{PK}))$, with $\mathsf{tag}$ the constant `snarkey/kdf/v1`
4. Encrypt with $k$ as above

The revoker computes $x([\mathsf{sk}]R)$, which is the same value, and so the same $k$.

## What a proof guarantees
The public inputs of `EncryptionCircuit<N>` are, in one instance column, $[x(\mathsf{PK}), y(\mathsf{PK}), x(R), y(R), \mathsf{nonce}, c_0, \dots, c_{N-1}, \mathsf{tag}]$. A verifier that checks the proof against the revoker's own $\mathsf{PK}$ knows that the revoker can decrypt $(R, \mathsf{nonce}, c)$, and recovers exactly the message the prover encrypted: one $r$ cell feeds both $[r]G$ and $[r]\mathsf{PK}$, $\mathsf{PK}$ is constrained to be on the curve and not the identity, and the nonce is read from the instance. Changing any public input, or any byte of the proof, makes verification fail, and a ciphertext handled without its proof is still protected by the tag (except for $R \to -R$, above).

On its own this circuit leaves the message unconstrained, so it proves "this is decryptable by the revoker", not "this encrypts my witness". The second statement comes from an outer circuit that constrains the message cells and passes them to `EncryptChip`, as in `snarkey-core/tests/composition.rs`.

Notes:
- The ECC chip needs `halo2_gadgets` 0.5.0 or later with `CircuitVersion::AnchoredBase`: earlier versions had a soundness bug in variable-base scalar multiplication. Every earlier `halo2_gadgets` release is yanked. This crate uses `halo2_gadgets` 0.6 and `halo2_proofs` 0.4 (Rust 1.88 or later).
- Proving is not constant-time, and never was: halo2_proofs' multi-scalar multiplication over witness polynomials is variable-time. halo2_proofs 0.4 and halo2_gadgets 0.6 (upstream's design choice) also use variable-time inversions on witness-derived values: point coordinates such as $[r]\mathsf{PK}$, the advice denominators, and the permutation and lookup products, which cover the key and message cells. Someone who can time the prover finely may learn something about its secrets ($r$, hence the key and the message). Soundness, the verifying key, the proof bytes and what a verifier learns from the proof are unaffected. The native `encrypt_to` and `decrypt_as` use only pasta_curves' constant-time scalar multiplication and `to_affine`.
- $r = 0$ gives $R = [r]\mathsf{PK} = \mathcal{O}$ (encoded as $(0, 0)$), so the key is public. The circuit accepts it and the revoker can still decrypt, but `EncryptionCircuit::instance` refuses it, so verifiers using it reject such ciphertexts. `encrypt_to` never samples it.
- The fixed-base tables for $G$ are checked on every `cargo test` against the condition the chip relies on ($z + y = u^2$, $z - y$ not a square); a test also pins the copy constraints the argument above rests on (one $r$ cell in both multiplications, $\mathsf{PK}$ anchored, the KDF tag a constant, the sponge wiring), and a fault-injection test checks that the addition gate itself rejects a wrong ciphertext.

## Code
- `snarkey_core::circuit::gadget::EncryptChip`: the symmetric gadget. It takes the caller's cells for the key, the nonce and the message and returns the ciphertext and tag cells, so an outer circuit can encrypt its own witnesses. `hash2` exposes the Poseidon hash.
- `snarkey_core::circuit::dh::DhChip`: in-circuit key agreement with the revoker (`R = [r]G`, `k = H(tag, x([r]PK))`), on halo2_gadgets' ECC chip. The fixed-base tables for $G$ are precomputed in `dh/generator_tables.rs`; an ignored test regenerates and compares them.
- `snarkey_core::circuit::revocable::EncryptionCircuit<N>`: both chips together, with the public inputs above, `k()` giving the smallest circuit size for `N` elements (11 up to 84 elements, 12 up to 184, measured with `proving::min_k`), and typed `prover_keys`, `verifier_keys`, `prove` and `verify` that check the instance length.
- `snarkey_core::circuit::proving`: real proving and verification (IPA over Vesta, no trusted setup). `ProverKeys` and `VerifierKeys` keep parameters and keys together, so they cannot mismatch. Proving and verification check the instance length; verification rejects trailing proof bytes. `VerifierKeys::digest` returns the field element halo2 hashes into the transcript of every proof for that key, so with the same snarkey and halo2 versions, two verifiers with the same digest accept the same proofs.
- `snarkey_core::encryption`: the native reference implementation: `RevokerSecretKey`, `encrypt_to`, `decrypt_as` (checks the tag), the symmetric layer (`encrypt_with_nonce`, `decrypt`) and the permutation.

## Encoding bytes
`snarkey_core::encoding` maps bytes to field elements as $[\mathsf{len}, \mathsf{chunk}_0, \dots]$: the byte length, then 31-byte little-endian chunks, each below $2^{248} < p$ so never reduced, the last zero-padded. Decoding accepts only this exact form, so every byte string has one encoding. The circuit does not range-check message elements, so a prover can encrypt elements that do not decode (decoding then fails); an outer statement that relies on the byte structure must range-check the chunks itself.

## Command line
```sh
cargo build --release
B=target/release/snarkey-cli
$B keygen --secret-out revoker.key            # writes the secret key (mode 0600), prints public-key <hex>
$B encrypt --pk <public-key> --out ct.txt 42 7 0x1234abcd
$B verify  --pk <public-key> ct.txt           # valid
$B decrypt --sk-file revoker.key ct.txt       # verifies, then prints 42 7 305441741
```
Messages are 1 to 32 field elements, in decimal or as `0x`-prefixed big-endian hex; values at or above the field modulus are rejected, not reduced. With `--text`, a UTF-8 string of up to 961 bytes is encoded instead (see "Encoding bytes" above), and `decrypt --text` decodes it:
```sh
$B encrypt --pk <public-key> --out ct.txt --text "hello, revoker"
$B decrypt --sk-file revoker.key --text ct.txt   # hello, revoker
```
`decrypt --text` succeeds on any message that decodes as UTF-8 text, which does not show that the sender used `--text`; it prints control characters escaped (`\u{1b}`), since the text is chosen by the prover and shown on the revoker's terminal.

Arguments on the command line can be read by other local users (`ps`) and may be saved in the shell history, so the plaintext and the secret key can also come from a file or from stdin (`-`). `--text-file` takes the bytes exactly, including any trailing newline (`echo` adds one, `printf %s` does not), and must be UTF-8 of at most 961 bytes. Input that is empty or only whitespace is refused, since in a pipe it usually means an earlier command failed (`--text` still takes such a text). `--message-file` takes elements separated by whitespace, and names a malformed one by its position rather than printing it. `--sk-file -` lets the key stay encrypted at rest:
```sh
printf %s "hello, revoker" | $B encrypt --pk <public-key> --out ct.txt --text-file -
$B encrypt --pk <public-key> --out ct.txt --message-file elements.txt
gpg --decrypt revoker.key.gpg | $B decrypt --sk-file - --text ct.txt
```

`verify` and `decrypt` refuse ciphertexts addressed to another key and ciphertexts with $R = \mathcal{O}$. Each run regenerates the transparent parameters and keys for its message length (under a second at k = 11); they are not cached on disk, since `Params::read` does not check that the generators are the hash-derived ones.

## Tests and benchmarks
```sh
cargo test --release                 # all tests
cargo test --release -- --include-ignored   # also regenerate the generator tables (about 2 minutes)
cargo bench -p snarkey-core
cargo clippy --workspace --all-targets -- -D warnings
```
What the tests cover:
- `snarkey-core/src/circuit/revocable.rs`: the circuit against the native code, every public input bound, encryption to another key or with another `r` rejected, the addition gate checked by fault injection, the copy constraints the security argument rests on (mutation-tested), real proofs with every byte flipped, the circuit size at its boundaries, the verifying-key digest pinned for N = 1, 2, 3, 32, 84, 85 and 184 (a change there means existing proofs at that length no longer verify).
- `snarkey-core/tests/composition.rs`: the gadget inside an outer circuit with its own constraints.
- `snarkey-core/tests/poseidon_reference_vectors.rs`: the permutation and hash against the Zcash reference vectors and upstream.
- `snarkey-core/tests/end_to_end_vector.rs`: two pinned vectors for the whole format (small and full-width values), checked natively, by decryption and by the circuit; `tests/vectors/check_vectors.py` recomputes them independently in plain Python.
- `snarkey-core/tests/properties.rs`: property tests for encryption, tamper detection, the revoker layer, the circuit against the native code, and the byte encoding (accepts exactly the canonical encodings).
- `snarkey-cli/tests/cli.rs`: the built binary end to end: every command, the message, text and secret key read from files and stdin (size-bounded, the bound checked at its edge), the largest messages, a stored ciphertext and proof that must keep verifying (`tests/fixtures`), each field of a file changed to another valid value, readdressed, truncated, an old header and trailing junk, each failure checked for its exit status and message.

CI (`.github/workflows/ci.yml`) runs the tests, clippy, each benchmark once and the Python vector check on stable, checks every target on Rust 1.88, and runs `cargo audit` on every pull request, on pushes to `main` and weekly; the weekly run also regenerates the fixed-base tables.
