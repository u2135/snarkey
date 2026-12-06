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

## Code
- `snarkey_core::circuit::gadget::EncryptChip`: the in-circuit gadget. It takes the caller's cells for the key, the nonce and the message and returns the ciphertext cells, so an outer circuit can encrypt its own witnesses.
- `snarkey_core::circuit::demo::EncryptionCircuit<N>`: a standalone circuit around the gadget, with public inputs `[nonce, c_0, ..., c_{N-1}]` in one instance column and `k()` giving the smallest circuit size for `N` elements (measured with `proving::min_k`). On its own its statement is vacuous (any ciphertext has some message); it is meaningful once an outer circuit constrains the message, as in `snarkey-core/tests/composition.rs`.
- `snarkey_core::circuit::proving`: real proving and verification (IPA over Vesta, no trusted setup).
- `snarkey_core::encryption`: the native reference implementation (`encrypt` samples the nonce, `decrypt`).

This algorithm is very similar to the one published by [AlephZero](https://docs.alephzero.org/aleph-zero/protocol-details/shielder/snark-friendly-symmetric-encryption), however, we arrived at it independently.
