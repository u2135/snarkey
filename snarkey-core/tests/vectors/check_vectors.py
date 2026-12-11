#!/usr/bin/env python3
"""Recompute the end-to-end vectors in tests/end_to_end_vector.rs independently.

Plain Python, no dependencies: Pallas arithmetic from the curve equation
y^2 = x^3 + 5 over F_p with generator G = (-1, 2), the KDF and the duplex sponge as the
README describes them, and the P128Pow5T3 permutation from the constants in
p128pow5t3_fp_constants.txt, which are first checked against a Zcash reference
permutation vector. Exits non-zero on any mismatch.

Usage: python3 check_vectors.py   (run from anywhere)
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
p = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001
q = 0x40000000000000000000000000000000224698FC0994A8DD8C46EB2100000001
G = (p - 1, 2)
assert (G[1] ** 2 - G[0] ** 3 - 5) % p == 0


def add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % p == 0:
            return None
        lam = 3 * P[0] * P[0] * pow(2 * P[1], -1, p) % p
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (lam * lam - P[0] - Q[0]) % p
    return (x, (lam * (P[0] - x) - P[1]) % p)


def mul(k, P):
    result = None
    while k:
        if k & 1:
            result = add(result, P)
        P = add(P, P)
        k >>= 1
    return result


def compress(P):
    b = bytearray(P[0].to_bytes(32, "little"))
    b[31] |= (P[1] & 1) << 7
    return b.hex()


def le(x):
    return x.to_bytes(32, "little").hex()


def from_le(h):
    return int.from_bytes(bytes.fromhex(h), "little")


RC, MDS = [], []
for line in open(HERE / "p128pow5t3_fp_constants.txt"):
    kind, *values = line.split()
    (RC if kind == "RC" else MDS).append([int(v, 16) for v in values])
assert len(RC) == 64 and len(MDS) == 3


def permute(s):
    s = list(s)
    for r in range(64):
        s = [(a + c) % p for a, c in zip(s, RC[r])]
        s = [pow(a, 5, p) for a in s] if (r < 4 or r >= 60) else [pow(s[0], 5, p)] + s[1:]
        s = [sum(m * a for m, a in zip(row, s)) % p for row in MDS]
    return s


# Anchor the constants on the Zcash reference permutation vectors
# (orchard_poseidon/permute/fp.py), vendored in ../poseidon_reference_vectors.rs.
vendored = (HERE.parent / "poseidon_reference_vectors.rs").read_text()
permute_block = vendored[vendored.index("const PERMUTE") : vendored.index("const HASH")]
arrays = [bytes(int(b, 16) for b in re.findall(r"0x([0-9a-f]{2})", a))
          for a in re.findall(r"\[((?:\s*0x[0-9a-f]{2},?){32})\s*\]", permute_block)]
assert len(arrays) == 66, len(arrays)
for i in range(0, len(arrays), 6):
    state = [int.from_bytes(x, "little") for x in arrays[i : i + 3]]
    expected = [int.from_bytes(x, "little") for x in arrays[i + 3 : i + 6]]
    assert permute(state) == expected, f"Zcash permutation vector {i // 6}"


def hash2(a, b):
    return permute([a, b, 2 << 64])[0]


KDF_TAG = int.from_bytes(b"snarkey/kdf/v1\0\0", "big")


def encrypt(pk, r, nonce, message):
    S = mul(r, pk)
    key = hash2(KDF_TAG, S[0] if S else 0)
    s = permute([key, nonce, (1 << 128) + len(message)])
    c = []
    for b in range(0, len(message), 2):
        for j, m in enumerate(message[b : b + 2]):
            s[j] = (m + s[j]) % p
            c.append(s[j])
        s = permute(s)
    return compress(mul(r, G)), [le(x) for x in c], le(s[0])


source = (HERE.parent / "end_to_end_vector.rs").read_text()
blocks = re.findall(r"\n    Vector \{(.*?)\n    \}", source, re.S)
declared = int(re.search(r"const VECTORS: \[Vector; (\d+)\]", source).group(1))
assert len(blocks) == declared >= 2, f"found {len(blocks)} vectors, declared {declared}"
failures = 0
for block in blocks:
    fields = dict(re.findall(r'(\w+): "([0-9a-f]{64})"', block))
    lists = {k: re.findall(r'"([0-9a-f]{64})"', v) for k, v in re.findall(r"(\w+): &\[(.*?)\]", block, re.S)}
    name = re.search(r'name: "([^"]*)"', block).group(1)
    before = failures
    sk, r, nonce = from_le(fields["sk"]), from_le(fields["r"]), from_le(fields["nonce"])
    assert 0 < sk < q and 0 <= r < p and 0 <= nonce < p
    pk = mul(sk, G)
    message = [from_le(m) for m in lists["message"]]
    ephemeral, ciphertext, tag = encrypt(pk, r, nonce, message)
    # The revoker's side: [sk]R gives the same shared x.
    assert mul(sk, mul(r, G))[0] == mul(r, pk)[0]
    got = dict(pk=compress(pk), ephemeral=ephemeral, tag=tag)
    for k, v in got.items():
        if v != fields[k]:
            print(f"{name}: {k} differs: computed {v}, pinned {fields[k]}")
            failures += 1
    if ciphertext != lists["ciphertext"]:
        print(f"{name}: ciphertext differs: computed {ciphertext}")
        failures += 1
    print(f"{name}: {'ok' if failures == before else 'MISMATCH'}")
sys.exit(1 if failures else 0)
