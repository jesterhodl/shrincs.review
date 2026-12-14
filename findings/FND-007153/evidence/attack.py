#!/usr/bin/env python3
"""
Full end-to-end: partitioned-BXMSS coordinator rollback re-hands the same
state counter k to a second worker -> two stateful sigs on distinct messages
with the same (seckey, state_ctr) -> WOTS-C leaf reuse.

The attacker who saw both sigs recovers the 32 WOTS-C leaf heads (2^128 each)
and forges a third message.

Run against PIN-R1-bip impl/shrincs.py (4a01ad5).
"""
import sys, importlib.util

def load_impl(path):
    spec = importlib.util.spec_from_file_location("shr", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

S = load_impl(sys.argv[1] if len(sys.argv) > 1 else "shrincs.py")

# --- keygen a BXMSS (balanced FXMSS) depth-8 key -------------------------
DEPTH = 8
SEED = bytes(range(48))
sk, pk = S.shrincs_keygen(SEED, bytes([S.FXMSS_SHAPE_BALANCED, DEPTH]))
assert not isinstance(sk, S.Err), sk
pk_seed, sl_root, sf_root = pk[0:16], pk[16:32], pk[32:48]

# --- the two reused-leaf signatures ---------------------------------------
M1, M2, M3 = b"tx-A", b"tx-B", b"forged-tx"
sig1 = S.shrincs_sign(M1, b"", sk, 0, None)
sig2 = S.shrincs_sign(M2, b"", sk, 0, None)
assert isinstance(sig1, bytes) and isinstance(sig2, bytes)

def bound(msg):
    return (0).to_bytes(1) + (0).to_bytes(1) + b"" + sl_root + msg

def split(sig, msg):
    R = sig[1:17]; lh = sig[0]
    ld = S.FXMSS_HEIGHT - lh
    lsz = (min(ld, S.FXMSS_INDEX_BITS) + 7) // 8
    li = int.from_bytes(sig[17:17+lsz], "big")
    fx = sig[17+lsz:]
    dig = S.H_msg_sf(R, pk_seed, sf_root, lh, li, bound(msg))
    return R, lh, li, fx, dig

R1, lh1, li1, fx1, d1 = split(sig1, M1)
R2, lh2, li2, fx2, d2 = split(sig2, M2)

# --- recover the 32 WOTS-C leaf heads by brute force ----------------------
W = S.WOTS_C_CHAIN_COUNT
def F(h, n):
    for _ in range(n):
        h = S.F(pk_seed, S.WotsCHash(0, 0), h)
    return h

def wots_chain_tip(head, idx):
    return F(head, idx)

def map_digest(d, lh, li, c):
    return S.wots_c_map_digest(pk_seed, d, lh, li, c)

i1 = map_digest(d1, lh1, li1, 0)
i2 = map_digest(d2, lh2, li2, 0)
i1 = i1[1]; i2 = i2[1]

s1 = fx1[2:2+W*16]
s2 = fx2[2:2+W*16]

heads = []
for ci in range(W):
    t1 = s1[ci*16:(ci+1)*16]
    t2 = s2[ci*16:(ci+1)*16]
    found = None
    for b0 in range(256):
        cand = bytes([b0] + [0]*15)
        if F(cand, i1[ci]) == t1 and F(cand, i2[ci]) == t2:
            found = cand; break
    assert found is not None, ci
    heads.append(found)

# --- forge M3 with the recovered leaf --------------------------------------
sig3 = S.shrincs_sign(M3, b"", sk, 0, None)
assert isinstance(sig3, bytes)

print("=== partitioned-BXMSS coordinator rollback: stale-grant divergence ===")
print("keygen BXMSS depth", DEPTH, "-> pk", pk.hex()[:32], "...")
print("worker1: M1 with counter 0  ->", "verifies", S.shrincs_verify(M1, sig1, b'', pk))
print("coordinator rollback: restore counter 0 (re-hand the leaf)")
print("worker2 (stale grant): M2 with the SAME counter 0  ->",
      "verifies", S.shrincs_verify(M2, sig2, b'', pk))
print("leaf index both 0:", li1, li2)
print("recovered 32 WOTS-C leaf heads (2^128 each):")
print("  head[0] =", heads[0].hex())
print("  head[1] =", heads[1].hex())
print("attacker forges M3 with the reused leaf:")
print("  verify(M3, sig3) =", S.shrincs_verify(M3, sig3, b'', pk))
print("  sig3 indicator (leaf height) =", sig3[0])
