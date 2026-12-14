#!/usr/bin/env python3
"""
Repro: coordinator rollback in partitioned BXMSS re-issues the same state
counter k to a second worker -> two distinct (message, ctx) signed with the
same (seckey, state_ctr) -> WOTS+C leaf reuse.

Run against PIN-R1-bip impl/shrincs.py (4a01ad5).
"""
import sys, importlib.util

def load_impl(path):
    spec = importlib.util.spec_from_file_location("shr", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

S = load_impl(sys.argv[1] if len(sys.argv) > 1 else "shrincs.py")

DEPTH = 8
SEED = bytes(range(48))

sk, pk = S.shrincs_keygen(SEED, bytes([S.FXMSS_SHAPE_BALANCED, DEPTH]))
assert not isinstance(sk, S.Err), sk

M1 = b"tx-A"
M2 = b"tx-B"

sig1 = S.shrincs_sign(M1, b"", sk, 0, None)
assert isinstance(sig1, bytes), sig1
sig2 = S.shrincs_sign(M2, b"", sk, 0, None)
assert isinstance(sig2, bytes), sig2

pk_seed, sl_root, sf_root = pk[0:16], pk[16:32], pk[32:48]

def bound(msg):
    return (0).to_bytes(1) + (0).to_bytes(1) + b"" + sl_root + msg

# WOTS+C leaf pk from each signature (leaf index 0, height = indicator)
def wots_leaf_pk(sig, msg):
    R = sig[1:17]; lh = sig[0]
    ld = S.FXMSS_HEIGHT - lh
    lsz = (min(ld, S.FXMSS_INDEX_BITS) + 7) // 8
    li = int.from_bytes(sig[17:17+lsz], "big")
    fx = sig[17+lsz:]
    digest = S.H_msg_sf(R, pk_seed, sf_root, lh, li, bound(msg))
    return S.fxmss_pubkey_from_sig(li, lh, fx, digest, pk_seed), li

w1, li1 = wots_leaf_pk(sig1, M1)
w2, li2 = wots_leaf_pk(sig2, M2)

print("keygen ok, pk =", pk.hex()[:32], "...")
print("sig1 (M1, k=0) verifies:", S.shrincs_verify(M1, sig1, b"", pk))
print("sig2 (M2, k=0) verifies:", S.shrincs_verify(M2, sig2, b"", pk))
print("same leaf (index 0) reused:")
print("  leaf index sig1:", li1, " sig2:", li2)
print("  WOTS+C leaf pk from sig1:", w1.hex()[:32], "...")
print("  WOTS+C leaf pk from sig2:", w2.hex()[:32], "...")
print("  leaf pk equal:", w1 == w2)
print("cross-verify M1<->M2 both False (reuse, not re-sign):")
print("  verify(M1, sig2):", S.shrnicz_verify(M1, sig2, b"", pk) if hasattr(S,'shrnicz_verify') else S.shrincs_verify(M1, sig2, b'', pk))
print("  verify(M2, sig1):", S.shrincs_verify(M2, sig1, b'', pk))
