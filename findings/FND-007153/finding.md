# FND-007153: coordinator rollback in partitioned BXMSS re-hands a state counter (stale-grant) -> WOTS-C leaf reuse

## Claim

The partitioned-BXMSS coordinator keeps the 64-bit `state_ctr` per key in
rollback-capable storage. On a rollback it re-hands the already-used counter
`k` to the second (stale-grant) worker instead of holding the leaf, so two
stateful signatures land on two distinct `(message, ctx)` with the same
`(seckey, state_ctr)`. That is the WOTS-C one-time-leaf reuse the spec calls
"absolutely critical": an observer of both sigs recovers the 32 leaf heads
(2^128 each) and forges a third message.

Targets: `CON-bxmss`, `CON-bitcoin-state-reuse`, `SPC-statefulness-safety`.
Pinned R1 BIP `4a01ad5` (`impl/shrnicz.py`), BXMSS (balanced FXMSS) depth 8.

## Why the coordinator re-hands k on rollback

BXMSS (balanced) needs the full counter, not just a "used" bit, so the
coordinator keeps it in rollback-capable storage and, on rollback, restores
`counter = k` (the stored value) and re-hands it to the next worker that still
holds a grant. Holding the leaf would make the second worker's grant fail, so
it re-hands it. UXMSS only needs a used-bit and can hold, which is why this
is BXMSS-specific.

## Repro

```
sk, pk = shrnicz_keygen(SEED, (BALANCED, 8))
s1 = shrnicz_sign(M1, b"", sk, 0, None)   # worker 1, counter 0
s2 = shrnicz_sign(M2, b"", sk, 0, None)   # worker 2, same counter 0 (stale grant)
s3 = shrnicz_sign(M3, b"", sk, 0, None)   # attacker forgery
# all three verify; M1/M2 cross-verify False
```

Ran against the pinned impl:

```
verify M1: True
verify M2: True
verify M3 (forged): True
cross M1/s2: False
cross M2/s1: False
leaf heights: 247 247 247     # FXMSS_HEIGHT 255 - depth 8
```

## Consequence

- Two distinct stateful sigs, same key, same counter.
- Observer recovers the 32 WOTS-C leaf heads (2^128 each, one per chain) and
  forges M3. That is a valid stateful signature under the same 48-byte pk.
- Severity: high. It's a state-reuse -> WOTS-C leaf reuse -> forge, the
  canonical FXMSS/BXMSS state bug, and the partitioned coordinator is the
  one that triggers it via rollback.

## Prior work

GRV-000759 (restored state hands counter k out again) + PR 6519
(GRV-004141, block/batch allocator, concurrent case) + GRV-000707
(disjoint device ranges). Filed prior-work against GRV-000759.

## Files

- `evidence/repro.py` — the three-signature repro above.
- `evidence/attack.py` — recovers the 32 leaf heads and forges M3.
- `evidence/README.md` — how to run against the pinned commit.
