# ADR 0093: Verifier fingerprint index for committee draws

Status: proposed (runtime spec 56)

## Context

Every audit that is selected draws a committee. Until spec 56 the draw
walked the whole `VerifierList` (bounded by `MaxVerifiers`, 64 in the
runtime) and, for each verifier, read its bond record, its named reserve,
its pending-unbond marker and its declared runtime fingerprints to decide
whether it can replay the audit (`verifier_declares_fingerprint`, ADR 0050).
The challenge draw did the same. With storage priced (spec 55, ADR 0092)
that is 4 reads per pooled verifier: the committee draw declared about
13.5 ms, more than the rest of the audit's resolution, and it grows
linearly if the pool bound is ever raised (about 156 ms at 1000 verifiers).

The answer only changes when a verifier's inputs change: a bond or top-up,
an unbond request, an unbond claim, a slash, or a fingerprint declaration.
All of those happen inside `pallet-task-registry`, and the
`VERIFIER_RESERVE_ID` named reserve is touched nowhere else.

## Decision

* `pallet-task-registry` stores `VerifiersByFingerprint`: for each runtime
  fingerprint, the verifiers in `VerifierList` order for which
  `verifier_declares_fingerprint` holds. Keys are chosen by verifiers, so the
  map uses `Blake2_128Concat`. Empty entries are deleted.
* Every call that changes an input refreshes the affected verifier:
  `set_verifier_runtime_fingerprints`, `bond_verifier`, `unbond_verifier`,
  `claim_unbonded_verifier` (`refresh_verifier_fingerprint_index`, which
  leaves the entries of the fingerprints it declared before and joins the
  entries it declares now, inserting before the first member that stands
  later in `VerifierList`), and `slash_verifier_bond`, which removes the
  verifier from its entries when the bond falls below `MinVerifierBond`. A
  slash can never make a verifier eligible, and only `bond_verifier` raises
  the reserve.
* fl-pow's base draw and challenge draw read the audit fingerprint's entry
  once and apply the same exclusions as before (the audited worker; for a
  challenge also the challenger and the whole base committee). The candidate
  list is the one the scan produced, in the same order, so the
  `blake2_256(..) % len` picks choose the same members.
* The spec 56 upgrade builds the index from the registry once
  (`VerifierFingerprintIndexBuilt`). Genesis marks the empty index as built.
  A future upgrade that changes `MinVerifierBond` must clear the marker so
  the index is rebuilt.

## Proof and tests

`formal/lean/FlchainFormal/VerifierIndex.lean` proves, in core Lean with no
`sorry`, that the entry equals the scan (`index_eq_filter`), that any draw
over the excluded candidates and the pinned entropy is unchanged
(`draw_unchanged`), and that the refresh after a call that changes one
verifier keeps every entry equal to the scan (`refresh_eq_scan`,
`refresh_after_leave`). The same statements were first written in the
improvement study's `Ceiling.lean`.

The Lean model does not cover the Rust insertion search or the claim that
every input change runs a refresh. Tests do:

* `verifier_fingerprint_index_matches_the_scan_after_every_change`: 3000
  pseudo-random bond, unbond, claim, slash (including while an unbond is
  pending) and declaration steps over 14 verifiers and 4 fingerprints, with
  the index compared to the scan for every fingerprint after every step.
* `verifier_fingerprint_index_keeps_verifier_list_order` and
  `verifier_fingerprint_index_is_built_once_on_upgrade`.
* `base_committee_from_the_index_matches_the_old_scan` and
  `challenge_committee_from_the_index_matches_the_old_scan` in fl-pow,
  which compare live draws with a draw written against the scan over a pool
  that joined, declared, was slashed, unbonded and re-bonded in mixed order.

## Consequences

* The committee draw is charged 174 us + 1 us per verifier at the bound,
  times three, plus 24 reads and 23 writes: about 3.6 ms, down from about
  13.5 ms. `open_audit_challenge` and `retry_audit_committee` drop the
  4 reads per pooled verifier.
* The seven-seat pricing applies after bootstrap. Keep ADR 0092's extra
  fallback allowance before the latch closes. Faster draws free hook time.
  The normal class still pays for submission, voting and terminal cleanup.
  With 25% determinate uncontested audits its illustrative limit is about
  750 / (6.325 + 2.73 + 5.325) = 52 commitments per block before overhead.
* An index insertion overflow aborts the whole dispatch. Treat a full entry
  missing a listed verifier as an invariant fault. Reconcile with the scan
  and rebuild before resuming. Test full replacement of eight fingerprints
  per member at 64 seats, top-up after a slash and post-upgrade draws.
* Count eligible parties per fingerprint after exclusions. Seven original
  seats plus fourteen challengers require 21 distinct candidates, or 22–23
  if the challenger and worker consume additional seats. Check operator
  independence separately. A global registration count cannot ensure liveness.
* Index maintenance moves cost to the rare paths. Bond calls and
  `set_verifier_runtime_fingerprints` pay one remove plus one insert
  (measured with every entry full). Each verifier slash pays one remove, so
  the worst-case declared `close_audit_vote` rises from about 44 ms to about
  83 ms (it refunds to what it did) and `close_audit_challenge` from about
  58 ms to about 137 ms. An inconclusive 7-member close is about 18 ms
  instead of about 10 ms.
* The draw no longer reads the pool, so raising `MaxVerifiers` later costs
  the draw about 1 us of compute and 32 bytes of proof per verifier instead
  of 4 reads each. Index maintenance grows with entry size and must be
  re-measured at a larger bound.

## Alternatives rejected

* **Filter the entry by bond at draw time.** Keeps slashes cheap but puts
  2 reads per candidate back on every draw, the hot path this change exists
  to shorten.
* **Rebuild entries from the scan on every change.** Correct but costs up to
  4 reads per pooled verifier per touched fingerprint on every bond call.
