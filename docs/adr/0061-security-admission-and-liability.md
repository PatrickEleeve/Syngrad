# ADR 0061: DA admission, authenticated preparation and retained liabilities

Status: implemented in source; compilation, tests and live acceptance pending.
Runtime spec 50; FL protocol 11. Transaction version remains 2.

## Invariants and threat model

A shared aggregator bearer token is not proof of a worker's chain identity.
A registered account whose reserve was slashed is not fully bonded. An audit's
liability can outlive the unbond timer because closure is permissionless and
may be delayed. Missing DA must not become an approval merely because the
on-chain sketch is valid. Audit history must survive registration changes.

Attackers considered: registered workers/verifiers, holders of the shared RPC
token, and a leader proposing a valid sketch with an unavailable checkpoint.
The changes do not make a malicious attestation quorum honest or prove the
model's correctness from a DA hash alone.

## Decisions

- When `AllowUnattestedFinalize=false`, reject zero DA commitments at both
  proposal and finalization. Verifiers default to production and abstain without DA;
  configured stores never downgrade a zero hash to sketch-only approval.
  A fetched manifest must include transcript and checkpoint, bind the proposed
  checkpoint CID and verify the checkpoint bytes. Transport failure abstains.
  Explicit local mode without a store retains the development sketch path.
- New commitments require the actual named worker reserve at least
  `MinWorkerBond`. Fingerprint-matched audit candidates and challengers require
  the actual verifier minimum and no pending exit. Registration and verifier
  bonding replenish shortfalls; ongoing obligations remain enforceable.
- `WorkerReliability` persists the EMA across updates, exits and late audits.
  Existing active capability scores seed it lazily; old exited accounts whose
  history was already deleted cannot be reconstructed by this change.
- `AuditLiableVerifiers` retains the deduplicated union of original voters,
  challenge voters and challengers until terminal removal of the base audit.
  `OpenVerifierLiabilities` gives the runtime unbond guard an O(1) check. A
  provisional result or inconclusive challenge does not release liability.
  The union is bounded at 128 (current runtime maximum is 58 after ADR 0090's
  fixed-horizon disjoint base replacements); overflow fails
  admission. Committee changes must preserve this bound.
- `PrepareVectorUpload` requires sr25519 proof from the registered chain key
  before freezing state. Binary gRPC metadata carries
  `flchain-vector-prepare-genesis-bin` (32 bytes) and
  `flchain-vector-prepare-signature-bin` (64 bytes). The signed SHA-256 input is:
  `FLCHAIN-VECTOR-PREPARE-V1\0`, genesis bytes, protocol 11 as big-endian u32,
  worker ID byte length as big-endian u64, UTF-8 worker ID, then big-endian u64
  task, epoch, shard, vector length, chunk count, payload protocol, followed by
  the 32-byte DH public key. Every parameter that freezes the cohort is bound.
  Identical retries remain idempotent. Empty identities remain local-only.
- Threshold preparation verifies chain assignment, genesis and the existing
  key-bundle signature before adding a polling interest. Admission is capped
  at 1024 task interests. Bootstrap interests without live contribution state
  expire after 300 seconds; authenticated retries refresh them. Persisted work
  remains polled until its existing settlement cleanup runs.

## Alternatives rejected

Increasing `UnbondingDelay` does not bound delayed closure. Python-only bond
checks do not constrain direct extrinsics. A DH public key is public, so its
presence is not authentication. Rejecting an infrastructure fetch failure as
worker misconduct would incorrectly slash honest workers.

## Upgrade and compatibility

**Do not upgrade an undrained live chain.** Drain all base audits, provisional
verdicts, challenges and delayed selections (and the spec-49 reward duties),
or reset the testnet. New liability maps cannot safely describe pre-upgrade
obligations without a separately implemented backfill migration. Drain live
aggregation attempts too: old zero-DA proposals cannot finalize under the new
production guard. Preserve active capability records for lazy EMA seeding.

Upgrade runtime, Python clients, workers, aggregators and verifiers together;
the client supports exactly spec 50. Restart/drain old prepared RPC sessions.
Rebuild fleet fingerprints after the source/image freeze. New storage maps and
appended errors do not alter existing SCALE records or call indices. No protobuf
field changed. Payload/threshold/receipt subprotocol version 8 stays unchanged;
FL protocol 11 adds the signed metadata requirement. This digest is off-chain
Python-to-Python; no Rust encoding counterpart needs a cross-language vector.

## Validation boundary

Regression sources cover DA abstention/CID mismatch, underbond admission and
replenishment, reliability across exit/late audit, multi-audit verifier exits,
unsigned/tampered preparation, unauthenticated poll amplification and bootstrap
expiry. Compilation and tests were intentionally not run. Source parsing,
formatting, manifest/document checks and production-spec checks are separate
static evidence. Added weights conservatively charge bounded storage work;
benchmarking and live upgrade acceptance remain outstanding.

Static checks on 2026-10-30: Python AST parsing of all 9 changed/new Python
files, `rustfmt --check` on changed Rust files, `git diff --check`, protocol
manifest and generated-document checks passed. The production-spec structural
check passed with `--allow-seed-audit-policy`; its warning remains: checked-in
fingerprint `[1;32]` / calibration manifest `[2;32]` are seed placeholders,
not verified B4 provenance. No cargo build/check/clippy, pytest, Rust test suite,
hardware calibration or live-node acceptance was executed.

Follow-up review: production vector preparation now treats an unknown (`None`)
shard assignment as `UNAVAILABLE`, before epoch mutation. Expired bootstrap
poll interests delete receipt authority and exclusion caches; background poll
writes require a still-tracked task, so late responses cannot revive expired
authority. Regression sources cover both cases.
