# ADR 0038: Protocol-v6 dual-secret threshold unmasking

- **Status:** Accepted
- **Date:** 2026-08-25
- **Runtime boundary:** `spec_version` 37 / `FL_PROTOCOL_VERSION` 6

## Context and invariant

Pairwise masking needs two different recovery operations. If a participant is
excluded before its masked update is admitted, the residual pairwise masks are
removed by reconstructing that dealer's X25519 masking secret. If an admitted
participant remains in the aggregate, its independent self-mask must be
removed without revealing the masking secret that would open its individual
update.

The security invariant is therefore stronger than “collect a threshold of
shares”: for one dealer and one immutable round plan, the coordinator may
obtain **either** the pairwise-DH secret for a dealer classified as dropped
**or** the independent self-mask seed for a dealer classified as a survivor,
never both. A survivor releases its self-mask seed directly; if that survivor
becomes unavailable after the plan freezes, holders may reconstruct only its
self-mask seed as the threshold fallback. No liveness shortcut may change the
secret class after the plan is fixed.

Protocol 5's scalar `RevealUnmaskShares` path sent value-based pairwise mask
contributions to the coordinator. The offline `ThresholdUnmaskCoordinator`
verified signed Shamir shares, but the online RPC lifecycle did not securely
distribute, durably acknowledge, authorize, or reveal those shares. Sending
plaintext shares through the coordinator before dropout would let it
reconstruct every worker secret and defeat secure aggregation.

## Threat model

We assume the aggregator/relay may inspect, reorder, replay, omit, or equivocate
about messages, use a shared bearer credential to impersonate another worker's
upload/fetch/ACK, or substitute a self-mask seed after setup; workers may forge
or reattribute shares, upload one chunk and try to frame an honest leader, or
withhold their own chain opening after receiving an off-chain acknowledgement;
processes may restart between distribution and reveal; and a coordinator may
try to label a live worker as dropped so it can open an individual update. We
do not assume availability from an unacknowledged in-memory relay, an
in-memory masked-payload upload, or a missing current finalized receipt
context.
Confidentiality still requires that fewer than the reconstruction threshold of
holders collude with the coordinator, and chain finality remains an external
consensus assumption.

## Decision

1. Protocol 6 freezes one same-shard cohort and one cryptographic context per
   committed contribution `(task, epoch, shard)`, not per aggregation retry.
   The first accepted setup records its
   `setup_chain_round_id/setup_attempt`; those append-only response fields are
   returned on every later retry. A later attempt must authenticate the caller
   against the current finalized receipt context and current chain assignment,
   but may reuse the contribution only when the assignment cohort and every
   frozen semantic key field are unchanged. It cannot generate a second
   mask/relay key or self seed for the same committed payload. Each participant
   binds its chain account, masking X25519 key, Ed25519 share-signing
   key, separate relay X25519 key, and the domain-separated SHA-256 commitment
   to its independent self-mask seed. The signed setup tuple carries the
   commitment in `PrepareThresholdUnmaskRequest.self_mask_commitment` field 13;
   the returned roster carries it in `ParticipantKeyBundle.self_mask_commitment`
   field 8 and includes it in the cohort hash. Workers are ordered canonically
   and receive non-zero Shamir holder IDs in `1..255`; a cohort larger than 255
   is rejected rather than remapped. The relay returns each original
   chain-account binding signature in
   `ParticipantKeyBundle.key_binding_signature`; every holder verifies every
   bundle, including the commitment, before accepting the complete roster.
   Because valid sr25519 signatures over the same tuple need not have identical
   bytes, a setup retry may carry a different valid signature only when every
   semantic bundle field is unchanged. The first accepted-and-persisted
   signature is retained in durable frozen state and returned thereafter;
   changing any signed field remains an immutable-bundle conflict.
2. Every dealer independently Shamir-splits two 32-byte secrets: its pairwise
   masking X25519 secret and its self-mask seed. Dealer signatures bind the
   protocol version, genesis, task, epoch, shard, chain round, attempt, cohort
   hash, threshold, secret kind, dealer, intended holder, holder ID, and share.
3. Dealer-to-holder shares are end-to-end encrypted. The relay key is distinct
   from the masking key; X25519 plus a domain-separated HKDF derives a
   ChaCha20-Poly1305 key, and immutable context and attribution fields are AEAD
   associated data. The aggregator relays ciphertext and cannot decrypt it.
4. Every `ExchangeThresholdShares` upload, inbox fetch and durable ACK is bound
   to the caller's frozen `AccountId32` by the domain-separated chain signature
   in `request_signature` field 10. Its preimage includes the full frozen cohort
   hash as well as the context id, so a bearer token alone cannot select another
   dealer or holder and a truncated context-id collision cannot authorize a
   cross-cohort replay. A holder decrypts and fsyncs each assigned envelope before
   acknowledging its envelope hash. Masked input does not cross the
   distribution barrier until the frozen cohort's required envelopes have
   durable holder ACKs. Relay or holder state loss is a fail-closed liveness
   failure, not permission to use plaintext, regenerate a different cohort, or
   treat a worker as faulty.
5. Dropout authorization comes from one chain-backed, GRANDPA-finalized release
   attempt. The resulting plan fixes the contribution context, survivors,
   dropped dealers, `release_chain_round_id`, `release_attempt`, the exact
   finalized block hash, and `plan_hash`; the coordinator cannot mutate the
   sets after reveal begins. Workers resolve that exact historical finalized
   state rather than racing a newer finalized head. A supplied block reference
   must still be canonical at its height and no newer than the current GRANDPA
   finalized head. Plan admission requires at least
   `max(ceil(2n/3), threshold + 1)` survivors. The extra holder reserves one
   post-plan survivor outage while leaving `threshold` other holders able to
   reconstruct that unavailable survivor's self seed. A worker must first
   receive a durable ACK for its exact seed-bound sketch opening, and the
   aggregator freezes no plan until every proposed survivor has a durable
   opening. A worker lost before that boundary remains droppable; a frozen
   survivor cannot strand the round in the opening gap.
6. Holders reveal dealer-signed threshold shares only for the secret class
   authorized by that immutable plan. A survivor normally reveals its own
   self-mask seed directly and may use threshold reconstruction of that same
   seed only as an availability fallback. Either form must hash to the
   dealer's setup-time `FLCHAIN-SELF-MASK-COMMITMENT-V1` commitment. The
   coordinator tracks a dealer's chosen class and rejects any attempt to
   release both the pairwise-DH secret and self-mask seed, even if each reveal
   is otherwise well formed. Scalar-norm self masks use the independent
   `FLCHAIN-SELF-MASK-SCALAR-V1` HKDF transcript; vector masks retain the
   `FLCHAIN-SELF-MASK-PRG-V1` stream. Reusing vector coordinate zero for the
   public-norm scalar would expose that coordinate for a dropped worker once
   its pairwise secret is legitimately reconstructed.
7. Threshold reconstruction verifies dealer signatures, holder attribution,
   holder signatures on the plan-bound reveal, duplicate IDs, context, and
   secret kind. A reconstructed pairwise secret must reproduce the dealer's
   frozen masking public key. Missing, stale, unfinalized, contradictory, or
   unverifiable material prevents unmasking; it is not worker `FAIL`.
8. Production workers and the aggregator use private durable state for frozen
   contexts, contribution-scoped mask/relay keys and self seeds, encrypted
   envelopes, holder plaintext shares and ACK/reveal journals. Startup fails
   closed if that state is unavailable or inconsistent. Both roles prune one
   exact `(task, epoch, shard)` contribution only after
   `is_task_epoch_settled(task, epoch)` is exactly `true` from a
   GRANDPA-finalized chain read. False, malformed, unavailable or exceptional
   reads retain it. A process-wide epoch high-water mark and
   `SESSION_RETENTION_EPOCHS` are not deletion authority for threshold state:
   task epochs are independent and an unresolved contribution may outlive any
   local TTL. The long-lived worker identity key remains. The aggregator fsyncs
   the complete replacement journal before deleting memory/secrets; a
   persistence error sets the relay fault and makes later threshold RPCs fail
   closed. The worker's raw quantized prepared payload, chunks, salts and replay
   envelope follow the same exact-contribution settlement gate; a rename/fsync
   tombstone makes deletion crash-convergent, while an unresolved settlement
   keeps the payload available for exact replay.
9. Production setup is admitted only against the aggregator's current
   chain-refreshed finalized receipt `(round, attempt)` context. If that context
   is absent, `PrepareThresholdUnmask` returns gRPC `UNAVAILABLE`; a mismatch is
   rejected. Neither condition authorizes a local or best-head substitute, and
   neither is worker fault. Authoritative admission also requires a usable
   receipt signer. Missing key material or a signing failure aborts before a
   scalar, chunk, opening, or finalization mutation can be acknowledged.
10. Restart recovery covers both sides of the irreversible chain commitment.
    Before chain submission the worker atomically seals the exact prepared
    masked payload plus its complete replay envelope, including the frozen
    threshold context and exact commitment/result fields. On restart it may
    re-drive only those bytes, after re-resolving the current finalized
    receipt/assignment and re-authenticating the frozen contribution context.
    Each dealer atomically persists the complete two-secret envelope batch
    before uploading any member, so a crash cannot mix Shamir shares from two
    random polynomials. The aggregator commits every validated scalar input,
    vector chunk, sketch opening, round seed and survivor/drop phase before
    acknowledging it. Finalization is two phase: the global-model checkpoint
    records an applied-round marker before active input is retired, preventing
    both lost input and double application across either crash window. Once
    settlement is finalized, large records and relay secrets are retired but a
    compact integrity-checked `(task, epoch)` tombstone remains durable, so a
    restart cannot resurrect or fold the settled round.
11. Protocol-6 omission evidence is completion-scoped. Ordinary chunk
    signatures retain payload-protocol-5 transport/recovery semantics and are never
    sufficient to slash under the current runtime. Once all ordered chunks are
    durable, their SHA-256 equals the finalized commitment's
    `masked_payload_hash`, and the same worker's exact opening is durable, the
    aggregator returns a V3 completion receipt from `SubmitSketchOpening`. It
    reuses the existing digest layout with protocol 6, chunk scope,
    `chunk_index=u32::MAX`, the committed `payload_root`, and the full payload
    hash. The worker must persist the explicit receipt before entering the
    release-plan phase. On chain, `SelectiveOmissionV3` accepts only that
    sentinel form at protocol 6 and joins it to both the unique commitment and
    the exact current `(round, attempt, shard)` `RoundOpening`; the unversioned
    legacy variant is disabled. Signing/context/storage failure precedes the
    opening ACK, so no success can be manufactured from volatile state.
    This deliberately closes false-positive evidence, but does not yet create
    a reachable positive omission slash in a legal round: `close_openings`
    already requires a worker with that exact opening to be in
    `RoundParticipants`, whereas the challenge requires it to be absent. The
    predicate remains a defensive consistency check. A later protocol must
    define direct aggregate-inclusion evidence (or another reachable omission
    condition) and align the post-`Settled` challenge cutoff with receipt
    retention before claiming end-to-end omission accountability.

The protobuf additions are append-only under package `flchain.v1`; legacy
`RevealUnmaskShares` and `RevealVectorUnmask` messages remain decodable but are
not legal fallbacks for a protocol-6 round. Runtime spec 37 and FL protocol 6
change no pallet call index, SCALE storage layout, aggregation-receipt byte
layout/domain, audit-reveal schema, or audit-reveal signature domain. Existing
receipt fields gain the completion-only v6 interpretation in decision 11. The
audit envelope's
bound FL protocol field does change from 5 to 6, so its exact signed bytes and
SHA-256 identity roll over even though the V5 envelope family remains.

## Rejected alternatives

- **Relay plaintext Shamir shares through the aggregator.** Rejected because
  the aggregator could reconstruct every live dealer before dropout.
- **Keep value-based pairwise reveals behind an operational flag.** Rejected
  for v6 because coordinator-selected “dropout” could expose enough material
  to open an individual update and because it bypasses threshold attribution.
- **Threshold-share only the pairwise masking secret.** Rejected because an
  unavailable post-plan survivor still needs its independent self-mask removed
  without changing it into a dropped dealer.
- **Reuse the masking X25519 key for relay encryption.** Rejected because
  compromise or authorized reconstruction in one purpose would cross the
  intended key boundary.
- **Let the coordinator choose a mutable dropout set or best-head reference.**
  Rejected because it enables equivocation and survivor-to-dropout relabeling.
- **Release both secret classes to improve liveness.** Rejected because the
  combination can remove all masks from one submitted update; privacy wins over
  round completion.
- **Proceed after upload without durable holder ACKs.** Rejected because a
  restart could make an apparently admitted round unrecoverable.
- **Trust the shared gRPC bearer token for exchange identity.** Rejected because
  possession of one service credential must not authorize uploads, inbox fetches
  or ACKs as another frozen chain account.
- **Accept any 32-byte self seed at reveal.** Rejected because a coordinator or
  dealer could substitute a different mask after the aggregate and plan are
  known; both direct and reconstructed seeds must open the frozen commitment.
- **Begin production setup from local/best-head round state.** Rejected because
  the threshold cohort must bind the same current finalized receipt context as
  the masked-payload path; missing finality is `UNAVAILABLE`, not authority.
- **Treat setup signature bytes as the immutable bundle.** Rejected because
  byte-different valid sr25519 signatures over one unchanged tuple are an
  idempotent retry, not a semantic re-key. Only the first
  accepted-and-persisted signature is frozen; all signed fields remain
  immutable.
- **Expire either role's threshold secrets by a process-wide epoch TTL.**
  Rejected because task epochs are independent and a live or unresolved
  contribution can outlast a local window. Worker and aggregator deletion both
  require positive finalized settlement; unknown settlement retains the exact
  contribution context.
- **Create a fresh threshold context for each aggregation attempt.** Rejected
  because the chain commitment fixes one masked payload. Re-keying on retry
  would make the durable payload and its recovery material disagree.
- **Acknowledge masked input from process memory.** Rejected because a frozen
  plan can survive a crash while its admitted survivor chunks or openings do
  not, permanently wedging recovery; persisting only the relay journal is not
  sufficient.
- **Use any accepted chunk as protocol-6 omission evidence.** Rejected because
  a malicious committed worker could upload one chunk, obtain a leader
  signature, omit the rest, and frame an honest leader after exclusion. Only a
  full-payload completion receipt joined to the worker's on-chain opening can
  authorize the current challenge path.
- **Treat a complete off-chain upload alone as omission evidence.** Rejected
  because the worker could deliberately withhold its own chain opening and
  force exclusion. The exact current-attempt `RoundOpening` is part of the
  protocol-6 evidence join.

## Consequences and rollout

The protocol adds a distribution/ACK phase, durable replay and active-round
state, and O(n²) encrypted share envelopes. It does not make a malicious
threshold of holders safe, prove host independence, or supply WAN availability.
Those assumptions require deployment controls and real multi-machine failure
testing. Both worker and aggregator threshold material remain until positive
finalized settlement; operators must provision private storage for the longest
live recovery horizon and alert on retained unresolved contexts rather than
deleting them by age.

All v6 sidecars and runtime spec 37 must be deployed together. Stop new
admission and drain protocol-5 rounds, including aggregation, audit/challenge,
reward, prepared payload, and unmask state. No migration can invent the v6
cohort, encrypted envelopes, durable ACKs, or finalized plan for a live v5
round. The still-V5 audit envelope schema also binds `protocol_version=6`, so
prebuilt protocol-5 signed bytes and their on-chain digests cannot cross the
boundary. Rebuild calibration artifacts because the runtime-profile source
closure now includes `threshold_unmask.py`, then reset the testnet after the
drain. A live migration requires separate review. Rollback likewise requires a
drain/reset; v5 and v6 participants must never share a live round.
