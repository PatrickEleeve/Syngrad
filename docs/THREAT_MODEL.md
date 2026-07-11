# FLChain Threat Model (Testnet Program Baseline)

Honest statement of what each mechanism does and does not defend against, as
implemented at runtime spec_version 9. Updated per milestone; claims here must
never be stronger than the code.

## Actors and assets

| Actor | Controls | Wants |
|---|---|---|
| Worker | Own data, own keys, own gradient submissions | Rewards without (full) work; peer data |
| Aggregator (round leader) | Round data plane, transcript, checkpoint publication | Skip work, censor workers, corrupt the model |
| Validator / delegate | Block production, audit-committee votes, (M4) attestations | Censorship, biased audits, reward capture |
| Task creator | Task definition, reward escrow | Free training; targeted model corruption |
| Outsider | Network access to public endpoints | DoS, spam, key theft |

Assets: worker private data; global model integrity; reward pool solvency;
chain safety/liveness.

## Defense layers (current status)

| Layer | Defends against | Status / honest limits |
|---|---|---|
| VSS norm commitment + NIZKs (V1) | Out-of-range gradient *norms*; commitment/shard inconsistency | **Scalar norm only** — proves nothing about the full gradient vector. Research-prototype profile; dev/local only. |
| V2 sketch profile | Aggregate ≠ committed updates | On-chain checks are structural (non-zero roots, params id). Sketch verification is off-chain; the result is a bonded aggregator's accountable claim, not a chain-verified fact. Chain-side binding lands in Phase 3 (M3). |
| DP attestation | Norm-level privacy leakage; sigma under-reporting | **Policy attestation, not enforced DP-SGD.** Clips/noises the scalar norm; per-sample Opacus path exists but is not wired into the committed pipeline. Budget exhaustion not yet enforced on-chain (M7). |
| Secure aggregation (pairwise masking) | Aggregator reading individual updates | Semi-honest; O(n²) DH bounds scale (~100 workers). |
| Probabilistic audit + committee vote | Fabricated training | 5% VRF selection; entropy foldable by a majority of consecutive colluding authors (documented residual). Verdict = ceil(2c/3) of DPoS delegates — inherits DPoS trust. Devnet resolves audits as PASSED (no reveal transport yet). |
| Reward escrow + conservation | Reward inflation, Root reward injection | Enforced at spec 9: rewards mint only against burned task escrow; no Root injection path exists. |
| Slashing (named reserves) | Cheap cheating | Real reserved-currency burns for workers; aggregator slash conditions land in Phase 4. Worker deregistration has **no unbonding delay yet** — a worker can front-run a pending slash by unbonding (known gap, tracked). |
| Consensus (Aura + GRANDPA) | Chain safety | Static GRANDPA set, set_id 0, **no equivocation slashing** until M1; account==key mapping hack for Aura. Clock skew is a hard liveness requirement (3s slots). |
| Aggregator leader election | Fixed-aggregator SPOF | Deterministic (hash-based) selection + timeout rotation at spec 9; **not stake-weighted, endpoint discovery off-chain**, no attestation quorum yet (Phase 4). |

## Top open risks (ranked, drive the roadmap)

1. **Consensus identity**: no offence handling, static finality set → M1.
2. **Round lifecycle off-chain**: aggregator's in-memory state machine is the
   source of truth between anchor points → M2.
3. **Vector binding**: valid norm + malicious vector passes chain checks → M3.
4. **Single-verdict aggregation**: no attestation quorum, censorship not
   provable (no receipts) → M4.
5. **Worker unbond-before-slash** → M1 pattern extended to workers.
6. **Demo RSA params on dev chains** must never reach production specs → M7
   ceremony binding (flag exists, `AllowInsecureDemoParams=false` in prod).
7. **Public-endpoint DoS** (aggregator gRPC unauthenticated) → Phase 4/8.
