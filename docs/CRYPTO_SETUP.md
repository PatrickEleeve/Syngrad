# Cryptographic Setup

FLChain's VSS layer uses integer commitments in an RSA group of unknown order.
That gives efficient native-integer proofs, but it creates one operationally
important setup boundary: nobody may know the factorization of the production
RSA modulus `N`.

## Parameter Modes

| Mode | Purpose | Admission policy |
|---|---|---|
| Demo | Unit tests, local smoke tests, deterministic examples | Allowed only when the runtime sets `AllowInsecureDemoParams = true` |
| Production single-party | Early controlled deployments | Requires `N >= 2048` bits, structural validation, public ceremony transcript, and immediate destruction of factors |
| Distributed RSA | Target production setup | Generate `N` through an MPC ceremony so no participant learns the factors |
| Transparent group | Long-term alternative | Replace RSA setup with class-group parameters once implemented |

## Code-Level Safety Rails

- `PublicParams::validate_structure()` checks generator sanity, CRT/lift prime
  metadata, coprimality, `p_min`, and randomness bounds.
- `PublicParams::validate()` is the production check. It includes structural
  validation and rejects RSA moduli below 2048 bits.
- The FL-PoW pallet validates task public parameters before storing them.
- The runtime constant `AllowInsecureDemoParams` must be `false` for production.
  It is currently `true` only because the checked-in runtime also serves local
  development flows.
- VSS Fiat-Shamir challenges are domain-separated and bound to
  `(task_id, epoch, shard_index, worker identity bytes, model_hash)`, so a proof
  cannot be replayed across workers, tasks, model versions, shards, or epochs.
- gRPC commitments include `proof_worker`, the worker identity bytes used in the
  proof transcript. In production this must be the same signer/account identity
  that the chain encodes for `commitment.worker`.
- The PyO3 binding exposes `PublicParams.generate(...)` and
  `PublicParams.from_components(...)` so Python setup tooling can use the same
  validation path as Rust and the pallet.

## Minimum Production Ceremony Record

Before a production task accepts commitments, publish a setup record containing:

- participant identities and software commit hash
- parameter choices: `rsa_bits`, shard count, privacy threshold, `secret_bits`
- transcript hash or audit artifact proving how `N` was generated
- final public parameters: `N`, `g`, `h`, `p_0`, `p_1..p_n`, threshold, `P_min`, `L`
- governance transaction or block hash that stored those parameters on-chain
- attestation that RSA factors were never known by a single production operator,
  or, for controlled single-party deployments, that factors were destroyed

Until distributed RSA generation is implemented, this remains a production
trust assumption rather than a cryptographically transparent setup.
