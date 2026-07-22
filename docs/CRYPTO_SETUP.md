# Cryptographic Setup

FLChain's VSS layer uses integer commitments in an RSA group of unknown order.
That gives efficient native-integer proofs, but it creates one operationally
important setup boundary: nobody may know the factorization of the production
RSA modulus `N`.

## Parameter Modes

| Mode | Purpose | Admission policy |
|---|---|---|
| Demo | Unit tests, local smoke tests, deterministic examples | Allowed only when the runtime sets `AllowInsecureDemoParams = true` |
| Production single-party | Deprecated controlled deployments | Rejected by production deployment validation unless an operator runs an explicit local-only override |
| Distributed RSA | Target production setup | Must be produced by an external MPC ceremony and recorded in a transcript validated by `scripts/verify_rsa_ceremony.py` |
| Transparent group | Long-term alternative | Documented future work; rejected by the current RSA transcript verifier until class-group commitments are implemented |

## Code-Level Safety Rails

- `PublicParams::validate_structure()` checks generator sanity, CRT/lift prime
  metadata, coprimality, `p_min`, and randomness bounds.
- `PublicParams::validate()` is the production check. It includes structural
  validation and rejects RSA moduli below 2048 bits.
- The FL-PoW pallet validates task public parameters before storing them.
- The runtime constant `AllowInsecureDemoParams` must be `false` for production.
  The checked-in runtime default is `false`; dev/local genesis patches opt the
  storage policy into demo parameters explicitly.
- VSS Fiat-Shamir challenges are domain-separated and bound to
  `(task_id, epoch, shard_index, worker identity bytes, model_hash)`, so a proof
  cannot be replayed across workers, tasks, model versions, shards, or epochs.
- gRPC commitments include `proof_worker`, the worker identity bytes used in the
  proof transcript. In production this must be the same signer/account identity
  that the chain encodes for `commitment.worker`.
- The PyO3 binding exposes `PublicParams.generate(...)` and
  `PublicParams.from_components(...)` so Python setup tooling can use the same
  validation path as Rust and the pallet.
- `scripts/verify_rsa_ceremony.py` validates an externally generated
  distributed-RSA transcript, rejects single-party production setup, computes
  the transcript hash, and derives the `RSA_PARAMS_ID` used by V2 tasks.
- `scripts/validate_deployment_env.py --mode production` requires
  `RSA_SETUP_TRANSCRIPT_PATH`, `USE_RUST_VSS=1`, and rejects the Python VSS
  fallback, legacy VSS admission, and insecure dropout unmasking.

## M7 (spec 16): On-Chain Ceremony-Transcript Binding

Since spec 16, `FlPow::set_public_params(task, params, transcript_hash)`
carries a 32-byte `transcript_hash`, and production chains
(`AllowDemoParams = false`) reject any payload whose `params_id` is not
derived from it. Demo chains are exempt (dev behavior unchanged: all-zero
hash accepted).

### Transcript format (`flchain-ceremony-transcript-v1`)

Canonical JSON object produced by
`scripts/gen_params.py --ceremony-transcript <path>` (builder:
`flchain_fl.ceremony.build_ceremony_transcript`):

```json
{
  "schema": "flchain-ceremony-transcript-v1",
  "version": 1,
  "participants": ["operator-a", "operator-b"],
  "generation_method": "single-party-rust-osrng",
  "modulus_bits": 2048,
  "attestations": ["<hex prime-generation commitment hashes>"],
  "public_params": {
    "rsa_modulus": "<hex>", "generator_g": "<hex>", "generator_h": "<hex>",
    "lift_prime": 53, "crt_primes": [59, 61, 67, 71],
    "threshold": 2, "randomness_bound_l": 123
  },
  "created_at": "<ISO 8601, NOT hashed>",
  "transcript_hash": "<derived, NOT hashed>",
  "params_id": "<derived, NOT hashed>"
}
```

### Byte-level derivation (Rust `flchain_fl_pow::ceremony_params_id` ==
Python `flchain_fl.ceremony.ceremony_params_id`)

```text
canonical_bytes = UTF-8( json.dumps(transcript minus
                    {transcript_hash, params_id, created_at},
                    sort_keys=True, separators=(",", ":")) )
transcript_hash = blake2b-256(canonical_bytes)

params_id = blake2b-256(
    "FLCHAIN-PARAMS-V1"            # 17 raw domain bytes, no length prefix
    ‖ transcript_hash              # 32 bytes
    ‖ len(N)              (u32, 4B big-endian)
    ‖ N                   (canonical minimal big-endian bytes)
    ‖ len(g)              (u32, 4B big-endian)
    ‖ g                   (canonical minimal big-endian bytes)
    ‖ len(h)              (u32, 4B big-endian)
    ‖ h                   (canonical minimal big-endian bytes)
    ‖ crt_prime_count     (u32, 4B big-endian)
    ‖ each crt_prime      (u64, 8B big-endian, declared order)
    ‖ lift_prime          (u64, 8B big-endian)
    ‖ threshold           (u16, 2B big-endian)
    ‖ randomness_bound_l  (u64, 8B big-endian)
)
```

On-chain rule (`validate_public_params_payload`, `AllowDemoParams = false`):
`transcript_hash != [0u8; 32]` AND `payload.params_id ==
ceremony_params_id(transcript_hash, N, g, h, task.crt_primes,
payload.lift_prime, payload.threshold, payload.randomness_bound_l)`, else
`CeremonyBindingInvalid`. For V2 tasks, `sketch_config.params_id` must carry
the same ceremony-bound id (existing `ParamsIdMismatch` check).

What this binds: the on-chain group parameters become publicly attributable
to exactly one published transcript. What it does NOT prove: that the
ceremony itself was honest or multi-party — that remains an off-chain
governance fact. Production deployment therefore reads the referenced
transcript file, requires a supported multi-party method with at least two
participant attestations, validates its parameter structure, and read-backs
the stored chain payload; an embedded hash alone is not trusted. Validate with
`scripts/verify_rsa_ceremony.py`. Cross-language golden vectors:
`fl/tests/test_ceremony.py` / `chain/pallets/fl-pow/src/tests.rs`.

### Distributed generation (documented future work)

Boneh-Franklin distributed RSA key generation (MPC — no party ever learns
the factorization) is the target production `generation_method`
(`"boneh-franklin-mpc"`); the transcript's `participants` +
`attestations` fields are shaped to record each party's share commitments.
It is NOT implemented in this repository; until it lands, production
deployments must use an externally run multi-party ceremony and record it in
this transcript format. Class groups (transparent setup) remain the
long-term replacement.

## Minimum Production Ceremony Record

Before a production task accepts commitments, publish a setup record containing:

- participant identities and software commit hash
- parameter choices: `rsa_bits`, shard count, privacy threshold, `secret_bits`
- transcript hash or audit artifact proving how `N` was generated
- final public parameters: `N`, `g`, `h`, `p_0`, `p_1..p_n`, threshold, `P_min`, `L`
- governance transaction or block hash that stored those parameters on-chain
- attestation that RSA factors were never known by a single production operator

The repository still does not implement distributed RSA generation itself. It
now fails production deployment validation unless an external distributed-RSA
ceremony record is supplied and validated. Class groups remain a future
replacement for eliminating the RSA setup assumption entirely.

The independent review hand-off, required questions and evidence checklist are
maintained in `docs/CRYPTO_AUDIT_SCOPE.md`. No repository test result should be
represented as completion of that external audit.

## Cryptographic transcript verification (A3)

`scripts/verify_ceremony.py` is the one command a validator runs before
voting to accept `set_public_params`:

```bash
python scripts/verify_ceremony.py path/to/transcript.json
python scripts/verify_ceremony.py --params-file path/to/params.json
```

It checks, in order: the transcript binding (`transcript_hash` +
`params_id` recompute from canonical bytes), the cryptography — g and h
must equal the canonical hash-to-QR_N derivation from N (labels
`flchain-g-v1` / `flchain-h-v1`; a substituted pair may hide a known
discrete-log relation, breaking commitment binding) and N must be odd,
composite, not a perfect power, free of factors below 100,000 and at
least the declared bits — and the policy (multi-party
`generation_method`, at least two distinct `participants`, non-empty
`attestations` for MPC methods). The same generator + modulus checks
are enforced at production admission in Rust
(`PublicParams::validate_with_policy`) and in the Python production
load path (`load_public_params_with_ceremony`); demo-scale moduli
(< 2048 bits) skip them with a loud notice and are rejected by
production chains at admission regardless.

The residual, deliberately out-of-scope trust: that no party knows the
factorization of N. That assurance comes from the EXTERNAL multi-party
generation procedure (Boneh-Franklin style MPC run with vetted tooling);
its evidence trail — per-participant identities and per-round
attestation hashes — is recorded in the transcript's `participants` and
`attestations` and audited off-chain. This repository intentionally
does not reimplement the MPC: unreviewed hand-rolled MPC cryptography
would weaken the ceremony, not strengthen it.
