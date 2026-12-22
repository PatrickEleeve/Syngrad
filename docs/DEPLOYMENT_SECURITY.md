# Deployment Security Checklist

FLChain's checked-in Docker and host scripts are validated local-development
topologies. Treat them as a starting point, not a production validator runbook.

## Local-Only Defaults

The following settings are intentionally allowed only for local smoke tests:

- `--alice`, `--bob`, `--charlie`, `--dave`, and other public dev authorities
- `--unsafe-force-node-key-generation`
- `//Alice`, `//Bob`, and other public dev signer URIs
- `CHAIN_ALLOW_DEV_KEYS=1`
- `FLCHAIN_ALLOW_INSECURE_GRPC=1`
- `FLCHAIN_RPC_CORS=all`
- container-internal binds such as `AGGREGATOR_HOST=0.0.0.0`

Published host ports default to `127.0.0.1`. Do not change bind-host variables
to `0.0.0.0` unless the service is behind an explicit firewall or reverse proxy.

## Production Gate

Before launching any non-local stack:

```bash
python3 scripts/validate_deployment_env.py --mode production /path/to/prod.env
python3 scripts/check_prod_spec.py /path/to/production-chain-spec.json
python3 scripts/security_audit.py
```

`FLCHAIN_DEPLOYMENT_MODE=production` also makes the node container fail closed
at startup if local dev authority flags, `--rpc-methods Unsafe`, `rpc-cors=all`,
or public bind defaults are present.

Production validation also requires:

- No retired VSS settings (`USE_RUST_VSS`, `RSA_SETUP_TRANSCRIPT_PATH`,
  `RSA_PARAMS_ID`, `FLCHAIN_PARAMS_FILE`, `FLCHAIN_PARAMS_HOST_PATH`, the
  legacy-VSS opt-ins). FL protocol 9 removed VSS (ADR 0055); the gate names
  any that remain so a stale env file is not mistaken for a current one.
- A non-zero `flPow.dpBudgetLimitMilli`; the checked-in production genesis
  patch uses `100000` and is gated in CI/release.
- Confirm the ADR 0088 on-chain reward kill-switch
  `computeGovernance.rewardsHalted` (`RewardsHalted`) matches the release
  posture (`true` in the checked-in public-testnet candidate patch until
  fleet calibration, soak, and independent audit prerequisites in
  `docs/PRODUCTION_READINESS.md` are satisfied).
- Durable, private `FLCHAIN_DP_STATE_FILE` and `FLCHAIN_VRF_SEED_FILE` storage.
  The worker derives its bounded pre-selection audit-reveal state path beside
  the DP state (or uses `FLCHAIN_AUDIT_REVEAL_STATE_FILE`) and enforces a 0700
  directory plus 0600 atomic file. The entire `/var/lib/flchain` worker volume
  must survive restarts; losing it turns answerable selections into terminal
  nonpayable `INCONCLUSIVE` outcomes.
  Losing the former makes tight local accounting unavailable; changing the
  latter conflicts with the immutable on-chain VRF identity.
- Alert on `round_submission_recovery_parked`. The worker's private state is a
  write-ahead guard (`prepared/submitting/confirmed` plus
  `opening_published`): an attempted submission with unknown inclusion is not
  safe to retrain. Restore authoritative chain RPC and, for a confirmed V2
  commitment, restore the exact aggregator round materials or follow an
  explicitly approved stuck-epoch recovery procedure. Deleting the state file
  to clear the alert can destroy the only audit opening and is not a recovery.
- Durable private `FLCHAIN_PREPARED_AUDIT_REVEAL_DIR` storage on each worker.
  Protocol 5+ fsyncs one exact signed envelope there before committing its
  SHA-256 with call 19; losing or rewriting those bytes after an ambiguous
  response is not safe recovery.
- `FLCHAIN_AUDIT_REVEAL_STORE=s3` or `FLCHAIN_AUDIT_REVEAL_STORE=gcs` for a
  production multi-host stack, with separate writer (worker), reader (verifier)
  and janitor (cleanup) IAM principals (do not mix S3 and GCS settings).
  - **S3**: Require the 12-digit expected bucket owner, explicit region,
    HTTPS verification, a customer-managed KMS key ARN in
    `FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID`, provider checksums, object versioning
    and `FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS` in `1..3650` covering the
    challenge window. A custom endpoint requires HTTPS and an explicit absolute
    `FLCHAIN_AUDIT_REVEAL_S3_CA_BUNDLE`, but that does not prove production
    equivalence. Independently accept its conditional-write/current-version
    semantics and policy-key enforcement; fake-S3/MinIO tests and the current
    production gate do not certify them. Bucket policy must use both
    `s3:if-none-match` and `s3:ObjectCreationOperation` to deny non-conditional
    object creation, and prevent workers from overwrite/delete and readers from
    write/delete. The reference janitor policy contains only `s3:GetObject` and
    `s3:DeleteObjectVersion`; `s3:DeleteObject` is deliberately forbidden so it
    cannot add a delete marker. After terminal chain state it deletes by observed
    `VersionId`; COMPLIANCE Object Lock is expected to return 403 until
    retention expires, so the cleanup queue must defer and retry. An unversioned
    delete marker only makes ordinary GET return 404 and does not erase the
    locked version.
  - **GCS**: Require `FLCHAIN_AUDIT_REVEAL_GCS_BUCKET`, numeric project owner
    pin (`FLCHAIN_AUDIT_REVEAL_GCS_PROJECT_NUMBER`), Uniform Bucket-Level Access
    (UBLA), customer-managed CMEK (`FLCHAIN_AUDIT_REVEAL_GCS_KMS_KEY_NAME` and
    matching `FLCHAIN_AUDIT_REVEAL_GCS_LOCATION`), locked bucket retention at or
    above `FLCHAIN_AUDIT_REVEAL_GCS_MIN_RETENTION_DAYS` (`1..3650`), and
    separate writer/reader/janitor service accounts (prefer workload identity
    ADC over static key files). Cleanup deletes by generation with
    `if_generation_match` and retries after locked retention expires.
  Never place selected records or seeds in logs or a publicly readable bucket.
- Run `scripts/check_audit_reveal_s3.py` (for S3) or the GCS preflight checks
  read-only against the provisioned bucket and KMS policy. `--offline-template-only`
  validates the checked-in CloudFormation shape, but does not prove live cloud
  permissions, durability, cleanup or multi-machine behavior. It also does not
  certify an S3-compatible endpoint's `If-None-Match`, current-version or
  IAM-policy-key semantics.
- Deploy `scripts/audit-reveal-s3-cloudformation.json` once per chain/region in
  one AWS account, passing the actual `ReaderRoleName` and `JanitorRoleName` so
  their policies are attached; the stack fails closed if those role names are
  equal. Deploy a uniquely named
  `scripts/audit-reveal-s3-writer-cloudformation.json` stack once per worker,
  passing only `BaseStackName`, `WriterRoleName` and the worker's
  `WorkerPrefix`. The writer stack imports bucket, owner, KMS key, genesis and
  audit-reveal prefix from the base stack and limits that role to one worker
  prefix. Never reuse `WriterRoleName` for the reader, janitor or another
  worker. Because CloudFormation cannot compare role names across these
  independently deployed stacks, deployment acceptance must inspect actual
  managed-policy attachments and reject any reuse. CloudFormation exports do
  not cross account or region. Cross-account roles require a separately
  reviewed KMS key policy and are unsupported by these reference templates.
- Confirm that the namespace genesis is read from the connected chain and that
  any configured `FLCHAIN_AUDIT_REVEAL_GENESIS_HASH` matches it. A copied
  object from another chain or a differently encoded envelope must not be
  accepted merely because its task coordinates match.
- Keep the verifier memory limit at or above the calibrated 512 MiB profile and
  do not disable the reveal reader's byte, JSON structure, mapping, tensor
  rank/element or dtype caps. A signed worker is still an untrusted parser input;
  cap violations are `INCONCLUSIVE`/abstention.
- Treat S3/GCS/IAM/KMS as a trusted control plane, not a cryptographic verifier.
  Server-side KMS encryption still allows every authorized reader to see the raw
  audit records. Missing, unreadable, malformed, wrong-digest or
  authentication-invalid material is `INCONCLUSIVE`, never PASS or worker FAIL;
  the object store cannot attribute availability failure.
- Keep `FLCHAIN_AUDIT_REVEAL_STORE=local` and
  `FLCHAIN_DP_AUDIT_REVEAL_DIR` limited to an explicitly acknowledged
  `FLCHAIN_SINGLE_HOST_REHEARSAL=1`; do not export the POSIX mailbox as a
  production multi-host bridge.
- Deploy the runtime, workers, aggregator and verifiers from the same revision.
  Check the node's `specVersion` against the Python client range and the
  network FL protocol against `fl_protocol_version` in the
  [capability manifest](../protocol/current-capabilities.json). Spec 54 uses
  FL 13. The spec 55 upgrade requires FL 14 and a spec 55 client. Drain active
  rounds and openings before that upgrade, or reset the test chain as described
  in [COMPAT](COMPAT.md). The aggregator's unmask-plan provider
  must read one GRANDPA-finalized chain decision and persist the finality
  reference, exact survivor/dropped sets and plan hash. Best-head or
  timeout-local dropout classifications are not production authorization.
- Treat the setup bundle's semantic fields, not raw sr25519 signature bytes, as
  the immutable retry boundary. A byte-different valid signature for the same
  tuple is idempotent; retain the first accepted-and-persisted signature, and
  reject any signed-field change.
- Set `FLCHAIN_THRESHOLD_UNMASK=1` for production worker and aggregator roles.
  Give each worker an absolute, private, durable
  `FLCHAIN_THRESHOLD_UNMASK_STATE_DIR` for masking, identity, independent relay
  and self-mask keys; encrypted outgoing envelopes; decrypted holder shares;
  and its fsync ACK/reveal journal. Give it a distinct absolute
  `FLCHAIN_RECEIPT_DIR` for signed protocol evidence; completion receipts must
  survive record-bound compaction and remain until positive finalized
  settlement. Give the aggregator an absolute
  `FLCHAIN_UNMASK_RELAY_STATE_FILE` on an independent private durable volume for
  frozen contexts, opaque relay envelopes, the ACK barrier, immutable plans
  and reveal-class locks, plus a distinct absolute
  `FLCHAIN_AGGREGATOR_ROUND_STATE_FILE` for admitted inputs and phase recovery.
  Parent directories and database/sidecar files must remain 0700/0600. Neither
  file may reuse `AGGREGATOR_STATE_FILE`: model checkpoint, active input and
  secret-bearing relay state have different failure and access boundaries.
  Startup or restart must fail closed when any required state is absent,
  unreadable or contradictory. Do not delete state to clear an alert,
  regenerate a different cohort, or proceed from an upload that lacks the
  intended holder's fsync ACK.
- Treat finalized settlement as the sole threshold-state deletion authority on
  both roles. `SESSION_RETENTION_EPOCHS` and another task's higher epoch must
  not prune a live contribution. Worker and aggregator retain exact
  contribution contexts unless a GRANDPA-finalized
  `is_task_epoch_settled(task, epoch)` read is positively true; false,
  malformed and failed reads retain state. Deletion is atomic and a persistence
  failure enters the role's fail-closed fault state. Provision and alert on
  private storage for the longest unresolved recovery horizon instead of
  deleting it by age.
- Keep masking and relay X25519 keys distinct. Dealer-to-holder share envelopes
  must remain end-to-end encrypted with the protocol-6 X25519 +
  domain-separated HKDF + ChaCha20-Poly1305 codec; the aggregator must never
  receive plaintext distribution shares. Restrict holder-state permissions and
  backups because a malicious reconstruction threshold can disclose secrets.
- Enforce the protocol-6 reveal matrix: pairwise-DH shares only for dealers in
  the immutable dropped set; survivor self-mask seeds only, directly or by
  threshold fallback. Never release both secret classes for one dealer/plan.
  Require `max(ceil(2n/3), share_threshold + 1)` survivors at plan admission,
  and reject a cohort above 255 rather than reusing or truncating holder IDs.
  Require every proposed survivor's exact seed-bound sketch opening to be
  durably accepted before the plan freezes. Production authoritative
  admission also requires the bonded aggregator receipt signer; missing or
  failing signer material must abort before state is persisted or ACKed.
- Never set `FLCHAIN_ALLOW_INSECURE_UNMASK=1` in production. The legacy
  non-threshold unmask path accepts a raw 8-byte signed share with no DH
  commitment binding, so a revealer can blind-inject arbitrary coordinate
  values — it has no adversarial security and exists for dev/test fixtures
  only (see `_verify_unmask_share_locked` in `fl/flchain_fl/aggregator.py`).
  The value-based `RevealUnmaskShares` and per-coordinate
  `RevealVectorUnmask` encodings are not fallbacks for a protocol-6 round.

## Required Replacements

- Use a non-dev chain spec and long-lived validator/session keys.
- Use private signer material or a keystore; never use public dev URI signers.
- Disable plaintext gRPC unless all traffic is isolated on a trusted local
  network. Prefer mTLS or a mutually authenticated service mesh.
- Set `FLCHAIN_GRAFANA_ADMIN_PASSWORD` outside tracked files before enabling the
  monitoring profile.
- Use HTTPS Debian mirrors. The Docker mirror configuration script rejects
  plaintext mirror URLs and unsafe shell metacharacters.
- Keep Docker images on explicit version tags or digests. The audit script
  rejects untagged and `latest` image references.

## Remaining Production Work

- Multi-machine validator topology has not been fully validated in this repo.
- Independent third-party review of the secure-aggregation, threshold-recovery
  and commitment/opening implementations remains an external Phase 7/8 dependency;
  passing repository tests is not a substitute for that audit.
- Production overlays mount aggregator TLS material, but Compose still does not
  provide a secret manager, certificate/key rotation, S3 bucket/IAM/KMS policy,
  retention/versioning or multi-host audit-reveal acceptance evidence. Supply
  those in the deployment platform rather than committing secrets to env files.
- Protocol-6 encrypted relay and durable-ACK behavior has repository coverage,
  but holder independence, partition recovery, restart ordering and threshold
  availability have not been accepted on a real multi-machine deployment.
  Do not infer those results from single-host tests.
