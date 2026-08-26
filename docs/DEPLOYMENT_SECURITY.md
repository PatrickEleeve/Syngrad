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

- `USE_RUST_VSS=1`; the pure Python VSS prover is local-development only.
- `RSA_SETUP_TRANSCRIPT_PATH` pointing to a transcript accepted by
  `scripts/verify_rsa_ceremony.py`.
- A non-zero `flPow.dpBudgetLimitMilli`; the checked-in production genesis
  patch uses `100000` and is gated in CI/release.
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
  Protocol 5 fsyncs one exact signed envelope there before committing its
  SHA-256 with call 19; losing or rewriting those bytes after an ambiguous
  response is not safe recovery.
- `FLCHAIN_AUDIT_REVEAL_STORE=s3` for a production multi-host stack, with
  separate writer (worker), reader (verifier) and janitor (cleanup) IAM
  principals. Require the 12-digit expected bucket owner, explicit region,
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
  locked version. Never place selected records or seeds in logs or a publicly
  readable bucket.
- Run `scripts/check_audit_reveal_s3.py` read-only against the provisioned
  bucket and KMS policy. Its `--offline-template-only` mode validates the
  checked-in CloudFormation shape, but does not prove live cloud permissions,
  durability, cleanup or multi-machine behavior. It also does not certify an
  S3-compatible endpoint's `If-None-Match`, current-version or IAM-policy-key
  semantics.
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
- Treat S3/IAM/KMS as a trusted control plane, not a cryptographic verifier.
  SSE-KMS is server-side encryption and every authorized reader can see the raw
  audit records. Missing, unreadable, malformed, wrong-digest or
  authentication-invalid material is `INCONCLUSIVE`, never PASS or worker FAIL;
  the object store cannot attribute availability failure.
- Keep `FLCHAIN_AUDIT_REVEAL_STORE=local` and
  `FLCHAIN_DP_AUDIT_REVEAL_DIR` limited to an explicitly acknowledged
  `FLCHAIN_SINGLE_HOST_REHEARSAL=1`; do not export the POSIX mailbox as a
  production multi-host bridge.
- No `FLCHAIN_ALLOW_INSECURE_UNMASK=1`; DH dropout recovery uses precommitted
  unmask-share openings by default.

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
- Distributed RSA generation is consumed as an external ceremony transcript; the
  repository still does not implement the MPC ceremony itself.
- Independent third-party review of the custom commitment/range/mod proof and
  secure-aggregation implementations remains an external Phase 7/8 dependency;
  passing repository tests is not a substitute for that audit.
- Transparent class-group parameters remain future work and are rejected by the
  current RSA ceremony verifier.
- Production overlays mount aggregator TLS material, but Compose still does not
  provide a secret manager, certificate/key rotation, S3 bucket/IAM/KMS policy,
  retention/versioning or multi-host audit-reveal acceptance evidence. Supply
  those in the deployment platform rather than committing secrets to env files.
