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
- A private `FLCHAIN_DP_AUDIT_REVEAL_DIR` on an explicitly acknowledged trusted
  single host. Workers write sr25519-authenticated v2 envelopes, verifier mounts
  are read-only, and the operator has write access only for its durable terminal
  cleanup queue. Missing/malformed/authentication-invalid material is
  `INCONCLUSIVE`, never worker FAIL. Retain it through the challenge window;
  never place selected records or seeds in logs or public object storage.
- Keep the verifier memory limit at or above the calibrated 512 MiB profile and
  do not disable the reveal reader's byte, JSON structure, mapping, tensor
  rank/element or dtype caps. A signed worker is still an untrusted parser input;
  cap violations are `INCONCLUSIVE`/abstention.
- Do not export that POSIX mailbox as a production multi-host bridge. A real
  release remains blocked on authenticated/confidential remote DA with
  per-worker write ACLs, verifier read ACLs and supervised terminal cleanup.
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
  provide a secret manager, certificate/key rotation or remote audit-reveal DA.
  Supply those in the deployment platform rather than committing secrets to env
  files.
