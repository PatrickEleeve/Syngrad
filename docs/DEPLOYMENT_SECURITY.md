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
  Losing the former makes tight local accounting unavailable; changing the
  latter conflicts with the immutable on-chain VRF identity.
- A private `FLCHAIN_DP_AUDIT_REVEAL_DIR` shared only between the worker and
  authorized committee operator on that host. For cross-host transport, carry
  this consume-on-read payload over an authenticated confidential channel;
  never place selected seeds in logs or public object storage.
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
- The Compose files do not provide TLS termination, secret storage, or key
  rotation. Add those in the deployment platform rather than committing secrets
  to env files.
