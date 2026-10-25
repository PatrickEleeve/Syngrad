# Cryptographic Setup (retired)

Until runtime spec 44 this page specified the RSA-group setup for the VSS
integer commitment: demo versus production parameter modes, the
`FLCHAIN-PARAMS-V1` params-id preimage, the `flchain-ceremony-transcript-v1`
schema, and the `scripts/gen_params.py` / `scripts/verify_rsa_ceremony.py` /
`scripts/verify_ceremony.py` tooling.

FL protocol 9 / runtime spec 44 removed VSS from the production profile
([ADR 0055](adr/0055-vss-in-the-production-profile.md)). The commitment no
longer carries an integer commitment or NIZK proofs, `set_public_params` and
`AllowDemoParams` are gone, and the setup tooling was deleted. Nothing in the
current protocol rests on an RSA modulus, so there is no setup ceremony to run.

The task's `params_id` survives as an opaque, non-zero parameter-set tag in
`SketchConfig`. When the creator supplies none it defaults to
`blake2b-256("FLCHAIN-TASK-PARAMS-V1" ‖ task_id (u64 BE) ‖ model_hash)`
(`flchain_fl.chain_client.default_task_params_id`).

The full text of the retired specification is in git history before the
spec-44 change.
