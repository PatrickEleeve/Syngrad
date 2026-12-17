# Signed runtime upgrade rehearsal

Use the **CI** workflow on the rehearsal branch. Set `upgrade_builds`
to five comma-separated **Live smoke** run IDs for the revisions below,
in ascending spec order. Ordinary CI runs skip this opt-in job. The GitHub
Actions token is available only to the step that stages the trusted builds.
The job publishes a source and binary hash manifest and the finalized
observations after all three routes succeed.

| Spec | Source | Expected global FL version |
| --- | --- | --- |
| 54 | [`91bc0ea8f6`](https://github.com/PatrickEleeve/Syngrad/commit/91bc0ea8f6b15a526737f3ade18f5091027c1cdf) | 13 |
| 55 | [`f19aa3fcdb`](https://github.com/PatrickEleeve/Syngrad/commit/f19aa3fcdb8b1f42c818ac77ff47eedff1667ec2) | 13 |
| 56 | [`0cf8ada5be`](https://github.com/PatrickEleeve/Syngrad/commit/0cf8ada5beb53ecba7680946f2dd7cf81a427f27) | 13 |
| 57 | [`3d0e680506`](https://github.com/PatrickEleeve/Syngrad/commit/3d0e680506064db73e37ef186c8ddde682b68b6b) | 14 |
| 58 | [`398a6feed7`](https://github.com/PatrickEleeve/Syngrad/commit/398a6feed77cd5fdf222a013ca0163d0c97d7548) | 14 |

Run artifacts can expire. Rerun the matching trusted smoke build on the
same source revision, or build the five release nodes on hosted Linux.
Use the unmodified pinned toolchain and a genuine runtime Wasm build.
Never substitute a different commit for a missing artifact. Release
rehearsals for a new candidate must update the reviewed pins first.

## Running on Linux

Use Python 3.11 and the repository's `fl[substrate]` dependencies. The
staging command requires a signed-in GitHub CLI with Actions read access.
Supply the five run IDs in `UPGRADE_RUNS`. Use a new output directory.

```bash
work="$(mktemp -d)"
python scripts/stage_upgrade_nodes.py --runs "$UPGRADE_RUNS" --nodes "$work/nodes"
FLCHAIN_DEPLOYMENT_MODE=local CHAIN_ALLOW_DEV_KEYS=1 \
  python -m scripts.rehearse_upgrade --nodes "$work/nodes" --output "$work/test"
```

The runner accepts only a local binary directory and an output directory.
It launches disposable development chains on loopback using safe RPC,
private temporary databases, the seed replay policy, mandatory payload
roots and transcripts, and the reward halt. It accepts no external endpoint,
live database or compatibility override. Alice authorizes only
`System.set_code` through the development upgrade authority. Signers
register, bond, declare fingerprints, create and assign via ordinary calls.

## What to check

1. At spec 54, five registered workers and two bonded verifiers declare
   overlapping profiles. The chain has zero tasks and no active liabilities
   outside registration bonds. Check known metadata before scanning each
   empty storage prefix at a single finalized block. Close the source
   database before copying it for the two routes.
2. The same finalized ancestor, state root and genesis must be present on
   both forks. Use the spec 58 node host for the direct jump and each
   intermediate Wasm. Match the upgrade extrinsic hash to its dispatch and
   code-update events. Check installed code bytes, spec, FL version and
   storage after the child block has executed the upgrade hooks.
3. Check the version-one FlPow storage marker from 55 onward. The empty
   queue cursor must be at the next block and offset zero. At 56 and
   later the two index buckets must reproduce the old verifier scan in
   order. Preserve registration order, capabilities, fingerprints and named
   reserves on every step. The candidate client must reject specs 54–57.
4. At 58 check the scheduler limits, a signed zero-budget task, a
   permissionless assignment crank and five distinct placements. Verify
   the finalized assignment on restart. Compare both routes and a fresh
   spec 58 control, allowing independent insertion order on fresh genesis.

The report compares selected application state. The two forks have
different block histories, transaction fees and timestamps. Check repeat
migration idempotence separately with the runtime test
`capacity_upgrade_hooks_converge_on_drained_legacy_state`. The separate
queue migration tests cover nonempty legacy buckets. This exercise does
not convert a live three-person assignment or establish an operator's
production drain. Follow [the cutover procedure](../COMPAT.md) and
[committee replay](committee-replay.md) before considering deployment.
