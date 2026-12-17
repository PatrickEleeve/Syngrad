#!/usr/bin/env python3
"""Refresh protocol-fact tables in docs from ``protocol/current-capabilities.json``.

FL-001 keeps README.md, docs/ARCHITECTURE.md and docs/CONSENSUS.md from
becoming stale: each document owns one marked block, and this script replaces
exactly that block with a generated "Current implementation" table. CI runs
``--check`` so hand-editing a protocol fact into the documents without
updating the manifest (or vice versa) fails loudly.

Markers are HTML comments, so the generated tables never perturb rendered
output:

    <!-- FLCHAIN-CURRENT-IMPLEMENTATION:START -->
    ...
    <!-- FLCHAIN-CURRENT-IMPLEMENTATION:END -->
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "protocol" / "current-capabilities.json"
TARGETS = [
    ROOT / "README.md",
    ROOT / "docs" / "ARCHITECTURE.md",
    ROOT / "docs" / "CONSENSUS.md",
]
START = "<!-- FLCHAIN-CURRENT-IMPLEMENTATION:START -->"
END = "<!-- FLCHAIN-CURRENT-IMPLEMENTATION:END -->"
BLOCK_RE = re.compile(re.escape(START) + r".*?" + re.escape(END), re.DOTALL)


def table(manifest: dict) -> str:
    flags = (
        "| PoTT required in production | "
        f"`{bool(manifest['pott_required_in_production'])}` |\n"
        "| Payload root required in production | "
        f"`{bool(manifest['payload_root_required_in_production'])}` |\n"
        "| Default audit policy configured in production | "
        f"`{bool(manifest['default_audit_policy_configured_in_production'])}` |\n"
        "| Unattested finalize allowed in production | "
        f"`{bool(manifest['unattested_finalize_allowed_in_production'])}` |\n"
        "| Per-shard aggregation rounds | "
        f"`{bool(manifest['per_shard_rounds'])}` |\n"
        "| VSS in commitments | "
        f"`{bool(manifest['vss_in_commitment'])}` |\n"
        "| Production unpriced tasks | "
        f"`{bool(manifest['unpriced_tasks_allowed_in_production'])}` |\n"
    )
    return (
        "| Capability | Value |\n"
        "|---|---:|\n"
        "| Runtime `spec_version` | `{runtime_spec_version}` |\n"
        "| FL protocol version | `{fl_protocol_version}` |\n"
        "| Consensus | `{consensus}` |\n"
        "| Validator source | `{validator_source}` |\n"
        "| Audit probability (bps) | `{audit_probability_bps}` |\n"
        "| Audited PoTT steps per round | `{audited_steps_per_round}` |\n"
        "| Base audit committee size | `{base_audit_committee_size}` |\n"
        "| Minimum eligible audit verifiers | `{min_eligible_audit_verifiers}` |\n"
        "| Minimum assigned workers per shard | `{min_workers_per_shard}` |\n"
        "| MAD minimum actual openings | `{min_robust_cohort}` |\n"
        "| Active workers / tasks per assignment call | `{max_active_workers}` / `{max_tasks_per_assignment_call}` |\n"
        "| Worker capacity scope / counter | `{worker_capacity_scope}` / `{worker_occupancy_storage}` |\n"
        "| Assignments / commitments per task epoch | `{max_assignments_per_task}` / `{max_verified_commitments_per_epoch}` |\n"
        "| Archived epochs / audit entries per task | `{max_archived_commitment_epochs}` / `{max_task_audit_entries}` |\n"
        "| Audit commit phase (blocks) | `{audit_commit_phase_blocks}` |\n"
        "| Audit vote total window (blocks) | `{audit_vote_total_blocks}` |\n"
        "| Audit outcomes | `{audit_outcomes}` |\n"
        "| `INCONCLUSIVE` reward policy | `{inconclusive_reward_policy}` |\n"
        "| `retry_audit_committee` call index | "
        "`{retry_audit_committee_call_index}` |\n"
        "| Reward funding model | `{reward_funding_model}` |\n"
        "| Reward sovereign `PalletId` | `{reward_pallet_id}` |\n"
        "| Reward claimable on chain | `{reward_claimable_on_chain}` |\n"
        "| Reward maturity policy | `{reward_maturity_finality_policy}` |\n"
        "| Reward maturity delay (blocks) | `{reward_maturity_delay_blocks}` |\n"
        "| Reward maturity batch cap | `{reward_maturity_batch_limit}` |\n"
        "| `mature_rewards` / `claim_rewards` call indices | "
        "`{mature_rewards_call_index}` / `{claim_rewards_call_index}` |\n"
        "| Legacy Root reward funding | `{legacy_root_reward_funding_enabled}` |\n"
        "| Undrawn task escrow policy | `{leftover_task_escrow_policy}` |\n"
        "| Reward slash/residue sink | `{reward_slash_sink}` |\n"
        "| Per-epoch reward backing | `{reward_epoch_backing_policy}` |\n"
        "| Legacy epoch-pool rollout | `{reward_legacy_epoch_pool_policy}` |\n"
        "| Task completion policy | `{task_completion_policy}` |\n"
        "| Task completion request/finalize call indices | "
        "`{task_completion_request_call_index}` / "
        "`{task_completion_finalize_call_index}` |\n"
        "| Task completion cooldown (blocks) | "
        "`{task_completion_cooldown_blocks}` |\n"
        "| Task completion drain scope | `{task_completion_drain_scope}` |\n"
        "| Rejects new commitments after completion request | "
        "`{task_completion_rejects_new_commitments}` |\n"
        "| Completion escrow recipient | `{task_completion_refund_recipient}` |\n"
        "| Completion snapshot policy | `{task_completion_snapshot_policy}` |\n"
        "| Missing completion snapshot | "
        "`{task_completion_missing_snapshot_policy}` |\n"
        "| Completion request weight bound | "
        "`{task_completion_request_weight_bound}` |\n"
        "| Completion carry policy | `{task_completion_carry_policy}` |\n"
        "| Completion guard storage | `{task_completion_guard_storage}` |\n"
        "| Closing-epoch terminal failure | "
        "`{task_completion_terminal_failure_policy}` |\n"
        "| Creator reward escrow accounting | `{creator_reward_escrow_policy}` |\n"
        "| Creator reward escrow storage | `{creator_reward_escrow_storage}` |\n"
        "| Commitment profiles | `{commitment_profiles}` |\n"
        "| Runtime pallets | `{runtime_pallets}` |\n"
        "| Protobuf package | `{protobuf_package}` |\n"
        "| Protobuf `protocol_version` fields | "
        "`{protobuf_protocol_version_fields}` |\n"
        "| Protobuf `protocol_version` read defaults | "
        "`{protobuf_protocol_version_default_values}` |\n"
        "| Python min supported runtime spec | "
        "`{python_min_supported_runtime_spec}` |\n"
        "{flags}"
    ).format(
        consensus=", ".join(manifest["consensus"]),
        audit_outcomes=", ".join(manifest["audit_outcomes"]),
        commitment_profiles=", ".join(manifest["commitment_profiles"]),
        task_completion_guard_storage=", ".join(
            manifest["task_completion_guard_storage"]
        ),
        protobuf_protocol_version_default_values=", ".join(
            str(value)
            for value in manifest["protobuf_protocol_version_default_values"]
        ),
        runtime_pallets=", ".join(manifest["runtime_pallets"]),
        flags=flags,
        **{
            key: value
            for key, value in manifest.items()
            if key
            not in {
                "consensus",
                "audit_outcomes",
                "commitment_profiles",
                "task_completion_guard_storage",
                "protobuf_protocol_version_default_values",
                "runtime_pallets",
            }
        },
    )


def apply(document: str) -> str:
    block = f"{START}\n{table(json.loads(MANIFEST_PATH.read_text(encoding='utf-8')))}\n{END}"
    if BLOCK_RE.search(document):
        return BLOCK_RE.sub(lambda _: block.replace("\\", "\\\\"), document)
    marker = START
    if marker not in document:
        raise ValueError("document has no insertion marker")
    return document.replace(marker, block)


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"--check", "--update"}:
        print(__doc__, file=sys.stderr)
        return 2
    mode = sys.argv[1]
    changed: list[Path] = []
    for path in TARGETS:
        original = path.read_text(encoding="utf-8")
        try:
            updated = apply(original)
        except ValueError as exc:
            print(
                f"update_docs_from_manifest: VIOLATION: {path}: {exc}", file=sys.stderr
            )
            return 1
        if updated != original:
            changed.append(path)
            if mode == "--update":
                path.write_text(updated, encoding="utf-8")
    if mode == "--update":
        for path in changed:
            print(f"{path}: updated current-implementation block")
        if not changed:
            print("docs current-implementation blocks: up to date")
        return 0
    if changed:
        for path in changed:
            print(
                f"update_docs_from_manifest: VIOLATION: {path} is stale; "
                "run scripts/update_docs_from_manifest.py --update",
                file=sys.stderr,
            )
        return 1
    print("docs current-implementation blocks: up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
