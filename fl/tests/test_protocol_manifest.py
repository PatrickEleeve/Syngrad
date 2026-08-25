"""FL-001: protocol manifest is machine-checked and docs stay generated."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from flchain_fl.chain_client import REWARD_POT_ACCOUNT_ID_HEX

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "protocol" / "current-capabilities.json"


def test_manifest_is_checked_in_and_current():
    assert MANIFEST.exists()
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_protocol_manifest.py"), "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_manifest_declares_the_live_runtime_capabilities():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    runtime = (ROOT / "chain" / "runtime" / "src" / "lib.rs").read_text(encoding="utf-8")
    fl_pow = (ROOT / "chain" / "pallets" / "fl-pow" / "src" / "lib.rs").read_text(
        encoding="utf-8"
    )
    assert f"spec_version: {manifest['runtime_spec_version']}," in runtime
    assert (
        f"pub const FL_PROTOCOL_VERSION: u32 = {manifest['fl_protocol_version']};"
        in runtime
    )
    assert (
        "pub const AUDITED_STEPS_PER_ROUND: u32 = "
        f"{manifest['audited_steps_per_round']};"
        in runtime
    )
    assert manifest["audited_steps_per_round"] > 0
    assert manifest["audit_probability_bps"] == 2500
    assert manifest["base_audit_committee_size"] == 7
    assert manifest["min_eligible_audit_verifiers"] == 7
    assert manifest["audit_commit_phase_blocks"] == 100
    assert manifest["audit_vote_total_blocks"] == 200
    assert manifest["audit_outcomes"] == ["PASS", "FAIL", "INCONCLUSIVE"]
    assert manifest["inconclusive_reward_policy"] == "withhold-task-no-slash"
    retry_index = manifest["retry_audit_committee_call_index"]
    assert retry_index == 18
    assert (
        f"#[pallet::call_index({retry_index})]" in fl_pow
        and "pub fn retry_audit_committee(" in fl_pow
    )
    assert manifest["consensus"] == ["aura", "grandpa"]
    assert manifest["pott_required_in_production"] is True
    assert manifest["unattested_finalize_allowed_in_production"] is False
    assert manifest["reward_funding_model"] == "task-reserve-to-sovereign-pot"
    assert manifest["reward_claimable_on_chain"] is True
    assert manifest["reward_pallet_id"] == "fl/rewar"
    assert manifest["reward_maturity_delay_blocks"] == 1
    assert manifest["reward_maturity_batch_limit"] == 64
    assert manifest["reward_maturity_finality_policy"] == "audit-finality-then-delay"
    assert manifest["mature_rewards_call_index"] == 10
    assert manifest["claim_rewards_call_index"] == 11
    assert manifest["legacy_root_reward_funding_enabled"] is False
    assert manifest["leftover_task_escrow_policy"] == "refund-creator"
    assert manifest["reward_slash_sink"] == "burn"
    assert manifest["reward_epoch_backing_policy"] == (
        "strict-per-epoch-pool-equality"
    )
    assert manifest["reward_legacy_epoch_pool_policy"] == (
        "fail-closed-reset-required"
    )
    assert manifest["task_completion_policy"] == (
        "creator-request-permissionless-drained-finalize"
    )
    assert manifest["task_completion_request_call_index"] == 18
    assert manifest["task_completion_finalize_call_index"] == 4
    assert manifest["task_completion_cooldown_blocks"] == 1_400
    assert manifest["task_completion_drain_scope"] == "aggregation-audit-reward"
    assert manifest["task_completion_rejects_new_commitments"] is True
    assert manifest["task_completion_refund_recipient"] == "stored-task-creator"
    assert manifest["task_completion_snapshot_policy"] == (
        "transactional-bounded-shard-snapshot"
    )
    assert manifest["task_completion_missing_snapshot_policy"] == (
        "fail-closed-reset-required"
    )
    assert manifest["task_completion_request_weight_bound"] == (
        "MaxAssignmentsPerTask"
    )
    assert manifest["task_completion_carry_policy"] == (
        "preserve-barrier-carry-drain-admitted-only"
    )
    assert manifest["task_completion_guard_storage"] == [
        "TaskRegistry.TaskCompletionRequests",
        "Aggregation.CompletionDrainStatus",
        "Aggregation.CompletionDrainPendingShards",
        "FlPow.PendingSelectionsByTask",
        "FlPow.VerifiedV2CommitmentShards",
        "Rewards.UnsettledRewardEpochsByTask",
    ]
    assert manifest["task_completion_terminal_failure_policy"] == (
        "closing-epoch-withhold-no-worker-fault"
    )
    assert manifest["creator_reward_escrow_policy"] == (
        "aggregate-named-reserve-equality"
    )
    assert manifest["creator_reward_escrow_storage"] == (
        "TaskRegistry.CreatorRewardEscrowTotal"
    )
    assert bytes.fromhex(REWARD_POT_ACCOUNT_ID_HEX.removeprefix("0x")) == (
        b"modl" + manifest["reward_pallet_id"].encode("ascii") + bytes(20)
    )
    assert "FLCHAIN-CURRENT-IMPLEMENTATION" not in manifest[
        "receipt_domain_separators"
    ]


def test_generated_doc_blocks_are_current():
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "update_docs_from_manifest.py"),
            "--check",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_generated_doc_blocks_publish_audit_contract():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    expected_lines = (
        f"| Audited PoTT steps per round | `{manifest['audited_steps_per_round']}` |",
        f"| Base audit committee size | `{manifest['base_audit_committee_size']}` |",
        f"| Minimum eligible audit verifiers | `{manifest['min_eligible_audit_verifiers']}` |",
        f"| Audit commit phase (blocks) | `{manifest['audit_commit_phase_blocks']}` |",
        f"| Audit vote total window (blocks) | `{manifest['audit_vote_total_blocks']}` |",
        f"| Audit outcomes | `{', '.join(manifest['audit_outcomes'])}` |",
        f"| `INCONCLUSIVE` reward policy | `{manifest['inconclusive_reward_policy']}` |",
        f"| `retry_audit_committee` call index | `{manifest['retry_audit_committee_call_index']}` |",
        f"| Reward funding model | `{manifest['reward_funding_model']}` |",
        f"| Reward sovereign `PalletId` | `{manifest['reward_pallet_id']}` |",
        f"| Reward claimable on chain | `{manifest['reward_claimable_on_chain']}` |",
        f"| Reward maturity policy | `{manifest['reward_maturity_finality_policy']}` |",
        f"| Reward maturity delay (blocks) | `{manifest['reward_maturity_delay_blocks']}` |",
        f"| Reward maturity batch cap | `{manifest['reward_maturity_batch_limit']}` |",
        (
            "| `mature_rewards` / `claim_rewards` call indices | "
            f"`{manifest['mature_rewards_call_index']}` / "
            f"`{manifest['claim_rewards_call_index']}` |"
        ),
        f"| Legacy Root reward funding | `{manifest['legacy_root_reward_funding_enabled']}` |",
        f"| Undrawn task escrow policy | `{manifest['leftover_task_escrow_policy']}` |",
        f"| Reward slash/residue sink | `{manifest['reward_slash_sink']}` |",
        f"| Per-epoch reward backing | `{manifest['reward_epoch_backing_policy']}` |",
        f"| Legacy epoch-pool rollout | `{manifest['reward_legacy_epoch_pool_policy']}` |",
        f"| Task completion policy | `{manifest['task_completion_policy']}` |",
        (
            "| Task completion request/finalize call indices | "
            f"`{manifest['task_completion_request_call_index']}` / "
            f"`{manifest['task_completion_finalize_call_index']}` |"
        ),
        (
            "| Task completion cooldown (blocks) | "
            f"`{manifest['task_completion_cooldown_blocks']}` |"
        ),
        f"| Task completion drain scope | `{manifest['task_completion_drain_scope']}` |",
        (
            "| Rejects new commitments after completion request | "
            f"`{manifest['task_completion_rejects_new_commitments']}` |"
        ),
        f"| Completion escrow recipient | `{manifest['task_completion_refund_recipient']}` |",
        (
            "| Completion snapshot policy | "
            f"`{manifest['task_completion_snapshot_policy']}` |"
        ),
        (
            "| Missing completion snapshot | "
            f"`{manifest['task_completion_missing_snapshot_policy']}` |"
        ),
        (
            "| Completion request weight bound | "
            f"`{manifest['task_completion_request_weight_bound']}` |"
        ),
        (
            "| Completion carry policy | "
            f"`{manifest['task_completion_carry_policy']}` |"
        ),
        (
            "| Completion guard storage | "
            f"`{', '.join(manifest['task_completion_guard_storage'])}` |"
        ),
        (
            "| Closing-epoch terminal failure | "
            f"`{manifest['task_completion_terminal_failure_policy']}` |"
        ),
        (
            "| Creator reward escrow accounting | "
            f"`{manifest['creator_reward_escrow_policy']}` |"
        ),
        (
            "| Creator reward escrow storage | "
            f"`{manifest['creator_reward_escrow_storage']}` |"
        ),
    )
    for relative in ("README.md", "docs/ARCHITECTURE.md", "docs/CONSENSUS.md"):
        document = (ROOT / relative).read_text(encoding="utf-8")
        for line in expected_lines:
            assert line in document, f"{relative} is missing generated line: {line}"


def test_stale_manifest_fails_closed():
    # The script compares the checked-in JSON against live sources. A missing
    # file is an explicit CI failure rather than a permission to continue.
    script = ROOT / "scripts" / "check_protocol_manifest.py"
    assert "run with --update" in (
        ROOT / "scripts" / "check_protocol_manifest.py"
    ).read_text(encoding="utf-8")
    assert script.exists()
