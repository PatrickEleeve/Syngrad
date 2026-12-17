#!/usr/bin/env python3
"""Machine-checkable protocol-capability manifest (FL-001).

The checked-in file ``protocol/current-capabilities.json`` is GENERATED from
the sources listed below. CI runs this script in ``--check`` mode so any PR
that changes a runtime constant, a pallet list, a production genesis flag, a
protobuf package, a Python client floor, or a receipt/domain separator without
regenerating the manifest fails.

Run ``python scripts/check_protocol_manifest.py --update`` after an
intentional protocol change, review the diff, and commit it together with the
code and docs changes.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "protocol" / "current-capabilities.json"
RUNTIME_PATH = ROOT / "chain" / "runtime" / "src" / "lib.rs"
FL_POW_PATH = ROOT / "chain" / "pallets" / "fl-pow" / "src" / "lib.rs"
FL_POW_VERIFICATION_PATH = (
    ROOT / "chain" / "pallets" / "fl-pow" / "src" / "verification.rs"
)
REWARDS_PATH = ROOT / "chain" / "pallets" / "rewards" / "src" / "lib.rs"
REWARDS_SLASHING_PATH = (
    ROOT / "chain" / "pallets" / "rewards" / "src" / "slashing.rs"
)
AGGREGATION_PATH = ROOT / "chain" / "pallets" / "aggregation" / "src" / "lib.rs"
TASK_REGISTRY_PATH = ROOT / "chain" / "pallets" / "task-registry" / "src" / "lib.rs"
PROD_SPEC_PATH = ROOT / "chain" / "specs" / "production-genesis-patch.json"
PY_CLIENT_PATH = ROOT / "fl" / "flchain_fl" / "chain_client.py"

DOMAIN_PATTERN = re.compile(rb"FLCHAIN-[A-Z0-9-]+|FLCHAIN_[A-Z0-9_]+_V[0-9]+|flchain-[a-z0-9][a-z0-9._-]*")
# Repository/document markers may share the FLCHAIN prefix but are not
# cryptographic domain separators. Keeping this denylist beside the scanner
# prevents newly tracked tooling from silently becoming part of the public
# protocol inventory (the bootstrap bug caught by PR #73's Linux CI).
NON_PROTOCOL_TOKENS = frozenset(
    {
        "FLCHAIN-CURRENT-IMPLEMENTATION",
        # Versioned `flchain-*` strings that pass the lowercase filter below
        # but are not protocol separators: golden-vector/test labels, the
        # Flower-simulation format tag, fleet-calibration artifact names and
        # an ops-script local-state schema.
        "flchain-v21-golden",
        "flchain-v2.1-vector-binding",
        "flchain-flower-simulation-v1",
        "flchain-cal-cpu-v1",
        "flchain-cal-cpu-v1-a",
        "flchain-cal-cpu-v1-b",
        "flchain-audit-reveal-cleanup-v1",
    }
)
# Every production lowercase `flchain-*` protocol separator carries a
# version tag — a `v` immediately followed by a digit anywhere in the
# token. Requiring one keeps the scanner default-deny for the crowded
# lowercase namespace: binary names, artifact names and directory names
# share the prefix and must never silently enter the public protocol
# inventory. A future unversioned domain must be added to
# UNVERSIONED_LOWERCASE_DOMAINS explicitly, which is exactly the
# intentional-review step the inventory exists to force.
LOWERCASE_DOMAIN_VERSION_TAG = re.compile(r"v\d")
UNVERSIONED_LOWERCASE_DOMAINS = frozenset(
    {
        # Hash input for the dev/local deterministic DP beacon
        # (fl/flchain_fl/worker.py); local-mode domains are tracked like the
        # FLCHAIN-LOCAL-* uppercase ones.
        "flchain-local-dp-beacon",
    }
)


def _protocol_token(token: str) -> str | None:
    """Return the normalized protocol token, or ``None`` for non-protocol hits.

    Uppercase ``FLCHAIN-*`` tokens are already constrained to the separator
    shape and keep the historical denylist-only behaviour. Lowercase
    ``flchain-*`` tokens must additionally carry a version tag or be
    explicitly allowlisted; trailing separators left by sentence punctuation
    are stripped first so ``flchain-mask-v2.`` normalizes onto the real
    domain.
    """

    if token.startswith("flchain-"):
        token = token.rstrip("._-")
        if (
            token not in UNVERSIONED_LOWERCASE_DOMAINS
            and LOWERCASE_DOMAIN_VERSION_TAG.search(token) is None
        ):
            return None
    if token in NON_PROTOCOL_TOKENS:
        return None
    return token


def _fail(message: str) -> int:
    print(f"check_protocol_manifest: VIOLATION: {message}", file=sys.stderr)
    return 1


def _regex_one(pattern: str, text: str, path: Path) -> str:
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    if not matches:
        raise ValueError(f"cannot find pattern {pattern!r} in {path}")
    if len(matches) != 1:
        raise ValueError(
            f"expected exactly one match for pattern {pattern!r} in {path}, "
            f"found {len(matches)}"
        )
    return matches[0].group(1)


def _rust_function_body(text: str, function_name: str, path: Path) -> str:
    """Return one Rust function body using a strict, brace-balanced scan."""

    matches = list(
        re.finditer(
            rf"\bfn\s+{re.escape(function_name)}(?:\s*<[^(){{}}]*>)?\s*\(",
            text,
            re.MULTILINE,
        )
    )
    if len(matches) != 1:
        raise ValueError(
            f"expected exactly one `{function_name}` function in {path}, "
            f"found {len(matches)}"
        )
    opening = text.find("{", matches[0].end())
    if opening < 0:
        raise ValueError(f"cannot find body for `{function_name}` in {path}")
    depth = 0
    for offset in range(opening, len(text)):
        token = text[offset]
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
            if depth == 0:
                return text[opening + 1 : offset]
    raise ValueError(f"unterminated body for `{function_name}` in {path}")


def extract_runtime() -> dict[str, Any]:
    text = RUNTIME_PATH.read_text(encoding="utf-8")
    spec_version = int(_regex_one(r"^\s*spec_version:\s*(\d+),", text, RUNTIME_PATH))
    fl_protocol_version = int(
        _regex_one(
            r"pub const FL_PROTOCOL_VERSION:\s*u32\s*=\s*(\d+);",
            text,
            RUNTIME_PATH,
        )
    )
    audited_steps_per_round = int(
        _regex_one(
            r"pub const AUDITED_STEPS_PER_ROUND:\s*u32\s*=\s*(\d+);",
            text,
            RUNTIME_PATH,
        )
    )
    audit_percent = int(
        _regex_one(
            r"pub const AuditProbability:\s*Perbill\s*=\s*"
            r"Perbill::from_percent\((\d+)\);",
            text,
            RUNTIME_PATH,
        )
    )
    base_audit_committee_size = int(
        _regex_one(
            r"^\s*type MaxAuditCommittee\s*=\s*ConstU32<(\d+)>;",
            text,
            RUNTIME_PATH,
        )
    )
    min_eligible_audit_verifiers = int(
        _regex_one(
            r"^\s*type MinAuditCommitteeSize\s*=\s*ConstU32<(\d+)>;",
            text,
            RUNTIME_PATH,
        )
    )
    min_workers_per_shard = int(
        _regex_one(
            r"^\s*type MinWorkersPerShard\s*=\s*ConstU32<(\d+)>;",
            text,
            RUNTIME_PATH,
        )
    )
    if min_workers_per_shard < 3:
        raise ValueError(
            "protocol-6 threshold unmasking requires MinWorkersPerShard >= 3"
        )
    max_crt_primes = int(
        _regex_one(
            r"^\s*type MaxCrtPrimes\s*=\s*ConstU32<(\d+)>;",
            text,
            RUNTIME_PATH,
        )
    )
    max_assignments_per_task = int(
        _regex_one(
            r"^\s*type MaxAssignmentsPerTask\s*=\s*ConstU32<(\d+)>;",
            text,
            RUNTIME_PATH,
        )
    )
    max_verified_commitments = int(
        _regex_one(
            r"^\s*type MaxVerifiedCommitmentsPerTask\s*=\s*ConstU32<(\d+)>;",
            text,
            RUNTIME_PATH,
        )
    )
    max_round_participants = int(
        _regex_one(
            r"^\s*type MaxRoundParticipants\s*=\s*ConstU32<(\d+)>;",
            text,
            RUNTIME_PATH,
        )
    )
    def capacity(name):
        return int(_regex_one(
            rf"^\s*type {name}\s*=\s*ConstU32<(\d+)>;", text, RUNTIME_PATH
        ))

    robust = capacity("MinRobustCohort")
    active = capacity("MaxActiveWorkers")
    page_size = capacity("MaxTasksPerAssignmentCall")
    archived = capacity("MaxArchivedCommitmentEpochs")
    audits = capacity("MaxTaskAuditEntries")
    if min_workers_per_shard < robust or active < min_workers_per_shard:
        raise ValueError("assignment must admit a full robust cohort")
    if not page_size or audits < (archived + 1) * max_verified_commitments:
        raise ValueError("empty scheduler page or insufficient retained audit capacity")
    maximum_cohort_assignments = max_crt_primes * min_workers_per_shard
    if (
        min(max_assignments_per_task, max_verified_commitments)
        < maximum_cohort_assignments
    ):
        raise ValueError(
            "assignment and commitment bounds must each cover "
            "MaxCrtPrimes * MinWorkersPerShard"
        )
    if max_round_participants < min_workers_per_shard:
        raise ValueError(
            "MaxRoundParticipants must cover the minimum same-shard cohort"
        )
    if base_audit_committee_size != min_eligible_audit_verifiers:
        raise ValueError(
            "the capability manifest's exact base committee contract requires "
            "MaxAuditCommittee == MinAuditCommitteeSize"
        )
    audit_commit_phase_blocks = int(
        _regex_one(
            r"^\s*type AuditCommitPhaseBlocks\s*=\s*ConstU32<(\d+)>;",
            text,
            RUNTIME_PATH,
        )
    )
    audit_vote_total_blocks = int(
        _regex_one(
            r"^\s*type AuditVoteDeadlineBlocks\s*=\s*ConstU32<(\d+)>;",
            text,
            RUNTIME_PATH,
        )
    )
    if not 0 < audit_commit_phase_blocks < audit_vote_total_blocks:
        raise ValueError(
            "AuditCommitPhaseBlocks must be positive and strictly less than "
            "AuditVoteDeadlineBlocks"
        )

    # Line-based extraction of the construct_runtime! pallet list. Avoid a
    # lazy dotall regex here: the runtime file is large and the surrounding
    # macro body has many balanced braces, which is both fragile and
    # pathologically slow for a general regex.
    start = text.find("construct_runtime!(")
    if start < 0:
        raise ValueError(f"cannot find construct_runtime! in {RUNTIME_PATH}")
    pallets: list[str] = []
    for line in text[start:].splitlines()[2:]:
        stripped = line.strip()
        if stripped == ")" or stripped.startswith(");"):
            break
        if not stripped or stripped.startswith("//"):
            continue
        if ":" in stripped:
            pallet_name = stripped.split(":", 1)[0].strip()
            if pallet_name:
                pallets.append(pallet_name)

    return {
        "runtime_spec_version": spec_version,
        "fl_protocol_version": fl_protocol_version,
        "audit_probability_bps": audit_percent * 100,
        "audited_steps_per_round": audited_steps_per_round,
        "base_audit_committee_size": base_audit_committee_size,
        "min_eligible_audit_verifiers": min_eligible_audit_verifiers,
        "min_workers_per_shard": min_workers_per_shard,
        "max_assignments_per_task": max_assignments_per_task,
        "max_verified_commitments_per_epoch": max_verified_commitments,
        "max_tasks_per_assignment_call": page_size,
        "max_pending_tasks_per_epoch": capacity("MaxPendingTasksPerEpoch"),
        "max_active_workers": active,
        "worker_capacity_scope": "all_retained_task_assignments",
        "worker_occupancy_storage": "TaskRegistry.WorkerAssignedShards",
        "max_archived_commitment_epochs": archived,
        "max_task_audit_entries": audits,
        "min_robust_cohort": robust,
        "audit_commit_phase_blocks": audit_commit_phase_blocks,
        "audit_vote_total_blocks": audit_vote_total_blocks,
        "runtime_pallets": pallets,
        "consensus": [
            consensus
            for consensus in ("aura", "grandpa")
            if any(pallet.lower() == consensus for pallet in pallets)
        ],
        "validator_source": "dpos-session",
        "per_shard_rounds": "Aggregation" in pallets,
    }


def extract_commitment_contract() -> dict[str, Any]:
    """Guard the spec-44 commitment boundary (ADR 0055): no VSS, no norm."""

    pallet = FL_POW_PATH.read_text(encoding="utf-8")
    types = (FL_POW_PATH.parent / "types.rs").read_text(encoding="utf-8")
    verification = FL_POW_VERIFICATION_PATH.read_text(encoding="utf-8")
    vss_flag = _regex_one(
        r"pub const VSS_IN_COMMITMENT:\s*bool\s*=\s*(true|false);",
        pallet,
        FL_POW_PATH,
    )
    if vss_flag != "false":
        raise ValueError("runtime spec 44 carries no VSS in commitments (ADR 0055)")

    struct_body = _regex_one(
        r"(?s)pub struct GradientCommitmentData<[^>]*>\s*\{(.*?)\n\}",
        types,
        FL_POW_PATH.parent / "types.rs",
    )
    retired_fields = [
        name
        for name in (
            "gradient_commitment",
            "range_proof",
            "mod_proof",
            "public_mod_proof",
            "gradient_norm_quantized",
        )
        if re.search(rf"\bpub {name}\s*:", struct_body)
    ]
    if retired_fields:
        raise ValueError(
            "GradientCommitmentData must not carry retired VSS/norm fields "
            "(ADR 0055): " + ", ".join(retired_fields)
        )

    verify_body = _rust_function_body(
        verification, "verify_commitment", FL_POW_VERIFICATION_PATH
    )
    forbidden = (
        "avg_norm_quantized",
        "std_norm_quantized",
        "NO_BASELINE_STD_SENTINEL",
        "MAX_WORKER_STD_QUANTIZED",
        "CohortState",
        "verify_range_proof",
        "verify_mod_proof",
        "PublicParams",
    )
    used = [token for token in forbidden if token in verify_body]
    if used:
        raise ValueError(
            "verify_commitment must not use norm or VSS state (ADR 0055): "
            + ", ".join(used)
        )
    return {
        "vss_in_commitment": False,
        "gradient_norm_on_chain": False,
    }


def extract_audit_contract() -> dict[str, Any]:
    """Extract the public tri-state/retry contract from FlPow and Rewards."""

    fl_pow = FL_POW_PATH.read_text(encoding="utf-8")
    rewards = REWARDS_PATH.read_text(encoding="utf-8")

    retry_call_index = int(
        _regex_one(
            r"(?s)#\[pallet::call_index\((\d+)\)\]"
            r"(?:(?!#\[pallet::call_index).)*?"
            r"\bpub fn retry_audit_committee\s*\(",
            fl_pow,
            FL_POW_PATH,
        )
    )

    committee_draw = _rust_function_body(fl_pow, "draw_audit_committee", FL_POW_PATH)
    worker_exclusion = re.search(
        r"\.filter\(\|account\|\s*account\s*!=\s*worker\)", committee_draw
    )
    eligible_minimum_check = re.search(
        r"if\s+candidates\.len\(\)\s+as\s+u32\s*>=\s*minimum",
        committee_draw,
    )
    if (
        worker_exclusion is None
        or eligible_minimum_check is None
        or worker_exclusion.start() > eligible_minimum_check.start()
    ):
        raise ValueError(
            "base audit committee eligibility must exclude the audited worker "
            "before applying MinAuditCommitteeSize"
        )

    observer = _regex_one(
        r"(?s)pub trait FlPowObserver<AccountId>\s*\{(.*?)\n\}",
        fl_pow,
        FL_POW_PATH,
    )
    if not re.search(
        r"fn\s+on_audit_resolved\s*\([^)]*passed:\s*bool",
        observer,
        re.DOTALL,
    ):
        raise ValueError(
            f"cannot derive PASS/FAIL outcomes from FlPowObserver in {FL_POW_PATH}"
        )
    if len(re.findall(r"fn\s+on_audit_inconclusive\s*\(", observer)) != 1:
        raise ValueError(
            f"cannot derive the INCONCLUSIVE outcome from FlPowObserver in {FL_POW_PATH}"
        )

    inconclusive_body = _rust_function_body(
        rewards, "on_audit_inconclusive", REWARDS_PATH
    )
    required_policy_markers = (
        "EpochAuditInconclusive::<T>::insert",
        "EpochAuditInconclusivePresent::<T>::insert",
        "AuditContributionWithheld",
    )
    missing_markers = [
        marker for marker in required_policy_markers if marker not in inconclusive_body
    ]
    if missing_markers:
        raise ValueError(
            "cannot derive inconclusive reward withholding from "
            f"{REWARDS_PATH}; missing {', '.join(missing_markers)}"
        )
    forbidden_policy_markers = (
        "slash_account_for_reason",
        "EpochAuditFailures::<T>",
        "EpochAuditStats::<T>",
    )
    present_forbidden = [
        marker for marker in forbidden_policy_markers if marker in inconclusive_body
    ]
    if present_forbidden:
        raise ValueError(
            "inconclusive reward handling is no longer no-slash: "
            + ", ".join(present_forbidden)
        )

    # PASS/FAIL are the two values of the resolved callback's boolean; the
    # separate inconclusive callback establishes the third outcome. The policy
    # label is emitted only after the Rewards implementation above proves both
    # task withholding and absence of worker-fault accounting/slashing calls.
    return {
        "audit_outcomes": ["PASS", "FAIL", "INCONCLUSIVE"],
        "inconclusive_reward_policy": "withhold-task-no-slash",
        "retry_audit_committee_call_index": retry_call_index,
    }


def _pallet_call_index(text: str, function_name: str, path: Path) -> int:
    """Extract the call index immediately governing one pallet dispatchable."""

    return int(
        _regex_one(
            rf"(?s)#\[pallet::call_index\((\d+)\)\]"
            rf"(?:(?!#\[pallet::call_index).)*?"
            rf"\bpub fn {re.escape(function_name)}\s*\(",
            text,
            path,
        )
    )


def extract_reward_contract() -> dict[str, Any]:
    """Derive the spec-34 backed reward lifecycle from executable sources."""

    runtime = RUNTIME_PATH.read_text(encoding="utf-8")
    rewards = REWARDS_PATH.read_text(encoding="utf-8")
    task_registry = TASK_REGISTRY_PATH.read_text(encoding="utf-8")

    maturity_delay = int(
        _regex_one(
            r"pub const REWARD_MATURITY_DELAY_BLOCKS:\s*u64\s*=\s*(\d+);",
            runtime,
            RUNTIME_PATH,
        )
    )
    maturity_limit = int(
        _regex_one(
            r"pub const MAX_MATURE_REWARDS_PER_CALL:\s*u32\s*=\s*(\d+);",
            runtime,
            RUNTIME_PATH,
        )
    )
    if maturity_delay <= 0 or maturity_limit <= 0:
        raise ValueError("reward maturity delay and batch cap must both be positive")

    pallet_id = _regex_one(
        r'RewardPotPalletId:\s*PalletId\s*=\s*PalletId\(\*b"([^"]+)"\);',
        runtime,
        RUNTIME_PATH,
    )
    if len(pallet_id.encode("ascii")) != 8:
        raise ValueError("RewardPotPalletId must be exactly eight ASCII bytes")

    mature_index = _pallet_call_index(rewards, "mature_rewards", REWARDS_PATH)
    claim_index = _pallet_call_index(rewards, "claim_rewards", REWARDS_PATH)

    fund_body = _rust_function_body(rewards, "fund_account", REWARDS_PATH)
    if "ensure_root" not in fund_body or "LegacyRewardFundingRetired" not in fund_body:
        raise ValueError(
            "Rewards::fund_account must preserve Root authorization and return its "
            "retired-call error"
        )

    mature_body = _rust_function_body(rewards, "mature_rewards", REWARDS_PATH)
    if not all(
        marker in mature_body
        for marker in ("MaturityCursor", "PendingRewards", "ClaimableRewards")
    ):
        raise ValueError("mature_rewards no longer moves the bounded pending FIFO")

    claim_body = _rust_function_body(rewards, "claim_rewards", REWARDS_PATH)
    if not all(
        marker in claim_body
        for marker in ("ensure_signed", "ClaimableRewards", "Currency::transfer")
    ):
        raise ValueError("claim_rewards is no longer a signed pot-backed transfer")

    draw_body = _rust_function_body(
        task_registry, "draw_task_reward", TASK_REGISTRY_PATH
    )
    if not all(
        marker in draw_body
        for marker in ("slash_reserved_named", "resolve_creating", "TaskRewardEscrow")
    ):
        raise ValueError("task rewards no longer move creator reserve into a real pot")

    complete_body = _rust_function_body(
        task_registry, "complete_task", TASK_REGISTRY_PATH
    )
    if (
        "unreserve_named" not in complete_body
        or "TaskRewardRefunded" not in complete_body
    ):
        raise ValueError("complete_task no longer refunds undrawn creator escrow")

    burn_body = _rust_function_body(rewards, "burn_reward_pot", REWARDS_PATH)
    if "Currency::slash" not in burn_body or "TotalRewardsBurned" not in burn_body:
        raise ValueError("reward slashes/residue no longer have an explicit burn sink")

    epoch_backing_body = _rust_function_body(
        rewards, "ensure_epoch_reward_pool_backed", REWARDS_PATH
    )
    if (
        not all(
            marker in epoch_backing_body
            for marker in (
                "EpochRewardPool::<T>::get(epoch)",
                "BackedEpochRewardPool::<T>::get(epoch)",
                "EpochRewardPoolBackingMismatch",
            )
        )
        or "pub type BackedEpochRewardPool" not in rewards
    ):
        raise ValueError("epoch settlement no longer requires exact local backing")
    enqueue_body = _rust_function_body(rewards, "enqueue_pending_reward", REWARDS_PATH)
    residue_body = _rust_function_body(rewards, "burn_epoch_pool_residue", REWARDS_PATH)
    observer_accounting = re.search(
        r"EpochRewardPool::<T>::mutate\(epoch.*?"
        r"BackedEpochRewardPool::<T>::mutate\(epoch.*?"
        r"TotalEpochPoolLiability::<T>::mutate",
        rewards,
        re.DOTALL,
    )
    if (
        "BackedEpochRewardPool::<T>::insert" not in enqueue_body
        or "BackedEpochRewardPool::<T>::remove" not in residue_body
        or observer_accounting is None
    ):
        raise ValueError(
            "per-epoch backing no longer follows draw, settlement, and residue cleanup"
        )

    return {
        "reward_funding_model": "task-reserve-to-sovereign-pot",
        "reward_claimable_on_chain": True,
        "reward_pallet_id": pallet_id,
        "reward_maturity_delay_blocks": maturity_delay,
        "reward_maturity_batch_limit": maturity_limit,
        "reward_maturity_finality_policy": "audit-finality-then-delay",
        "mature_rewards_call_index": mature_index,
        "claim_rewards_call_index": claim_index,
        "legacy_root_reward_funding_enabled": False,
        "leftover_task_escrow_policy": "refund-creator",
        "reward_slash_sink": "burn",
        "reward_epoch_backing_policy": "strict-per-epoch-pool-equality",
        "reward_legacy_epoch_pool_policy": "fail-closed-reset-required",
    }


def extract_task_completion_contract() -> dict[str, Any]:
    """Derive the spec-34 two-phase, cross-pallet task shutdown policy."""

    runtime = RUNTIME_PATH.read_text(encoding="utf-8")
    task_registry = TASK_REGISTRY_PATH.read_text(encoding="utf-8")
    fl_pow = FL_POW_PATH.read_text(encoding="utf-8")
    rewards = REWARDS_PATH.read_text(encoding="utf-8")
    aggregation = AGGREGATION_PATH.read_text(encoding="utf-8")

    cooldown = int(
        _regex_one(
            r"pub const TASK_COMPLETION_COOLDOWN_BLOCKS:\s*u64\s*=\s*([\d_]+);",
            runtime,
            RUNTIME_PATH,
        ).replace("_", "")
    )
    if cooldown <= 0:
        raise ValueError("task completion cooldown must be positive")
    if (
        "type TaskCompletionCooldownBlocks = "
        "ConstU64<TASK_COMPLETION_COOLDOWN_BLOCKS>;" not in runtime
    ):
        raise ValueError("runtime no longer wires the exported completion cooldown")

    request_index = _pallet_call_index(
        task_registry, "request_task_completion", TASK_REGISTRY_PATH
    )
    finalize_index = _pallet_call_index(
        task_registry, "complete_task", TASK_REGISTRY_PATH
    )
    request_body = _rust_function_body(
        task_registry, "request_task_completion", TASK_REGISTRY_PATH
    )
    if not all(
        marker in request_body
        for marker in (
            "ensure_root_or_task_creator",
            "TaskCompletionRequests::<T>::insert",
            "TaskCompletionCooldownBlocks::get",
            "drain_epoch: task.epoch",
            "TaskCompletionObserver",
            "on_requested",
        )
    ):
        raise ValueError(
            "completion request no longer snapshots the guarded cooldown and drain state"
        )
    if not re.search(
        r"#\[pallet::weight\(T::WeightInfo::request_task_completion\("
        r"T::MaxAssignmentsPerTask::get\(\)\)\)\]\s*"
        r"#\[frame_support::transactional\]\s*"
        r"pub fn request_task_completion",
        task_registry,
    ):
        raise ValueError(
            "completion request must transactionally charge its bounded observer snapshot"
        )

    finalize_body = _rust_function_body(
        task_registry, "complete_task", TASK_REGISTRY_PATH
    )
    if not all(
        marker in finalize_body
        for marker in (
            "ensure_signed",
            "completion.complete_after",
            "TaskCompletionGuard",
            "TaskCreators::<T>::get",
            "unreserve_named",
            "CreatorRewardEscrowTotal",
            "named_reserve == creator_total",
            "TaskCompletionObserver",
            "on_completed",
        )
    ):
        raise ValueError(
            "complete_task is no longer permissionless, drain-guarded, and creator-refunded"
        )

    accepts_body = _rust_function_body(
        task_registry, "task_accepts_new_work", TASK_REGISTRY_PATH
    )
    # Spec 57 (ADR 0094): both submission paths build their scope with
    # `submission_scope`, which holds the completion check.
    # The source checks below read the single path together with the shared
    # helpers it calls, and require the batch path to call the same helpers.
    submission_helpers = (
        "ensure_not_submitted",
        "submission_scope",
        "admit_commitment",
        "store_verified_commitments",
        "record_commitment",
    )
    submit_only = _rust_function_body(fl_pow, "submit_commitment", FL_POW_PATH)
    batch_body = _rust_function_body(fl_pow, "submit_commitment_batch", FL_POW_PATH)
    scope_body = _rust_function_body(fl_pow, "submission_scope", FL_POW_PATH)
    if not all(
        f"Self::{helper}(" in submit_only and f"Self::{helper}(" in batch_body
        for helper in submission_helpers
    ):
        raise ValueError("the single and batch submission paths no longer share their checks")
    submit_body = "\n".join(
        [submit_only]
        + [
            _rust_function_body(fl_pow, helper, FL_POW_PATH)
            for helper in submission_helpers
        ]
    )
    if (
        "!TaskCompletionRequests::<T>::contains_key(task_id)" not in accepts_body
        or "task_accepts_new_work" not in scope_body
        or "TaskCompletionPending" not in scope_body
    ):
        raise ValueError("completion requests no longer reject new commitments")

    runtime_guard = _rust_function_body(runtime, "is_drained", RUNTIME_PATH)
    required_runtime_guards = (
        "FlPow::has_unresolved_task_work",
        "Rewards::has_unsettled_task_rewards",
        "Aggregation::has_completion_work",
    )
    if not all(marker in runtime_guard for marker in required_runtime_guards):
        raise ValueError(
            "runtime completion guard no longer drains all FL state machines"
        )

    if "type TaskCompletionObserver = RuntimeTaskCompletionObserver;" not in runtime:
        raise ValueError(
            "runtime no longer wires the task completion lifecycle observer"
        )
    runtime_request_observer = _rust_function_body(
        runtime, "on_requested", RUNTIME_PATH
    )
    runtime_complete_observer = _rust_function_body(
        runtime, "on_completed", RUNTIME_PATH
    )
    if "Aggregation::begin_completion_drain(task_id, drain_epoch)" not in (
        runtime_request_observer
    ) or "Aggregation::finish_completion_drain(task_id, drain_epoch)" not in (
        runtime_complete_observer
    ):
        raise ValueError(
            "runtime observer no longer begins and reclaims the aggregation drain snapshot"
        )

    fl_pow_guard = _rust_function_body(fl_pow, "has_unresolved_task_work", FL_POW_PATH)
    reward_guard = _rust_function_body(
        rewards, "has_unsettled_task_rewards", REWARDS_PATH
    )
    aggregation_guard = _rust_function_body(
        aggregation, "has_completion_work", AGGREGATION_PATH
    )
    if not all(
        marker in fl_pow_guard
        for marker in ("PendingSelectionsByTask", "PendingAudits")
    ):
        raise ValueError("task completion no longer covers delayed and live audit work")
    if "UnsettledRewardEpochsByTask" not in reward_guard:
        raise ValueError("task completion no longer covers unsettled reward work")

    aggregation_begin = _rust_function_body(
        aggregation, "begin_completion_drain", AGGREGATION_PATH
    )
    aggregation_finish = _rust_function_body(
        aggregation, "finish_completion_drain", AGGREGATION_PATH
    )
    aggregation_terminal = _rust_function_body(
        aggregation, "is_epoch_round_terminal_failure", AGGREGATION_PATH
    )
    aggregation_completion_admission = _rust_function_body(
        aggregation, "ensure_completion_round_may_open", AGGREGATION_PATH
    )
    if not all(
        marker in aggregation_begin
        for marker in (
            "verified_v2_commitment_shards",
            "Rounds::<T>",
            "EpochActiveShards::<T>::try_mutate",
            "CompletionDrainPendingShards::<T>::insert",
            "CompletionDrainStatus::<T>::insert",
        )
    ):
        raise ValueError(
            "completion observer no longer freezes the bounded committed/live shard frontier"
        )
    if (
        "active.retain" in aggregation_begin
        or "for shard_index in candidates.iter().copied()" not in aggregation_begin
        or not all(
            marker in aggregation_completion_admission
            for marker in (
                "CompletionDrainStatus::<T>::get",
                "CompletionDrainPendingShards::<T>::get(task_id).contains",
                "TaskCompletionPending",
            )
        )
    ):
        raise ValueError(
            "completion no longer preserves barrier carry while limiting rounds to admitted shards"
        )
    if not all(
        marker in aggregation_finish
        for marker in (
            "CompletionDrainStatus::<T>::remove",
            "CompletionDrainPendingShards::<T>::remove",
            "EpochActiveShards::<T>::remove",
            "EpochShardProgress::<T>::remove",
        )
    ):
        raise ValueError("completion observer no longer reclaims its drain snapshot")
    if not all(
        marker in aggregation_guard
        for marker in (
            "CompletionDrainStatus::<T>::get",
            "CompletionDrainPendingShards::<T>::decode_len",
        )
    ) or not aggregation_guard.rstrip().endswith("true"):
        raise ValueError(
            "aggregation completion guard no longer uses the cache or fails closed when missing"
        )
    if not all(
        marker in aggregation_terminal
        for marker in ("CompletionDrainStatus::<T>::get", "terminal_failure")
    ) or not aggregation_terminal.rstrip().endswith("false"):
        raise ValueError(
            "aggregation terminal marker no longer abstains on a missing snapshot"
        )

    v2_shards = _rust_function_body(fl_pow, "v2_commitment_shards", FL_POW_PATH)
    prune_commitments = _rust_function_body(
        fl_pow, "prune_verified_commitments", FL_POW_PATH
    )
    if not all(
        marker in fl_pow
        for marker in (
            "pub type VerifiedV2CommitmentShards",
            "pub type PendingSelectionsByTask",
        )
    ) or not all(
        marker in v2_shards
        for marker in (
            "VerifiedV2CommitmentShards::<T>::contains_key",
            "VerifiedV2CommitmentShards::<T>::get",
            "Self::commitments_at(task_id, epoch)",
        )
    ):
        raise ValueError(
            "fl-pow no longer provides a compact V2 shard index with a safe legacy fallback"
        )
    if (
        "VerifiedV2CommitmentShards::<T>::insert" not in submit_body
        or "VerifiedV2CommitmentShards::<T>::insert" not in prune_commitments
    ):
        raise ValueError("fl-pow no longer maintains its V2 shard index")

    rewards_terminal = _rust_function_body(runtime, "is_terminal_failure", RUNTIME_PATH)
    if "Aggregation::is_epoch_round_terminal_failure" not in rewards_terminal:
        raise ValueError(
            "rewards no longer consumes aggregation's closing-epoch terminal marker"
        )

    create_body = _rust_function_body(task_registry, "create_task", TASK_REGISTRY_PATH)
    draw_body = _rust_function_body(
        task_registry, "draw_task_reward", TASK_REGISTRY_PATH
    )
    if (
        not all(
            marker in task_registry
            for marker in (
                "pub type CreatorRewardEscrowTotal",
                "pub type TaskCompletionRequests",
            )
        )
        or "CreatorRewardEscrowTotal::<T>::mutate" not in create_body
        or not all(
            marker in draw_body
            for marker in (
                "CreatorRewardEscrowTotal::<T>::get",
                "named_reserve != creator_total",
                "CreatorRewardEscrowTotal::<T>::insert",
            )
        )
    ):
        raise ValueError(
            "creator aggregate escrow no longer guards sibling task reserves"
        )

    return {
        "task_completion_policy": "creator-request-permissionless-drained-finalize",
        "task_completion_request_call_index": request_index,
        "task_completion_finalize_call_index": finalize_index,
        "task_completion_cooldown_blocks": cooldown,
        "task_completion_drain_scope": "aggregation-audit-reward",
        "task_completion_rejects_new_commitments": True,
        "task_completion_refund_recipient": "stored-task-creator",
        "task_completion_snapshot_policy": "transactional-bounded-shard-snapshot",
        "task_completion_missing_snapshot_policy": "fail-closed-reset-required",
        "task_completion_request_weight_bound": "MaxAssignmentsPerTask",
        "task_completion_carry_policy": ("preserve-barrier-carry-drain-admitted-only"),
        "task_completion_guard_storage": [
            "TaskRegistry.TaskCompletionRequests",
            "Aggregation.CompletionDrainStatus",
            "Aggregation.CompletionDrainPendingShards",
            "FlPow.PendingSelectionsByTask",
            "FlPow.VerifiedV2CommitmentShards",
            "Rewards.UnsettledRewardEpochsByTask",
        ],
        "task_completion_terminal_failure_policy": (
            "closing-epoch-withhold-no-worker-fault"
        ),
        "creator_reward_escrow_policy": "aggregate-named-reserve-equality",
        "creator_reward_escrow_storage": "TaskRegistry.CreatorRewardEscrowTotal",
    }


def extract_production_flags() -> dict[str, Any]:
    spec = json.loads(PROD_SPEC_PATH.read_text(encoding="utf-8"))
    fl_pow = spec.get("flPow") or {}
    aggregation = spec.get("aggregation") or {}
    task_registry = spec.get("taskRegistry") or {}
    audit_policy = fl_pow.get("defaultAuditPolicy") or {}
    model_fingerprint = audit_policy.get("modelRuntimeFingerprint") or []
    calibration_hash = audit_policy.get("calibrationManifestHash") or []
    policy_configured = (
        int(audit_policy.get("epsilonQuantized", 0) or 0) > 0
        and 0 <= int(audit_policy.get("epsilonScale", 0) or 0) <= 18
        and int(audit_policy.get("minReexecutedSteps", 0) or 0) > 0
        and len(model_fingerprint) == 32
        and any(model_fingerprint)
        and len(calibration_hash) == 32
        and any(calibration_hash)
    )
    return {
        "pott_required_in_production": bool(fl_pow.get("requireTranscript", False)),
        "payload_root_required_in_production": bool(
            fl_pow.get("requirePayloadRoot", False)
        ),
        "default_audit_policy_configured_in_production": policy_configured,
        "production_default_audit_policy": {
            "epsilon_quantized": int(audit_policy.get("epsilonQuantized", 0) or 0),
            "epsilon_scale": int(audit_policy.get("epsilonScale", 0) or 0),
            "min_reexecuted_steps": int(audit_policy.get("minReexecutedSteps", 0) or 0),
            "model_runtime_fingerprint": bytes(model_fingerprint).hex()
            if len(model_fingerprint) == 32
            else None,
            "calibration_manifest_hash": bytes(calibration_hash).hex()
            if len(calibration_hash) == 32
            else None,
        },
        "unattested_finalize_allowed_in_production": bool(
            aggregation.get("allowUnattestedFinalize", False)
        ),
        "unpriced_tasks_allowed_in_production": bool(
            task_registry.get("allowUnpricedTasks", False)
        ),
    }


def _mask_proto_comments(text: str, path: Path) -> str:
    """Replace protobuf comments with spaces while preserving source offsets."""

    output = list(text)
    index = 0
    quote: str | None = None
    while index < len(text):
        token = text[index]
        if quote is not None:
            if token == "\\":
                index += 2
                continue
            if token == quote:
                quote = None
            index += 1
            continue
        if token in {'"', "'"}:
            quote = token
            index += 1
            continue
        if text.startswith("//", index):
            end = text.find("\n", index + 2)
            if end < 0:
                end = len(text)
            for offset in range(index, end):
                output[offset] = " "
            index = end
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end < 0:
                raise ValueError(f"unterminated protobuf block comment in {path}")
            for offset in range(index, end + 2):
                if output[offset] != "\n":
                    output[offset] = " "
            index = end + 2
            continue
        index += 1
    if quote is not None:
        raise ValueError(f"unterminated protobuf string in {path}")
    return "".join(output)


def _mask_proto_strings(text: str, path: Path) -> str:
    """Mask strings so braces or field-like text inside options cannot parse."""

    output = list(text)
    index = 0
    quote: str | None = None
    while index < len(text):
        token = text[index]
        if quote is None:
            if token in {'"', "'"}:
                quote = token
                output[index] = " "
            index += 1
            continue
        if token == "\\":
            output[index] = " "
            if index + 1 < len(text):
                output[index + 1] = " "
            index += 2
            continue
        output[index] = "\n" if token == "\n" else " "
        if token == quote:
            quote = None
        index += 1
    if quote is not None:
        raise ValueError(f"unterminated protobuf string in {path}")
    return "".join(output)


def _proto_block_end(text: str, opening: int, path: Path) -> int:
    depth = 0
    for offset in range(opening, len(text)):
        if text[offset] == "{":
            depth += 1
        elif text[offset] == "}":
            depth -= 1
            if depth == 0:
                return offset
    raise ValueError(f"unterminated protobuf message body in {path}")


def _extract_protocol_version_fields(path: Path) -> tuple[str, list[dict[str, Any]]]:
    """Return the package and every real ``protocol_version`` field in a proto.

    This is intentionally a small source parser rather than a substring count:
    comments and strings are masked, fields must live in a message body, and
    the read default is made explicit in the generated manifest. Protobuf
    descriptors are checked independently by the test suite.
    """

    original = path.read_text(encoding="utf-8")
    try:
        manifest_path = path.relative_to(ROOT).as_posix()
    except ValueError:  # unit-test fixtures may intentionally live elsewhere
        manifest_path = path.as_posix()
    uncommented = _mask_proto_comments(original, path)
    structure = _mask_proto_strings(uncommented, path)
    syntax_match = re.search(
        r"^\s*syntax\s*=\s*[\"'](proto[23])[\"']\s*;",
        uncommented,
        re.MULTILINE,
    )
    if not syntax_match:
        raise ValueError(f"cannot find protobuf syntax in {path}")
    syntax = syntax_match.group(1)
    package_match = re.search(
        r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;",
        structure,
        re.MULTILINE,
    )
    if not package_match:
        raise ValueError(f"cannot find protobuf package in {path}")
    package = package_match.group(1)

    message_spans: list[dict[str, Any]] = []
    for match in re.finditer(r"\bmessage\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", structure):
        opening = structure.find("{", match.start(), match.end())
        message_spans.append(
            {
                "name": match.group(1),
                "start": opening,
                "end": _proto_block_end(structure, opening, path),
            }
        )
    for message in message_spans:
        parents = [
            candidate
            for candidate in message_spans
            if candidate["start"] < message["start"] < message["end"] < candidate["end"]
        ]
        parent = min(
            parents,
            key=lambda item: item["end"] - item["start"],
            default=None,
        )
        message["parent"] = parent

    def qualified_message(message: dict[str, Any]) -> str:
        names = [message["name"]]
        parent = message["parent"]
        while parent is not None:
            names.append(parent["name"])
            parent = parent["parent"]
        return ".".join((package, *reversed(names)))

    field_pattern = re.compile(
        r"(?m)^[ \t]*(?:(optional|required|repeated)\s+)?"
        r"([A-Za-z_][A-Za-z0-9_.]*)\s+protocol_version\s*=\s*"
        r"([0-9]+)\s*(\[[^\]]*\])?\s*;"
    )
    matches = list(field_pattern.finditer(structure))
    token_count = len(re.findall(r"\bprotocol_version\b", structure))
    if token_count != len(matches):
        raise ValueError(
            f"found {token_count} protocol_version token(s) but parsed "
            f"{len(matches)} field(s) in {path}; refusing to omit an unknown form"
        )

    fields: list[dict[str, Any]] = []
    seen_addresses: set[tuple[str, int]] = set()
    for match in matches:
        containers = [
            message
            for message in message_spans
            if message["start"] < match.start() < message["end"]
        ]
        if not containers:
            raise ValueError(f"protocol_version field is outside a message in {path}")
        container = min(containers, key=lambda item: item["end"] - item["start"])
        message_name = qualified_message(container)
        scalar_type = match.group(2)
        if scalar_type != "uint32":
            raise ValueError(
                f"{message_name}.protocol_version in {path} must remain uint32"
            )
        number = int(match.group(3))
        if not 0 < number < (1 << 29) or 19_000 <= number <= 19_999:
            raise ValueError(
                f"invalid field number {number} for {message_name}.protocol_version"
            )
        address = (message_name, number)
        if address in seen_addresses:
            raise ValueError(
                f"duplicate protocol_version address {message_name} field {number}"
            )
        seen_addresses.add(address)

        options = match.group(4) or ""
        default_match = re.search(r"\bdefault\s*=\s*([+-]?[0-9]+)\b", options)
        if default_match:
            default_value = int(default_match.group(1))
            default_source = "explicit"
        else:
            default_value = 0
            default_source = f"implicit-{syntax}"
        if not 0 <= default_value <= 0xFFFF_FFFF:
            raise ValueError(
                f"default for {message_name}.protocol_version does not fit uint32"
            )
        fields.append(
            {
                "path": manifest_path,
                "message": message_name,
                "field_number": number,
                "scalar_type": scalar_type,
                "label": match.group(1) or "singular",
                "default_value": default_value,
                "default_source": default_source,
            }
        )
    return package, fields


def extract_protobuf() -> dict[str, Any]:
    schema_hasher = hashlib.sha256()
    proto_paths = sorted((ROOT / "proto").glob("*.proto"))
    if not proto_paths:
        raise ValueError(f"no protobuf schemas found under {ROOT / 'proto'}")
    packages: set[str] = set()
    protocol_version_fields: list[dict[str, Any]] = []
    for path in proto_paths:
        relative = path.relative_to(ROOT).as_posix().encode("utf-8")
        payload = path.read_bytes()
        schema_hasher.update(len(relative).to_bytes(4, "little"))
        schema_hasher.update(relative)
        schema_hasher.update(len(payload).to_bytes(8, "little"))
        schema_hasher.update(payload)
        package, fields = _extract_protocol_version_fields(path)
        packages.add(package)
        protocol_version_fields.extend(fields)
    if len(packages) != 1:
        raise ValueError(
            "all checked-in protobuf schemas must use one package; found "
            + ", ".join(sorted(packages))
        )
    protocol_version_fields.sort(
        key=lambda item: (item["path"], item["message"], item["field_number"])
    )
    if not protocol_version_fields:
        raise ValueError("protobuf schemas expose no protocol_version fields")
    return {
        "protobuf_package": next(iter(packages)),
        "protobuf_protocol_version_fields": len(protocol_version_fields),
        "protobuf_protocol_version_inventory": protocol_version_fields,
        "protobuf_protocol_version_default_values": sorted(
            {item["default_value"] for item in protocol_version_fields}
        ),
        # Stable source-schema fingerprint. CI does not depend on a host
        # protoc binary, while any checked-in .proto byte change still forces
        # an intentional manifest review/version decision.
        "protobuf_schema_sha256": schema_hasher.hexdigest(),
    }


def extract_python_floor() -> dict[str, Any]:
    text = PY_CLIENT_PATH.read_text(encoding="utf-8")
    minimum = re.search(r"MIN_SUPPORTED_SPEC_VERSION\s*=\s*(\d+)", text)
    maximum = re.search(r"MAX_SUPPORTED_SPEC_VERSION\s*=\s*(\d+)", text)
    if not minimum or not maximum:
        raise ValueError(f"cannot find MIN_SUPPORTED_SPEC_VERSION in {PY_CLIENT_PATH}")
    return {
        "python_min_supported_runtime_spec": int(minimum.group(1)),
        "python_max_supported_runtime_spec": int(maximum.group(1)),
    }


def extract_domain_separators() -> list[str]:
    """Scan tracked sources plus new, non-ignored protocol source files.

    A protocol PR must be able to generate its first manifest before staging or
    committing a new source file. Tracked files remain repository-wide for
    compatibility with the historical inventory; untracked files are admitted
    only from protocol-owned source roots and only through git's
    ``--exclude-standard`` filter. This avoids build trees and unrelated
    workspace directories while closing the new-file freshness gap.
    """

    tracked_output = ""
    untracked_output = ""
    try:
        tracked_output = subprocess.check_output(
            ["git", "-C", str(ROOT), "ls-files", "--", "*.py", "*.rs"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        untracked_output = subprocess.check_output(
            [
                "git",
                "-C",
                str(ROOT),
                "ls-files",
                "--others",
                "--exclude-standard",
                "--",
                "chain",
                "privacy",
                "fl/flchain_fl",
                "scripts",
                "simulation",
            ],
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        tracked_output = ""
        untracked_output = ""
    paths = {line.strip() for line in tracked_output.splitlines() if line.strip()}
    paths.update(
        line.strip()
        for line in untracked_output.splitlines()
        if line.strip().endswith((".py", ".rs"))
    )
    if not paths:
        source_roots = (
            ROOT / "chain",
            ROOT / "privacy",
            ROOT / "fl" / "flchain_fl",
            # Source archives also ship the tracked test vectors and their
            # historical domain literals. Keep the Git and archive inventories equal.
            ROOT / "fl" / "tests",
            ROOT / "scripts",
            ROOT / "simulation",
        )
        for source_root in source_roots:
            if not source_root.exists():
                continue
            for pattern in ("*.py", "*.rs"):
                paths.update(
                    str(path)
                    for path in source_root.rglob(pattern)
                    if all(
                        part
                        not in {
                            ".git",
                            "target",
                            ".venv",
                            "node_modules",
                            "__pycache__",
                        }
                        for part in path.parts
                    )
                )
    domains: set[str] = set()
    for relative in sorted(paths):
        path = ROOT / relative if not Path(relative).is_absolute() else Path(relative)
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for match in DOMAIN_PATTERN.findall(data):
            token = _protocol_token(match.decode("ascii"))
            if token is not None:
                domains.add(token)
    return sorted(domains)


def extract_runtime_fingerprint_contract() -> dict[str, Any]:
    """ADR 0050: hardware-class-scoped assignment and committees."""

    runtime = RUNTIME_PATH.read_text(encoding="utf-8")
    task_registry = TASK_REGISTRY_PATH.read_text(encoding="utf-8")
    fl_pow = FL_POW_PATH.read_text(encoding="utf-8")

    limit = int(
        _regex_one(
            r"pub const MAX_RUNTIME_FINGERPRINTS:\s*u32\s*=\s*(\d+);",
            task_registry,
            TASK_REGISTRY_PATH,
        )
    )
    if "type TaskRuntimeFingerprint = FlPow;" not in runtime:
        raise ValueError("runtime no longer wires fl-pow as the task fingerprint source")
    for function_name in ("assign_task", "auto_assign_pending_tasks_bounded"):
        body = _rust_function_body(task_registry, function_name, TASK_REGISTRY_PATH)
        if "Self::assign_pending(" not in body or "AssignmentPool::<T>::load()" not in body:
            raise ValueError(f"{function_name} bypasses the shared assignment pool")
    capacity_path = TASK_REGISTRY_PATH.with_name("capacity.rs")
    capacity = capacity_path.read_text(encoding="utf-8")
    for name, markers in {
        "assign_pending": ("pool.eligible(", "pool.reserve(", "TaskAssignments::<T>::insert"),
        "complete_task": ("release_assignments::<T>(",),
        "migrate_indices": ("migrate_occupancy::<T>(",),
    }.items():
        body = _rust_function_body(task_registry, name, TASK_REGISTRY_PATH)
        if any(marker not in body for marker in markers):
            raise ValueError(f"{name} bypasses global capacity accounting")
    for name, markers in {
        "eligible": ("pin_task_runtime_fingerprint", "declared.contains", "saturating_sub(slot.used)"),
        "reserve": ("checked_add", "WorkerAssignedShards::<T>::insert"),
        "release_assignments": ("checked_sub", "WorkerAssignedShards::<T>::remove"),
        "migrate_page": ("TaskAssignments::<T>::final_prefix", "WorkerAssignedShards::<T>::insert"),
    }.items():
        body = _rust_function_body(capacity, name, capacity_path)
        if any(marker not in body for marker in markers):
            raise ValueError(f"{name} no longer enforces global capacity or fingerprint eligibility")
    # Spec 56 (ADR 0093): draws read the fingerprint index, which caches
    # exactly the verifiers `verifier_declares_fingerprint` accepts.
    for function_name in ("draw_audit_committee", "draw_challenge_committee"):
        body = _rust_function_body(fl_pow, function_name, FL_POW_PATH)
        if "eligible_verifiers(&fingerprint)" not in body:
            raise ValueError(f"{function_name} no longer filters verifiers by fingerprint")
    scan = _rust_function_body(task_registry, "scan_eligible_verifiers", TASK_REGISTRY_PATH)
    if "verifier_declares_fingerprint" not in scan:
        raise ValueError("the verifier index reference scan no longer checks the fingerprint")
    for function_name in (
        "set_verifier_runtime_fingerprints",
        "bond_verifier",
        "unbond_verifier",
        "claim_unbonded_verifier",
    ):
        body = _rust_function_body(task_registry, function_name, TASK_REGISTRY_PATH)
        if "refresh_verifier_fingerprint_index" not in body:
            raise ValueError(f"{function_name} no longer refreshes the verifier index")
    slash = _rust_function_body(task_registry, "slash_verifier_bond", TASK_REGISTRY_PATH)
    if "remove_from_verifier_fingerprint_index" not in slash:
        raise ValueError("slash_verifier_bond no longer updates the verifier index")
    return {
        "runtime_fingerprint_limit": limit,
        "set_worker_runtime_fingerprints_call_index": _pallet_call_index(
            task_registry, "set_worker_runtime_fingerprints", TASK_REGISTRY_PATH
        ),
        "set_verifier_runtime_fingerprints_call_index": _pallet_call_index(
            task_registry, "set_verifier_runtime_fingerprints", TASK_REGISTRY_PATH
        ),
        "undeclared_accounts_policy": "ineligible",
    }


def extract_epoch_lifecycle_contract() -> dict[str, Any]:
    """spec 46: the permissionless empty-epoch rescue for the
    RequireTranscript first-epoch deadlock.

    `commit_task_dataset` coverage starts at `task.epoch + 1` by design, so
    a fresh task's first epoch can never admit a commitment. The rescue
    advances a task epoch that carries ZERO verified commitments once its
    `TaskEpochStartedAt` stamp is older than `EmptyEpochGraceBlocks`; the
    stamp must be written on assignment, on every
    `advance_task_epoch_unchecked`, and reclaimed on completion.
    """

    runtime = RUNTIME_PATH.read_text(encoding="utf-8")
    task_registry = TASK_REGISTRY_PATH.read_text(encoding="utf-8")
    fl_pow = FL_POW_PATH.read_text(encoding="utf-8")

    skip_index = _pallet_call_index(fl_pow, "skip_empty_task_epoch", FL_POW_PATH)
    grace_blocks = int(
        _regex_one(
            r"^\s*type EmptyEpochGraceBlocks\s*=\s*ConstU32<([\d_]+)>;",
            runtime,
            RUNTIME_PATH,
        ).replace("_", "")
    )
    if grace_blocks <= 0:
        raise ValueError("EmptyEpochGraceBlocks must be positive")

    skip_body = _rust_function_body(fl_pow, "skip_empty_task_epoch", FL_POW_PATH)
    required_markers = (
        # Gate order: assigned task -> no completion request (the drain
        # frontier owns the epoch) -> zero current-epoch verified
        # commitments -> stamped, grace-elapsed epoch start -> the shared
        # unchecked advance (which fires TaskEpochObserver).
        "task_accepts_new_work",
        "EpochNotEmpty",
        "TaskEpochStartedAt",
        "EpochGraceNotElapsed",
        "EpochStartUnknown",
        "advance_task_epoch_unchecked",
        "EmptyTaskEpochSkipped",
    )
    missing = [marker for marker in required_markers if marker not in skip_body]
    if missing:
        raise ValueError(
            "skip_empty_task_epoch no longer enforces the empty-epoch rescue "
            f"contract; missing {', '.join(missing)}"
        )

    for function_name in (
        "assign_pending",
        "advance_task_epoch_unchecked",
    ):
        body = _rust_function_body(
            task_registry, function_name, TASK_REGISTRY_PATH
        )
        if "TaskEpochStartedAt::<T>::insert" not in body:
            raise ValueError(
                f"{function_name} no longer stamps the epoch-start block"
            )
    complete_body = _rust_function_body(
        task_registry, "complete_task", TASK_REGISTRY_PATH
    )
    if "TaskEpochStartedAt::<T>::remove" not in complete_body:
        raise ValueError(
            "complete_task no longer reclaims the epoch-start stamp"
        )

    return {
        "empty_epoch_skip_call_index": skip_index,
        "empty_epoch_grace_blocks": grace_blocks,
        "empty_epoch_skip_gate": "permissionless-zero-verified-commitments-past-grace",
        "epoch_start_stamp_storage": "TaskRegistry.TaskEpochStartedAt",
    }


def _const_binding(text: str, name: str, width: str, path: Path) -> int:
    """Extract one `type <name> = ConstU<width><N>;` runtime binding."""

    return int(
        _regex_one(
            rf"^\s*type {re.escape(name)}\s*=\s*Const{width}<([\d_]+)>;",
            text,
            path,
        ).replace("_", "")
    )


def _snake_case(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def extract_economic_consensus_parameters() -> dict[str, Any]:
    """Pin the consensus/economic constants that price and deter misuse.

    Bonds, slash schedules and the round/session timing bounds below are
    public interface — the S8 deterrence inequality and every slashing
    decision read them — but the manifest did not previously track them,
    so a constants-only edit could slip past the protocol-review gate.
    Extracting each value from the runtime Config impls (and the rewards
    slash table) makes any drift a manifest diff.

    The task-registry `AuditProbabilityBps` / `AuditFailureSlashBps`
    constants are HAND-MAINTAINED mirrors of `FlPow::AuditProbability` and
    `SlashReason::AuditFailure::base_bps()`. The cross-source equality is
    asserted here rather than in Rust because the pallet crates compile
    independently — task-registry cannot name fl-pow or rewards constants —
    and the pallet-side unit test
    (`economic_constants_match_the_live_parameters`) pins the mock Config
    values, not the runtime wiring.
    """

    runtime = RUNTIME_PATH.read_text(encoding="utf-8")
    slashing = REWARDS_SLASHING_PATH.read_text(encoding="utf-8")

    audit_percent = int(
        _regex_one(
            r"pub const AuditProbability:\s*Perbill\s*=\s*"
            r"Perbill::from_percent\((\d+)\);",
            runtime,
            RUNTIME_PATH,
        )
    )

    enum_body = _regex_one(
        r"(?s)pub enum SlashReason\s*\{(.*?)\n\}",
        slashing,
        REWARDS_SLASHING_PATH,
    )
    slash_variants = re.findall(
        r"^\s*([A-Z]\w*)\s*,", enum_body, re.MULTILINE
    )
    if not slash_variants:
        raise ValueError(
            f"cannot enumerate SlashReason variants in {REWARDS_SLASHING_PATH}"
        )

    def slash_table(function_name: str) -> dict[str, int]:
        body = _rust_function_body(
            slashing, function_name, REWARDS_SLASHING_PATH
        )
        table = {
            variant: int(raw.replace("_", ""))
            for variant, raw in re.findall(
                r"Self::(\w+)\s*=>\s*([\d_]+)", body
            )
        }
        if set(table) != set(slash_variants):
            raise ValueError(
                f"SlashReason::{function_name} must tabulate every variant; "
                f"found {sorted(table)} vs {sorted(slash_variants)}"
            )
        return table

    base_bps = slash_table("base_bps")
    escalation_bps = slash_table("escalation_bps")
    reputation_penalty = slash_table("reputation_penalty")
    apply_body = _rust_function_body(
        slashing, "apply_slash", REWARDS_SLASHING_PATH
    )
    cap_bps = int(
        _regex_one(r"\.min\(([\d_]+)\)", apply_body, REWARDS_SLASHING_PATH).replace(
            "_", ""
        )
    )
    if cap_bps > 10_000:
        raise ValueError("the worker slash cap must not exceed 100% of bond")

    mirrored_probability = _const_binding(
        runtime, "AuditProbabilityBps", "U16", RUNTIME_PATH
    )
    mirrored_slash = _const_binding(
        runtime, "AuditFailureSlashBps", "U16", RUNTIME_PATH
    )
    if mirrored_probability != audit_percent * 100:
        raise ValueError(
            "task-registry AuditProbabilityBps must equal "
            "FlPow::AuditProbability in basis points"
        )
    if mirrored_slash != base_bps["AuditFailure"]:
        raise ValueError(
            "task-registry AuditFailureSlashBps must equal "
            "SlashReason::AuditFailure::base_bps()"
        )

    return {
        "session_period_blocks": int(
            _regex_one(
                r"pub const SessionPeriod:\s*u64\s*=\s*([\d_]+);",
                runtime,
                RUNTIME_PATH,
            ).replace("_", "")
        ),
        "block_time_ms": _const_binding(
            runtime, "BlockTimeMs", "U64", RUNTIME_PATH
        ),
        "max_active_delegates": _const_binding(
            runtime, "MaxActiveDelegates", "U32", RUNTIME_PATH
        ),
        "dpos_unbonding_delay_blocks": _const_binding(
            runtime, "UnbondingDelayBlocks", "U32", RUNTIME_PATH
        ),
        "default_unbonding_delay_blocks": _const_binding(
            runtime, "DefaultUnbondingDelayBlocks", "U64", RUNTIME_PATH
        ),
        "min_train_steps": _const_binding(
            runtime, "MinTrainSteps", "U32", RUNTIME_PATH
        ),
        "max_train_steps": _const_binding(
            runtime, "MaxTrainSteps", "U32", RUNTIME_PATH
        ),
        "fl_pow_max_batch_size_per_step": _const_binding(
            runtime, "MaxBatchSizePerStep", "U32", RUNTIME_PATH
        ),
        "phase_timeout_blocks": _const_binding(
            runtime, "PhaseTimeoutBlocks", "U32", RUNTIME_PATH
        ),
        "max_attempts_per_round": _const_binding(
            runtime, "MaxAttemptsPerRound", "U32", RUNTIME_PATH
        ),
        "default_round_interval_blocks": _const_binding(
            runtime, "DefaultRoundIntervalBlocks", "U32", RUNTIME_PATH
        ),
        "loss_report_window_blocks": _const_binding(
            runtime, "LossReportWindowBlocks", "U32", RUNTIME_PATH
        ),
        "max_attestation_committee_size": _const_binding(
            runtime, "MaxAttestationCommitteeSize", "U32", RUNTIME_PATH
        ),
        "min_worker_bond": _const_binding(
            runtime, "MinWorkerBond", "U128", RUNTIME_PATH
        ),
        "min_aggregator_bond": _const_binding(
            runtime, "MinAggregatorBond", "U128", RUNTIME_PATH
        ),
        "min_verifier_bond": _const_binding(
            runtime, "MinVerifierBond", "U128", RUNTIME_PATH
        ),
        "min_task_reward_budget": _const_binding(
            runtime, "MinTaskRewardBudget", "U128", RUNTIME_PATH
        ),
        "economic_safety_margin_x100": _const_binding(
            runtime, "EconomicSafetyMarginX100", "U32", RUNTIME_PATH
        ),
        "task_registry_audit_probability_bps": mirrored_probability,
        "task_registry_audit_failure_slash_bps": mirrored_slash,
        "aggregation_wrong_aggregate_slash_bps": _const_binding(
            runtime, "WrongAggregateSlashBps", "U32", RUNTIME_PATH
        ),
        "aggregation_conflicting_proposal_slash_bps": _const_binding(
            runtime, "ConflictingProposalSlashBps", "U32", RUNTIME_PATH
        ),
        "aggregation_selective_omission_slash_bps": _const_binding(
            runtime, "SelectiveOmissionSlashBps", "U32", RUNTIME_PATH
        ),
        "aggregation_withholding_slash_bps": _const_binding(
            runtime, "WithholdingSlashBps", "U32", RUNTIME_PATH
        ),
        "fl_pow_failed_challenge_slash_bps": _const_binding(
            runtime, "FailedChallengeSlashBps", "U32", RUNTIME_PATH
        ),
        "fl_pow_wrong_verdict_slash_bps": _const_binding(
            runtime, "WrongVerdictSlashBps", "U32", RUNTIME_PATH
        ),
        "fl_pow_missed_reveal_slash_bps": _const_binding(
            runtime, "MissedRevealSlashBps", "U32", RUNTIME_PATH
        ),
        "fl_pow_missed_audit_reveal_slash_bps": _const_binding(
            runtime, "MissedAuditRevealSlashBps", "U32", RUNTIME_PATH
        ),
        "worker_slash_base_bps": {
            _snake_case(variant): bps for variant, bps in base_bps.items()
        },
        "worker_slash_escalation_bps": {
            _snake_case(variant): bps
            for variant, bps in escalation_bps.items()
        },
        "worker_slash_reputation_penalty": {
            _snake_case(variant): penalty
            for variant, penalty in reputation_penalty.items()
        },
        "worker_slash_cap_bps": cap_bps,
    }


def build_manifest() -> dict[str, Any]:
    manifest = {
        "$comment": (
            "Generated by scripts/check_protocol_manifest.py. Do not edit by "
            "hand. After a deliberate protocol change run `python "
            "scripts/check_protocol_manifest.py --update` and commit the diff."
        ),
    }
    manifest.update(extract_runtime())
    manifest.update(extract_commitment_contract())
    manifest.update(extract_audit_contract())
    manifest.update(extract_reward_contract())
    manifest.update(extract_task_completion_contract())
    manifest.update(extract_runtime_fingerprint_contract())
    manifest.update(extract_epoch_lifecycle_contract())
    manifest.update(extract_economic_consensus_parameters())
    manifest.update(extract_production_flags())
    manifest.update(extract_protobuf())
    manifest.update(extract_python_floor())
    manifest["receipt_domain_separators"] = extract_domain_separators()
    manifest["commitment_profiles"] = ["v1-dev", "v2-legacy", "v2.1"]
    return manifest


def _sorted(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _sorted(item) for key, item in sorted(value.items())}
    if isinstance(value, list):
        return [_sorted(item) for item in value]
    return value


def main() -> int:
    if len(sys.argv) > 2 or (
        len(sys.argv) == 2 and sys.argv[1] not in {"--check", "--update"}
    ):
        print(__doc__, file=sys.stderr)
        return 2

    try:
        generated = build_manifest()
    except (OSError, ValueError) as exc:
        return _fail(str(exc))

    mode = sys.argv[1] if len(sys.argv) == 2 else "--check"
    if mode == "--update":
        MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
        MANIFEST_PATH.write_text(
            json.dumps(generated, indent=2) + "\n", encoding="utf-8"
        )
        print(f"{MANIFEST_PATH}: updated")
        return 0

    if not MANIFEST_PATH.exists():
        return _fail(f"{MANIFEST_PATH} is missing; run with --update")

    try:
        checked_in = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return _fail(f"{MANIFEST_PATH} is not valid JSON: {exc}")

    checked_in.pop("$comment", None)
    generated.pop("$comment", None)
    if _sorted(checked_in) != _sorted(generated):
        return _fail(
            "manifest is stale. Run `python scripts/check_protocol_manifest.py "
            "--update` after the protocol change and commit the manifest."
        )
    print(f"{MANIFEST_PATH}: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
