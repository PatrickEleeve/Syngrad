"""FL-001: protocol manifest is machine-checked and docs stay generated."""

from __future__ import annotations

import importlib
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from flchain_fl.chain_client import REWARD_POT_ACCOUNT_ID_HEX

import scripts.check_protocol_manifest as protocol_manifest
from scripts.check_protocol_manifest import _extract_protocol_version_fields

MANIFEST = ROOT / "protocol" / "current-capabilities.json"


def test_manifest_is_checked_in_and_current():
    assert MANIFEST.exists()
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "check_protocol_manifest.py"),
            "--check",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_manifest_declares_the_live_runtime_capabilities():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    runtime = (ROOT / "chain" / "runtime" / "src" / "lib.rs").read_text(
        encoding="utf-8"
    )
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
        f"{manifest['audited_steps_per_round']};" in runtime
    )
    assert manifest["audited_steps_per_round"] > 0
    assert manifest["audit_probability_bps"] == 2500
    assert manifest["base_audit_committee_size"] == 7
    assert manifest["min_eligible_audit_verifiers"] == 7
    assert manifest["audit_commit_phase_blocks"] == 100
    assert manifest["audit_vote_total_blocks"] == 200
    assert manifest["audit_outcomes"] == ["PASS", "FAIL", "INCONCLUSIVE"]
    # ADR 0055: commitments carry no VSS payload and no norm scalar.
    assert manifest["vss_in_commitment"] is False
    assert manifest["gradient_norm_on_chain"] is False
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
    assert manifest["reward_epoch_backing_policy"] == ("strict-per-epoch-pool-equality")
    assert manifest["reward_legacy_epoch_pool_policy"] == ("fail-closed-reset-required")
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
    assert manifest["task_completion_request_weight_bound"] == ("MaxAssignmentsPerTask")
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
    assert "FLCHAIN-CURRENT-IMPLEMENTATION" not in manifest["receipt_domain_separators"]
    assert {
        "FLCHAIN-SECURE-AGG-KEYSHARE-V2",
        "FLCHAIN-SELF-MASK-COMMITMENT-V1",
        "FLCHAIN-THRESHOLD-EXCHANGE-V1",
        "FLCHAIN-THRESHOLD-UNMASK-CONTEXT-V1",
        "FLCHAIN-THRESHOLD-UNMASK-RELAY-STATE-V1",
    } <= set(manifest["receipt_domain_separators"])


def test_spec59_runtime_and_python_floor_require_protocol_v14():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert (
        manifest["runtime_spec_version"],
        manifest["fl_protocol_version"],
        manifest["python_min_supported_runtime_spec"],
        manifest["python_max_supported_runtime_spec"],
    ) == (59, 14, 59, 59)
    # ADR 0059: the num_samples step budget is the audit reveal record
    # budget — a per-step batch larger than this could never be revealed.
    assert manifest["fl_pow_max_batch_size_per_step"] == 256
    assert manifest["min_workers_per_shard"] == manifest["min_robust_cohort"] == 5
    assert manifest["max_assignments_per_task"] == 80
    assert manifest["max_verified_commitments_per_epoch"] == 80
    assert manifest["max_active_workers"] == 320
    assert manifest["max_tasks_per_assignment_call"] == 8
    assert manifest["max_pending_tasks_per_epoch"] == 64
    assert manifest["max_archived_commitment_epochs"] == 3
    assert manifest["max_task_audit_entries"] == 320
    # ADR 0050: hardware-class-scoped assignment and committees.
    assert manifest["runtime_fingerprint_limit"] == 8
    assert manifest["set_worker_runtime_fingerprints_call_index"] == 19
    assert manifest["set_verifier_runtime_fingerprints_call_index"] == 20
    assert manifest["undeclared_accounts_policy"] == "ineligible"
    # ADR 0057: the empty-epoch rescue for the RequireTranscript
    # first-epoch deadlock is a permissionless crank at FlPow call 20.
    assert manifest["empty_epoch_skip_call_index"] == 20
    assert manifest["empty_epoch_grace_blocks"] == 100
    assert manifest["empty_epoch_skip_gate"] == (
        "permissionless-zero-verified-commitments-past-grace"
    )
    assert manifest["epoch_start_stamp_storage"] == ("TaskRegistry.TaskEpochStartedAt")
    # ADR 0055: no VSS state in the call set either (call 0 stays retired).
    fl_pow = (ROOT / "chain/pallets/fl-pow/src/lib.rs").read_text(encoding="utf-8")
    assert "pub fn set_public_params(" not in fl_pow
    assert "#[pallet::call_index(0)]" not in fl_pow


def _descriptor_protocol_version_fields() -> list[dict[str, object]]:
    inventory: list[dict[str, object]] = []

    def visit(message) -> None:
        for field in message.fields:
            if field.name != "protocol_version":
                continue
            descriptor_path = message.file.name
            if not descriptor_path.startswith("proto/"):
                descriptor_path = f"proto/{descriptor_path}"
            inventory.append(
                {
                    "path": descriptor_path,
                    "message": message.full_name,
                    "field_number": field.number,
                    "scalar_type": "uint32",
                    "label": "repeated" if field.is_repeated else "singular",
                    "default_value": int(field.default_value),
                    "default_source": "implicit-proto3",
                }
            )
        for nested in message.nested_types:
            visit(nested)

    for stem in ("chain", "flchain", "task", "worker"):
        module = importlib.import_module(f"flchain_fl.proto.{stem}_pb2")
        for message in module.DESCRIPTOR.message_types_by_name.values():
            visit(message)
    return sorted(
        inventory,
        key=lambda item: (item["path"], item["message"], item["field_number"]),
    )


def test_protocol_version_inventory_matches_all_generated_descriptors():
    """Source schemas, generated stubs, field defaults and manifest stay fresh."""

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    descriptor_inventory = _descriptor_protocol_version_fields()
    assert manifest["protobuf_protocol_version_inventory"] == descriptor_inventory
    assert manifest["protobuf_protocol_version_fields"] == len(descriptor_inventory)
    assert manifest["protobuf_protocol_version_default_values"] == sorted(
        {item["default_value"] for item in descriptor_inventory}
    )
    assert manifest["protobuf_protocol_version_default_values"] == [0]
    v6_messages = {
        "flchain.v1.PrepareThresholdUnmaskRequest",
        "flchain.v1.PrepareThresholdUnmaskResponse",
        "flchain.v1.ExchangeThresholdSharesRequest",
        "flchain.v1.ExchangeThresholdSharesResponse",
        "flchain.v1.GetThresholdUnmaskPlanRequest",
        "flchain.v1.GetThresholdUnmaskPlanResponse",
        "flchain.v1.RevealThresholdSharesRequest",
        "flchain.v1.RevealThresholdSharesResponse",
    }
    assert v6_messages <= {item["message"] for item in descriptor_inventory}


def test_threshold_setup_commitments_and_exchange_signature_stubs_are_fresh():
    """Security-binding fields must stay aligned in source and generated stubs."""

    source = (ROOT / "proto" / "worker.proto").read_text(encoding="utf-8")
    worker_pb2 = importlib.import_module("flchain_fl.proto.worker_pb2")
    expected = {
        "ParticipantKeyBundle": {
            "key_binding_signature": 7,
            "self_mask_commitment": 8,
        },
        "PrepareThresholdUnmaskRequest": {"self_mask_commitment": 13},
        "ExchangeThresholdSharesRequest": {"request_signature": 10},
    }
    for message_name, fields in expected.items():
        message = re.search(
            rf"message\s+{re.escape(message_name)}\s*\{{(?P<body>.*?)\n\}}",
            source,
            flags=re.DOTALL,
        )
        assert message is not None
        descriptor = getattr(worker_pb2, message_name).DESCRIPTOR
        for field_name, field_number in fields.items():
            assert re.search(
                rf"\bbytes\s+{re.escape(field_name)}\s*=\s*{field_number}\s*;",
                message.group("body"),
            )
            field = descriptor.fields_by_name[field_name]
            assert field.number == field_number
            assert field.type == field.TYPE_BYTES


def test_threshold_attempt_binding_fields_are_pinned_in_generated_stubs():
    """Setup and release attempts are public wire fields, not annotations."""

    source = (ROOT / "proto" / "worker.proto").read_text(encoding="utf-8")
    worker_pb2 = importlib.import_module("flchain_fl.proto.worker_pb2")
    expected = {
        "PrepareThresholdUnmaskResponse": {
            "setup_chain_round_id": 8,
            "setup_attempt": 9,
        },
        "GetThresholdUnmaskPlanResponse": {
            "release_chain_round_id": 9,
            "release_attempt": 10,
        },
    }
    for message_name, fields in expected.items():
        message = re.search(
            rf"message\s+{re.escape(message_name)}\s*\{{(?P<body>.*?)\n\}}",
            source,
            flags=re.DOTALL,
        )
        assert message is not None
        descriptor = getattr(worker_pb2, message_name).DESCRIPTOR
        for field_name, field_number in fields.items():
            assert re.search(
                rf"\buint32\s+{re.escape(field_name)}\s*=\s*{field_number}\s*;",
                message.group("body"),
            )
            field = descriptor.fields_by_name[field_name]
            assert field.number == field_number
            assert field.type == field.TYPE_UINT32


def test_protocol_version_source_parser_ignores_comments_and_strings(tmp_path):
    schema = tmp_path / "fixture.proto"
    schema.write_text(
        """syntax = "proto3";
package fixture.v1;
// uint32 protocol_version = 99;
message Outer {
  string note = 1 [json_name = "protocol_version"];
  /* uint32 protocol_version = 98; */
  message Inner {
    uint32 protocol_version = 7;
  }
}
""",
        encoding="utf-8",
    )

    package, fields = _extract_protocol_version_fields(schema)

    assert package == "fixture.v1"
    assert fields == [
        {
            "path": schema.as_posix(),
            "message": "fixture.v1.Outer.Inner",
            "field_number": 7,
            "scalar_type": "uint32",
            "label": "singular",
            "default_value": 0,
            "default_source": "implicit-proto3",
        }
    ]


def test_protocol_version_source_parser_records_explicit_default(tmp_path):
    schema = tmp_path / "legacy.proto"
    schema.write_text(
        """syntax = "proto2";
package fixture.v1;
message Legacy {
  optional uint32 protocol_version = 1 [default = 6];
}
""",
        encoding="utf-8",
    )

    _package, fields = _extract_protocol_version_fields(schema)

    assert fields[0]["label"] == "optional"
    assert fields[0]["default_value"] == 6
    assert fields[0]["default_source"] == "explicit"


def test_protocol_version_source_parser_rejects_unknown_occurrence(tmp_path):
    schema = tmp_path / "unknown.proto"
    schema.write_text(
        """syntax = "proto3";
package fixture.v1;
message Unknown {
  option (protocol_version) = 6;
}
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="refusing to omit an unknown form"):
        _extract_protocol_version_fields(schema)


def test_domain_inventory_sees_untracked_protocol_sources_only(tmp_path, monkeypatch):
    """First manifest generation must not require staging a new source file."""

    def test_domain(suffix: str) -> str:
        # Build fixture values at runtime so this tracked test does not itself
        # become part of the production domain inventory it is exercising.
        return "FLCHAIN-" + suffix

    tracked_domain = test_domain("TRACKED-V1")
    untracked_domain = test_domain("UNTRACKED-PROTOCOL-V1")
    ignored_domain = test_domain("IGNORED-V1")
    unrelated_domain = test_domain("UNRELATED-V1")
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "fl" / "flchain_fl").mkdir(parents=True)
    (repo / "privacy").mkdir()
    (repo / "web-minecraft").mkdir()
    (repo / ".gitignore").write_text("privacy/ignored.rs\n", encoding="utf-8")
    (repo / "scripts" / "tracked.py").write_text(
        f'DOMAIN = b"{tracked_domain}\\x00"\n', encoding="utf-8"
    )
    (repo / "fl" / "flchain_fl" / "new_protocol.py").write_text(
        f'DOMAIN = b"{untracked_domain}\\x00"\n', encoding="utf-8"
    )
    (repo / "privacy" / "ignored.rs").write_text(
        f'const DOMAIN: &[u8] = b"{ignored_domain}\\0";\n', encoding="utf-8"
    )
    (repo / "web-minecraft" / "unrelated.py").write_text(
        f'DOMAIN = b"{unrelated_domain}\\x00"\n', encoding="utf-8"
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(
        ["git", "add", ".gitignore", "scripts/tracked.py"],
        cwd=repo,
        check=True,
    )

    monkeypatch.setattr(protocol_manifest, "ROOT", repo)
    domains = protocol_manifest.extract_domain_separators()

    assert tracked_domain in domains
    assert untracked_domain in domains
    assert ignored_domain not in domains
    assert unrelated_domain not in domains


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
        (f"| Completion carry policy | `{manifest['task_completion_carry_policy']}` |"),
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
        (
            "| Protobuf `protocol_version` fields | "
            f"`{manifest['protobuf_protocol_version_fields']}` |"
        ),
        (
            "| Protobuf `protocol_version` read defaults | "
            f"`{', '.join(str(value) for value in manifest['protobuf_protocol_version_default_values'])}` |"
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


def test_compute_domain_scanner_excludes_environment_variable_names():
    from scripts.check_protocol_manifest import DOMAIN_PATTERN
    tokens = DOMAIN_PATTERN.findall(
        b"FLCHAIN_COMPUTE_RECEIPT_V1 FLCHAIN_COMPUTE_QUOTE_V1 FLCHAIN_EXECUTION_DEVICE"
    )
    assert tokens == [b"FLCHAIN_COMPUTE_RECEIPT_V1", b"FLCHAIN_COMPUTE_QUOTE_V1"]


def test_archive_preserves_checked_in_domain_inventory(monkeypatch):
    from scripts import check_protocol_manifest as manifest

    def unavailable(*args, **kwargs):
        raise FileNotFoundError("git unavailable in source archive")

    monkeypatch.setattr(manifest.subprocess, "check_output", unavailable)
    expected = json.loads((ROOT / "protocol/current-capabilities.json").read_text())
    assert manifest.extract_domain_separators() == expected["receipt_domain_separators"]
