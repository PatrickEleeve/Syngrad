#!/usr/bin/env python3
"""Assert that a chain spec JSON carries the production security flags (M7).

Checks the genesis policies that MUST hold on any production FLChain network:

1. ``FlPow.AllowDemoParams  == false`` — the insecure demo RSA group is
   rejected and ``set_public_params`` requires a ceremony-transcript binding.
2. ``Aggregation.AllowUnattested == false`` — the Phase-2
   ``finalize_unattested`` bridge is disabled (attestation quorum required).
3. ``FlPow.DpBudgetLimit > 0`` — policy-bound DP commitments and cumulative
   on-chain budget enforcement are active.
4. ``TaskRegistry.UnbondingDelay > 0`` — a cheater's bond stays slashable
   until the probabilistic audit resolves (A2).
5. ``FlPow.RequireTranscript == true`` — commitments must carry the Proof of
   Training Transcript binding (P2a of docs/FLPOW_SECURITY.md). Without it a
   commitment is unauditable: the chain cannot distinguish real training from
   a well-formed fabrication.
6. ``TaskRegistry.AllowUnpriced == false`` — every task must declare an
   ``expected_round_cost``, so the S8 economic safety condition
   ``P_audit · f_slash · bond > λ · C_round`` is actually checkable.
7. ``FlPow.DefaultAuditPolicy == Some(id)`` and an ``AuditPolicies`` entry
   exists — PoTT epsilon/runtime policy is chain-owned and snapshottable.

Supports both spec styles:

* **Patch / human-readable** specs (``genesis.runtimeGenesis.patch`` or a
  bare patch object): reads ``flPow.allowInsecureDemoParams`` and
  ``aggregation.allowUnattestedFinalize``. Both runtime defaults are now
  strict/false (MED-4), but production patches must still set the
  aggregation flag explicitly so the posture is self-documenting and
  survives any future default flip.
* **Raw** specs (``genesis.raw.top``): decodes the storage values at
  ``twox128(pallet) ++ twox128(item)`` (SCALE bool). Both keys are always
  written by genesis build, so absence FAILS.

Production specs must explicitly enable the fl-pow DP budget. A missing or
zero ``dpBudgetLimitMilli`` / ``DpBudgetLimit`` is a violation because it
would also re-enable legacy policy-less DP commitments.

Exit code 0 = production-safe, 1 = violation, 2 = unreadable spec.
Used by the M8 release pipeline; unit tests: fl/tests/test_check_prod_spec.py.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Pure-python xxHash64 / twox128 (no third-party deps)
# ---------------------------------------------------------------------------

_PRIME1 = 0x9E3779B185EBCA87
_PRIME2 = 0xC2B2AE3D27D4EB4F
_PRIME3 = 0x165667B19E3779F9
_PRIME4 = 0x85EBCA77C2B2AE63
_PRIME5 = 0x27D4EB2F165667C5
_MASK = 0xFFFFFFFFFFFFFFFF


def _rotl(value: int, count: int) -> int:
    return ((value << count) | (value >> (64 - count))) & _MASK


def _round(acc: int, lane: int) -> int:
    acc = (acc + lane * _PRIME2) & _MASK
    return (_rotl(acc, 31) * _PRIME1) & _MASK


def _merge_round(acc: int, val: int) -> int:
    acc ^= _round(0, val)
    return ((acc * _PRIME1) + _PRIME4) & _MASK


def xxh64(data: bytes, seed: int = 0) -> int:
    """xxHash64 (reference algorithm), used by Substrate's twox hashers."""
    length = len(data)
    index = 0
    if length >= 32:
        v1 = (seed + _PRIME1 + _PRIME2) & _MASK
        v2 = (seed + _PRIME2) & _MASK
        v3 = seed & _MASK
        v4 = (seed - _PRIME1) & _MASK
        while index <= length - 32:
            for ref in range(4):
                lane = int.from_bytes(data[index : index + 8], "little")
                if ref == 0:
                    v1 = _round(v1, lane)
                elif ref == 1:
                    v2 = _round(v2, lane)
                elif ref == 2:
                    v3 = _round(v3, lane)
                else:
                    v4 = _round(v4, lane)
                index += 8
        acc = (_rotl(v1, 1) + _rotl(v2, 7) + _rotl(v3, 12) + _rotl(v4, 18)) & _MASK
        acc = _merge_round(acc, v1)
        acc = _merge_round(acc, v2)
        acc = _merge_round(acc, v3)
        acc = _merge_round(acc, v4)
    else:
        acc = (seed + _PRIME5) & _MASK
    acc = (acc + length) & _MASK
    while index <= length - 8:
        lane = int.from_bytes(data[index : index + 8], "little")
        acc ^= _round(0, lane)
        acc = (_rotl(acc, 27) * _PRIME1 + _PRIME4) & _MASK
        index += 8
    if index <= length - 4:
        lane = int.from_bytes(data[index : index + 4], "little")
        acc ^= (lane * _PRIME1) & _MASK
        acc = (_rotl(acc, 23) * _PRIME2 + _PRIME3) & _MASK
        index += 4
    while index < length:
        acc ^= (data[index] * _PRIME5) & _MASK
        acc = (_rotl(acc, 11) * _PRIME1) & _MASK
        index += 1
    acc ^= acc >> 33
    acc = (acc * _PRIME2) & _MASK
    acc ^= acc >> 29
    acc = (acc * _PRIME3) & _MASK
    acc ^= acc >> 32
    return acc


def twox128(data: bytes) -> bytes:
    """Substrate Twox128: xxh64(seed=0) ++ xxh64(seed=1), little-endian."""
    return xxh64(data, 0).to_bytes(8, "little") + xxh64(data, 1).to_bytes(8, "little")


def storage_key(pallet: str, item: str) -> str:
    """Hex (no 0x) top-level storage key for a plain StorageValue."""
    return (twox128(pallet.encode()) + twox128(item.encode())).hex()


ALLOW_DEMO_KEY = ("FlPow", "AllowDemoParams")
ALLOW_UNATTESTED_KEY = ("Aggregation", "AllowUnattested")
DP_BUDGET_KEY = ("FlPow", "DpBudgetLimit")
UNBONDING_DELAY_KEY = ("TaskRegistry", "UnbondingDelay")
REQUIRE_TRANSCRIPT_KEY = ("FlPow", "RequireTranscript")
ALLOW_UNPRICED_KEY = ("TaskRegistry", "AllowUnpriced")
DEFAULT_AUDIT_POLICY_KEY = ("FlPow", "DefaultAuditPolicy")
AUDIT_POLICIES_KEY = ("FlPow", "AuditPolicies")


# ---------------------------------------------------------------------------
# Spec inspection
# ---------------------------------------------------------------------------


def _find_patch(spec: dict[str, Any]) -> dict[str, Any] | None:
    genesis = spec.get("genesis")
    if isinstance(genesis, dict):
        runtime_genesis = genesis.get("runtimeGenesis")
        if isinstance(runtime_genesis, dict):
            patch = runtime_genesis.get("patch")
            if isinstance(patch, dict):
                return patch
        # Older layouts: genesis.runtime
        runtime = genesis.get("runtime")
        if isinstance(runtime, dict):
            return runtime
    # A bare patch object.
    if "flPow" in spec or "aggregation" in spec:
        return spec
    return None


def _find_raw_top(spec: dict[str, Any]) -> dict[str, str] | None:
    genesis = spec.get("genesis")
    if isinstance(genesis, dict):
        raw = genesis.get("raw")
        if isinstance(raw, dict) and isinstance(raw.get("top"), dict):
            return {k.lower(): str(v).lower() for k, v in raw["top"].items()}
    return None


def check_spec(spec: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Returns ``(violations, warnings)`` for a parsed chain spec."""
    violations: list[str] = []
    warnings: list[str] = []

    raw_top = _find_raw_top(spec)
    if raw_top is not None:

        def raw_bool(pallet: str, item: str) -> bool | None:
            value = raw_top.get("0x" + storage_key(pallet, item))
            if value is None:
                return None
            return value not in ("0x00",)

        demo = raw_bool(*ALLOW_DEMO_KEY)
        if demo is None:
            violations.append(
                "raw spec is missing FlPow.AllowDemoParams (genesis build always writes it)"
            )
        elif demo:
            violations.append(
                "FlPow.AllowDemoParams is true (insecure demo RSA group allowed)"
            )

        unattested = raw_bool(*ALLOW_UNATTESTED_KEY)
        if unattested is None:
            violations.append(
                "raw spec is missing Aggregation.AllowUnattested (genesis build always writes it)"
            )
        elif unattested:
            violations.append(
                "Aggregation.AllowUnattested is true (unattested finalization bridge enabled)"
            )

        budget = raw_top.get("0x" + storage_key(*DP_BUDGET_KEY))
        if budget is None:
            violations.append(
                "raw spec is missing FlPow.DpBudgetLimit (production budget must be explicit)"
            )
        else:
            try:
                budget_bytes = bytes.fromhex(budget.removeprefix("0x"))
            except ValueError:
                budget_bytes = b""
            if len(budget_bytes) != 8:
                violations.append("FlPow.DpBudgetLimit is not a SCALE u64")
            elif int.from_bytes(budget_bytes, "little") == 0:
                violations.append(
                    "FlPow.DpBudgetLimit is 0 (on-chain DP budget disabled)"
                )

        delay = raw_top.get("0x" + storage_key(*UNBONDING_DELAY_KEY))
        if delay is None:
            violations.append(
                "raw spec is missing TaskRegistry.UnbondingDelay (genesis build always writes it)"
            )
        else:
            try:
                delay_bytes = bytes.fromhex(delay.removeprefix("0x"))
            except ValueError:
                delay_bytes = b""
            if len(delay_bytes) != 8:
                violations.append("TaskRegistry.UnbondingDelay is not a SCALE u64")
            elif int.from_bytes(delay_bytes, "little") == 0:
                violations.append(
                    "TaskRegistry.UnbondingDelay is 0 (instant unbonding lets "
                    "cheaters escape audit slashing)"
                )

        # P2a: a commitment without the PoTT binding is unauditable — the
        # chain cannot distinguish real training from a well-formed
        # fabrication — so a production chain must require it.
        require_transcript = raw_bool(*REQUIRE_TRANSCRIPT_KEY)
        if require_transcript is None:
            violations.append(
                "raw spec is missing FlPow.RequireTranscript (genesis build always writes it)"
            )
        elif not require_transcript:
            violations.append(
                "FlPow.RequireTranscript is false (commitments without a training "
                "transcript are unauditable)"
            )

        # FL-002: a production chain must have a calibrated default PoTT
        # audit-execution policy. The storage value is SCALE Option<u32>.
        policy_raw = raw_top.get("0x" + storage_key(*DEFAULT_AUDIT_POLICY_KEY))
        if policy_raw is None:
            violations.append(
                "raw spec is missing FlPow.DefaultAuditPolicy (a calibrated default "
                "audit-execution policy is required for PoTT PASS votes)"
            )
        else:
            try:
                policy_bytes = bytes.fromhex(policy_raw.removeprefix("0x"))
            except ValueError:
                policy_bytes = b""
            policy_present = False
            if len(policy_bytes) == 5 and policy_bytes[0] == 1:
                # Policy id 0 is the normal genesis default and is valid.
                policy_present = True
            if not policy_present:
                violations.append(
                    "FlPow.DefaultAuditPolicy is None/malformed (no on-chain "
                    "audit-execution policy for PoTT verifiers)"
                )
        policy_prefix = "0x" + storage_key(*AUDIT_POLICIES_KEY)
        if not any(key.startswith(policy_prefix) for key in raw_top):
            violations.append(
                "raw spec has no FlPow.AuditPolicies entries (default policy "
                "id would be dangling)"
            )

        # S8: an unpriced task is one whose bond cannot be SHOWN to deter
        # cheating, so the economic safety condition is unverifiable for it.
        allow_unpriced = raw_bool(*ALLOW_UNPRICED_KEY)
        if allow_unpriced is None:
            violations.append(
                "raw spec is missing TaskRegistry.AllowUnpriced (genesis build always writes it)"
            )
        elif allow_unpriced:
            violations.append(
                "TaskRegistry.AllowUnpriced is true (tasks may declare no round "
                "cost, so the S8 bond condition cannot be checked for them)"
            )
        return violations, warnings

    patch = _find_patch(spec)
    if patch is None:
        raise ValueError("spec has neither genesis.raw.top nor a runtimeGenesis patch")

    fl_pow = patch.get("flPow") or {}
    aggregation = patch.get("aggregation") or {}
    if bool(fl_pow.get("allowInsecureDemoParams", False)):
        violations.append(
            "flPow.allowInsecureDemoParams is true (must be false/absent)"
        )
    # The runtime default is strict/false since MED-4, but production
    # patches must still set this explicitly so the posture is
    # self-documenting and survives any future default flip.
    if "allowUnattestedFinalize" not in aggregation:
        violations.append(
            "aggregation.allowUnattestedFinalize is absent (production specs "
            "must set it to false explicitly)"
        )
    elif bool(aggregation.get("allowUnattestedFinalize")):
        violations.append("aggregation.allowUnattestedFinalize is true (must be false)")
    task_registry = patch.get("taskRegistry") or {}
    # A2 (docs/PRODUCTION_READINESS.md): without a delay, a cheating worker
    # exits with its full bond before the probabilistic audit lands.
    if int(task_registry.get("unbondingDelayBlocks", 0) or 0) <= 0:
        violations.append(
            "taskRegistry.unbondingDelayBlocks is absent or 0 (instant unbonding "
            "lets cheaters escape audit slashing; set a delay exceeding the "
            "audit horizon)"
        )
    if "dpBudgetLimitMilli" not in fl_pow:
        violations.append(
            "flPow.dpBudgetLimitMilli is absent (production budget must be explicit)"
        )
    elif int(fl_pow["dpBudgetLimitMilli"]) <= 0:
        violations.append("flPow.dpBudgetLimitMilli is 0 (on-chain DP budget disabled)")
    # P2a (docs/FLPOW_SECURITY.md S1): the runtime default is the PERMISSIVE
    # rollout value (false), so production patches must set it explicitly. A
    # commitment without the PoTT binding is unauditable — the chain cannot
    # distinguish real training from a well-formed fabrication — so leaving
    # this off gives the chain no compute-integrity guarantee at all.
    if not bool(fl_pow.get("requireTranscript", False)):
        violations.append(
            "flPow.requireTranscript is absent or false (commitments without a "
            "training transcript are unauditable; production must require it)"
        )
    # FL-002: ε and the reexecutor fingerprint must come from the chain.
    # A missing/degenerate default policy would let every verifier fall back
    # to its own local environment value and split the committee.
    audit_policy = fl_pow.get("defaultAuditPolicy") or {}

    def valid_hash32(value: Any) -> bool:
        return (
            isinstance(value, list)
            and len(value) == 32
            and all(isinstance(byte, int) and 0 <= byte <= 255 for byte in value)
            and any(value)
        )

    if (
        int(audit_policy.get("epsilonQuantized", 0) or 0) <= 0
        or int(audit_policy.get("epsilonScale", 0) or 0) > 18
        or int(audit_policy.get("minReexecutedSteps", 0) or 0) <= 0
        or not valid_hash32(audit_policy.get("modelRuntimeFingerprint"))
        or not valid_hash32(audit_policy.get("calibrationManifestHash"))
    ):
        violations.append(
            "flPow.defaultAuditPolicy is absent or degenerate (epsilon must be "
            "positive/quantized, min_reexecuted_steps > 0, and runtime/"
            "calibration fingerprints non-zero)"
        )

    # S8 (docs/FLPOW_SECURITY.md): an unpriced task is one whose bond cannot
    # be shown to deter cheating. The runtime default is now STRICT (false,
    # MED-4); production patches should still set the field explicitly so the
    # posture is self-documenting and survives any future default flip.
    if bool(task_registry.get("allowUnpricedTasks", True)):
        violations.append(
            "taskRegistry.allowUnpricedTasks is absent or true (tasks may declare "
            "no expected_round_cost, so the S8 economic safety condition cannot "
            "be checked for them)"
        )
    return violations, warnings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spec", type=Path, help="Chain spec JSON (raw or patch style)")
    args = parser.parse_args()

    try:
        spec = json.loads(args.spec.read_text(encoding="utf-8"))
        violations, warnings = check_spec(spec)
    except (OSError, ValueError) as exc:
        print(f"check_prod_spec: cannot inspect {args.spec}: {exc}", file=sys.stderr)
        return 2

    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    if violations:
        for violation in violations:
            print(f"VIOLATION: {violation}", file=sys.stderr)
        print(f"{args.spec}: NOT production-safe ({len(violations)} violation(s))")
        return 1
    print(
        f"{args.spec}: production security structure OK "
        "(calibration provenance is not verified by this check)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
