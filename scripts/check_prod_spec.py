#!/usr/bin/env python3
"""Assert that a chain spec JSON carries the production security flags (M7).

Checks the genesis policies that MUST hold on any production FLChain network:

1. ``FlPow.AllowDemoParams`` is absent — runtime spec 44 removed the VSS
   public parameters and this flag with them (ADR 0055); a spec that still
   carries it was built for an older runtime.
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
8. ``FlPow.RequirePayloadRoot == true`` — every accepted production
   commitment binds the exact ordered masked-payload chunk set.
9. No well-known Substrate dev account (``//Alice`` … ``//Ferdie`` and the
   other ``account_id_from_seed`` names) may appear in ``sudo.key``, in a
   ``session.keys`` stash/controller entry, or as an endowed ``balances``
   key — their private keys are public, so a chain governed by them can be
   taken over by anyone.
10. The no-reward candidate requires ``ComputeGovernance.RewardsHalted``
    explicitly true, including when the seed audit policy is allowed (ADR 0088).

Supports both spec styles:

* **Patch / human-readable** specs (``genesis.runtimeGenesis.patch`` or a
  bare patch object): reads ``aggregation.allowUnattestedFinalize`` and
  rejects the retired ``flPow.allowInsecureDemoParams``. The runtime default
  is strict/false (MED-4), but production patches must still set the
  aggregation flag explicitly so the posture is self-documenting and
  survives any future default flip.
* **Raw** specs (``genesis.raw.top``): decodes the storage values at
  ``twox128(pallet) ++ twox128(item)`` (SCALE bool). Keys that genesis
  build always writes FAIL when absent.

Production specs must explicitly enable the fl-pow DP budget. A missing or
zero ``dpBudgetLimitMilli`` / ``DpBudgetLimit`` is a violation because it
would also re-enable legacy policy-less DP commitments.

By default this is a structural check, plus one provenance check: the
checked-in public-testnet seed audit policy (``[1;32]`` runtime fingerprint,
``[2;32]`` manifest hash) is a violation, because no verifier declares the
seed fingerprint (ADR 0050) and such a chain can never draw an audit
committee. ``--allow-seed-audit-policy`` downgrades it to a warning for CI
structure checks and rehearsal builds before B4 calibration. For a production
launch, pass ``--require-calibration-provenance`` together with
``--calibration-manifest``, ``--epsilon-candidate``, and
``--audit-policy-candidate``. That strict gate also requires
``--calibration-reports`` for the complete archived corpus. It
deep-validates step observations, re-derives audit outcomes and statistics,
recomputes the manifest's canonical SHA-256, and requires the reports,
manifest, candidate, and patch/raw genesis policy to agree.

Exit code 0 = requested checks passed, 1 = violation, 2 = invalid input.
No result from this tool authorizes enabling rewards.
Used by the M8 release pipeline; unit tests: fl/tests/test_check_prod_spec.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flchain_fl.pott import DEFAULT_SCALE_LOG2  # noqa: E402
from flchain_fl.runtime_profile import (  # noqa: E402
    CUDA_NUMERICS_ENV,
    PORTABLE_NUMERICS_ENV,
    validate_runtime_profile,
)
from flchain_fl.transcript_audit import (  # noqa: E402
    MAX_AUDIT_RECORDS_PER_ROUND,
)
from scripts.calibrate_audit_epsilon import (  # noqa: E402
    ArtifactError as CalibrationArtifactError,
    quantize_epsilon,
    read_json_artifact as read_calibration_artifact,
    validate_candidate as validate_epsilon_candidate_artifact,
    validate_report as validate_calibration_report,
)
from scripts.faucet import ss58_account_id  # noqa: E402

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
REQUIRE_PAYLOAD_ROOT_KEY = ("FlPow", "RequirePayloadRoot")
ALLOW_UNPRICED_KEY = ("TaskRegistry", "AllowUnpriced")
DEFAULT_AUDIT_POLICY_KEY = ("FlPow", "DefaultAuditPolicy")
AUDIT_POLICY_COUNT_KEY = ("FlPow", "AuditPolicyCount")
AUDIT_POLICIES_KEY = ("FlPow", "AuditPolicies")

CALIBRATION_MANIFEST_ARTIFACT = "flchain-pott-calibration-manifest"
AUDIT_POLICY_CANDIDATE_ARTIFACT = "flchain-pott-audit-policy-candidate"
CALIBRATION_ARTIFACT_SCHEMA_VERSION = 1
AUDIT_POLICY_FIELDS = (
    "epsilonQuantized",
    "epsilonScale",
    "minReexecutedSteps",
    "modelRuntimeFingerprint",
    "calibrationManifestHash",
)
SEED_MODEL_RUNTIME_FINGERPRINT = [1] * 32
SEED_CALIBRATION_MANIFEST_HASH = [2] * 32
PRODUCTION_NUMERIC_ENVIRONMENT = {
    "OMP_NUM_THREADS": "1",
    "MKL_NUM_THREADS": "1",
    "OPENBLAS_NUM_THREADS": "1",
}
PORTABLE_PRODUCTION_NUMERIC_ENVIRONMENT = {
    **PRODUCTION_NUMERIC_ENVIRONMENT,
    **PORTABLE_NUMERICS_ENV,
    "FLCHAIN_PORTABLE_NUMERICS": "1",
}
CUDA_PRODUCTION_NUMERIC_ENVIRONMENT = {
    **PRODUCTION_NUMERIC_ENVIRONMENT,
    **CUDA_NUMERICS_ENV,
}
PORTABLE_CUDA_PRODUCTION_NUMERIC_ENVIRONMENT = {
    **PORTABLE_PRODUCTION_NUMERIC_ENVIRONMENT,
    **CUDA_NUMERICS_ENV,
}
PRODUCTION_NUMERIC_ENVIRONMENTS = (
    PRODUCTION_NUMERIC_ENVIRONMENT,
    PORTABLE_PRODUCTION_NUMERIC_ENVIRONMENT,
    CUDA_PRODUCTION_NUMERIC_ENVIRONMENT,
    PORTABLE_CUDA_PRODUCTION_NUMERIC_ENVIRONMENT,
)

# The well-known Substrate development accounts — every name
# ``chain_spec.rs``'s ``DEV_SEED_NAMES`` / ``dev_public_keys`` covers — keyed by
# both the sr25519 (account / Aura) and ed25519 (GRANDPA) public keys their
# ``//name`` SURI derives. Those derivations are public, so any of these pubkeys
# holding sudo, a session stash/controller/authority seat, or an endowed balance
# means the chain is governed by the world.
# Keyed by pubkey bytes (not SS58 form) so the check is network-prefix
# independent: re-encoding ``//Alice`` under a different prefix still
# resolves to the same 32 bytes.
DEV_ACCOUNT_NAMES: dict[str, str] = {
    # sr25519 (AccountId / Aura)
    "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d": "//Alice",
    "8eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48": "//Bob",
    "90b5ab205c6974c9ea841be688864633dc9ca8a357843eeacf2314649965fe22": "//Charlie",
    "306721211d5404bd9da88e0204360a1a9ab8b87c66c1bc2fcdd37f3c2222cc20": "//Dave",
    "e659a7a1628cdd93febc04a4e0646ea20e9f5f0ce097d9a05290d4a9e054df4e": "//Eve",
    "1cbd2d43530a44705ad088af313e18f80b53ef16b36177cd4b77b846f2a5f07c": "//Ferdie",
    "ac859f8a216eeb1b320b4c76d118da3d7407fa523484d0a980126d3b4d0d220a": "//One",
    "1254f7017f0b8347ce7ab14f96d818802e7e9e0c0d1b7c9acb3c726b080e7a03": "//Two",
    "9026941b7aa2328a8c5ea4e25bb747a2bf92a066fae0cc3722faf58cf44d3502": "//Three",
    "4017e17f10cc5a98731de9f020dbb37986f6e575789152d7fadae2b32eea6c13": "//Four",
    "b0521e374b0586d6829dad320753c62cdc6ef5edbd37ffdd36da0ae97c521819": "//Five",
    "1880104772db7b947f3f8ccdcab3650d7179c44551d22dd0cca5dc852a140563": "//Six",
    "3e13bdd9746739919767990d55d27adfec200de5b77e1b9b9b34b0edec638169": "//Seven",
    "d4ddd1cfdcd4c2a2de4b0c19d9cb38ff3e1e176da6470d7c1deb06e9c0e36139": "//Eight",
    "e48db39501cb149ea25cb6f27a6fb3d9dabceafa4de28c225c2f02754ba12900": "//Nine",
    "ceb44a05328a768f30ced973a2195173fde68a19b3a0433a452426693c89fb77": "//Ten",
    # ed25519 (GRANDPA)
    "88dc3417d5058ec4b4503e0c12ea1a0a89be200fe98922423d4334014fa6b0ee": "//Alice (ed25519)",
    "d17c2d7823ebf260fd138f2d7e27d114c0145d968b5ff5006125f2414fadae69": "//Bob (ed25519)",
    "439660b36c6c03afafca027b910b4fecf99801834c62a5e6006f27d978de234f": "//Charlie (ed25519)",
    "5e639b43e0052c47447dac87d6fd2b6ec50bdd4d0f614e4299c665249bbd09d9": "//Dave (ed25519)",
    "1dfe3e22cc0d45c70779c1095f7489a8ef3cf52d62fbd8c2fa38c9f1723502b5": "//Eve (ed25519)",
    "568cb4a574c6d178feb39c27dfc8b3f789e5f5423e19c71633c748b9acf086b5": "//Ferdie (ed25519)",
    "16f97016bbea8f7b45ae6757b49efc1080accc175d8f018f9ba719b60b0815e4": "//One (ed25519)",
    "5079bcd20fd97d7d2f752c4607012600b401950260a91821f73e692071c82bf5": "//Two (ed25519)",
    "ecccf9cddf1b329b7c6554e78b0a34ba760de390e351b0ee450a42955fb18470": "//Three (ed25519)",
    "98bf054a827193b21d7127e4ee53ba9a4992aa09c0acced93cf5ca5da1ff7468": "//Four (ed25519)",
    "3f7f2fc8829c649501a0fb72a79abf885aa89e6c4ee2d00c6041dfa85e320980": "//Five (ed25519)",
    "11e6cb467a7528e861732c473b3a66c6701f38d35b894da8a1337f68708aa0eb": "//Six (ed25519)",
    "26a1ee0c10b459633ba360d7dcc0b09c1edb510b2451289d9513227cfd4acaba": "//Seven (ed25519)",
    "9614f0c2b59322cccde38be9ed6ad4b96b3a149e2bceb1813d6cbf57cf531ce0": "//Eight (ed25519)",
    "2baef7683f27a1f9891122a43cc326eca20e5a4f11c7b351603e0864f1f6a2fa": "//Nine (ed25519)",
    "0d019dc808608c7bc80f3111e2b020d4b2e8c77ae5438c293e3da7e805d6a433": "//Ten (ed25519)",
}


def _current_audited_steps_per_round() -> int:
    path = Path(__file__).resolve().parents[1] / "protocol" / (
        "current-capabilities.json"
    )
    try:
        value = json.loads(path.read_text(encoding="utf-8"))[
            "audited_steps_per_round"
        ]
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            f"cannot read audited_steps_per_round from {path}: {exc}"
        ) from exc
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise RuntimeError("audited_steps_per_round must be positive")
    return value


CURRENT_AUDITED_STEPS_PER_ROUND = _current_audited_steps_per_round()
MAX_CAMPAIGN_ROUNDS = 1_000_000


def _canonical_json_bytes(value: Any) -> bytes:
    """Canonical encoding used by the calibration artifact producer."""
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _digest_without(value: dict[str, Any], field: str) -> str:
    payload = {key: item for key, item in value.items() if key != field}
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _is_hash_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64 or value.lower() != value:
        return False
    try:
        return len(bytes.fromhex(value)) == 32
    except ValueError:
        return False


def _is_uint(value: Any, *, bits: int, positive: bool = False) -> bool:
    if type(value) is not int:  # bool is not a valid SCALE integer here.
        return False
    minimum = 1 if positive else 0
    return minimum <= value < 1 << bits


def _binomial_cdf(failures: int, trials: int, probability: float) -> float:
    if probability <= 0:
        return 1.0
    if probability >= 1:
        return 0.0 if failures < trials else 1.0
    log_probability = math.log(probability)
    log_complement = math.log1p(-probability)
    logs = [
        math.lgamma(trials + 1)
        - math.lgamma(index + 1)
        - math.lgamma(trials - index + 1)
        + index * log_probability
        + (trials - index) * log_complement
        for index in range(failures + 1)
    ]
    maximum = max(logs)
    return min(
        1.0,
        math.exp(maximum)
        * math.fsum(math.exp(value - maximum) for value in logs),
    )


def _exact_binomial_upper_bound(
    failures: int, trials: int, *, confidence: float
) -> float:
    """Independent one-sided exact Clopper-Pearson recomputation."""
    if trials <= 0 or not 0 <= failures <= trials or not 0 < confidence < 1:
        raise ValueError("invalid binomial inputs")
    if failures == trials:
        return 1.0
    alpha = 1.0 - confidence
    if failures == 0:
        return 1.0 - alpha ** (1.0 / trials)
    low = failures / trials
    high = 1.0
    for _ in range(80):
        midpoint = (low + high) / 2.0
        if _binomial_cdf(failures, trials, midpoint) > alpha:
            low = midpoint
        else:
            high = midpoint
    return high


def _valid_hash32_array(value: Any, *, nonzero: bool = True) -> bool:
    return (
        isinstance(value, list)
        and len(value) == 32
        and all(type(byte) is int and 0 <= byte <= 255 for byte in value)
        and (not nonzero or any(value))
    )


def _audit_policy_map_storage_key(policy_id: int = 0) -> str:
    """Hex key for ``AuditPolicies[policy_id]`` (Blake2_128Concat/u32)."""
    encoded = int(policy_id).to_bytes(4, "little")
    suffix = hashlib.blake2b(encoded, digest_size=16).digest() + encoded
    return storage_key(*AUDIT_POLICIES_KEY) + suffix.hex()


def _decode_scale_audit_policy(value: str) -> dict[str, Any] | None:
    """Decode the fixed-width SCALE ``AuditExecutionPolicyData`` value."""
    try:
        raw = bytes.fromhex(str(value).removeprefix("0x"))
    except ValueError:
        return None
    # u64 + u32 + u16 + [u8; 32] + [u8; 32]
    if len(raw) != 78:
        return None
    return {
        "epsilonQuantized": int.from_bytes(raw[0:8], "little"),
        "epsilonScale": int.from_bytes(raw[8:12], "little"),
        "minReexecutedSteps": int.from_bytes(raw[12:14], "little"),
        "modelRuntimeFingerprint": list(raw[14:46]),
        "calibrationManifestHash": list(raw[46:78]),
    }


def _encode_scale_audit_policy(policy: dict[str, Any]) -> bytes:
    """Testable reference encoding for the runtime's fixed-width policy."""
    return b"".join(
        (
            int(policy["epsilonQuantized"]).to_bytes(8, "little"),
            int(policy["epsilonScale"]).to_bytes(4, "little"),
            int(policy["minReexecutedSteps"]).to_bytes(2, "little"),
            bytes(policy["modelRuntimeFingerprint"]),
            bytes(policy["calibrationManifestHash"]),
        )
    )


def _valid_audit_policy_data(policy: Any) -> bool:
    """Validate every field of the runtime's fixed audit-policy payload."""
    return bool(
        isinstance(policy, dict)
        and set(policy) == set(AUDIT_POLICY_FIELDS)
        and _is_uint(policy.get("epsilonQuantized"), bits=64, positive=True)
        and _is_uint(policy.get("epsilonScale"), bits=32)
        and int(policy["epsilonScale"]) <= 18
        and _is_uint(policy.get("minReexecutedSteps"), bits=16, positive=True)
        and int(policy["minReexecutedSteps"])
        <= CURRENT_AUDITED_STEPS_PER_ROUND
        and _valid_hash32_array(policy.get("modelRuntimeFingerprint"))
        and _valid_hash32_array(policy.get("calibrationManifestHash"))
    )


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


def _check_raw_audit_policy_storage_shape(
    raw_top: dict[str, str], violations: list[str]
) -> None:
    """Require the single genesis audit policy and reject hidden extras."""
    count_value = raw_top.get("0x" + storage_key(*AUDIT_POLICY_COUNT_KEY))
    try:
        count_bytes = bytes.fromhex(str(count_value or "").removeprefix("0x"))
    except ValueError:
        count_bytes = b""
    if not (len(count_bytes) == 4 and count_bytes == (1).to_bytes(4, "little")):
        violations.append(
            "raw FlPow.AuditPolicyCount must be exact SCALE u32 value 1"
        )

    prefix = "0x" + storage_key(*AUDIT_POLICIES_KEY)
    exact_policy_zero = "0x" + _audit_policy_map_storage_key(0)
    unexpected = sorted(
        key
        for key in raw_top
        if key.startswith(prefix) and key != exact_policy_zero
    )
    if unexpected:
        violations.append(
            "raw FlPow.AuditPolicies contains unexpected storage entries; "
            "only the exact Blake2_128Concat policy id 0 key is allowed: "
            + ", ".join(unexpected)
        )


def _check_seed_audit_policy(
    policy: dict[str, Any] | None,
    violations: list[str],
    warnings: list[str],
    *,
    allow_seed: bool,
) -> None:
    """Reject the checked-in public-testnet provenance placeholders.

    Since spec 42 (ADR 0050) no verifier ever declares the seed fingerprint,
    so `draw_audit_committee` cannot staff a committee under a seed policy:
    every selected commitment stays PENDING/INCONCLUSIVE and its reward is
    withheld. A spec carrying the seeds therefore cannot settle a quarter of
    its rounds, and is a violation unless the caller explicitly opts in with
    `allow_seed` (CI structure checks and pre-calibration rehearsal builds).
    Production candidates must independently set
    `ComputeGovernance.RewardsHalted = true`; the reward kill switch, not
    unavailable audit committees, enforces no-reward mode.
    """
    if not isinstance(policy, dict):
        return
    seeds: list[str] = []
    if policy.get("modelRuntimeFingerprint") == SEED_MODEL_RUNTIME_FINGERPRINT:
        seeds.append("modelRuntimeFingerprint=[1;32]")
    if policy.get("calibrationManifestHash") == SEED_CALIBRATION_MANIFEST_HASH:
        seeds.append("calibrationManifestHash=[2;32]")
    if not seeds:
        return
    message = (
        "audit policy uses public-testnet seed provenance placeholder(s): "
        + ", ".join(seeds)
        + "; no verifier declares the seed fingerprint, so no audit committee "
        "can be drawn. ComputeGovernance.RewardsHalted must remain true for "
        "the no-reward candidate. Write the "
        "B4-calibrated policy into the spec and check it with "
        "--require-calibration-provenance"
    )
    if allow_seed:
        warnings.append(message + " (allowed by --allow-seed-audit-policy)")
    else:
        violations.append(message)


# ---------------------------------------------------------------------------
# Identity checks: no well-known dev accounts in genesis authority fields
# ---------------------------------------------------------------------------


def _dev_account_name(value: Any) -> str | None:
    """Return the dev-seed name when *value* encodes a well-known dev account.

    Accepts every JSON encoding an ``AccountId32`` takes in a chain spec: a
    ``0x``-prefixed 32-byte hex string, a 32-element byte array, or an SS58
    address under any network prefix (the checksum is verified, so the check
    cannot be bypassed by re-encoding the same key under another prefix).
    """
    pubkey: bytes | None = None
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("0x"):
            try:
                decoded = bytes.fromhex(text[2:])
            except ValueError:
                decoded = b""
            if len(decoded) == 32:
                pubkey = decoded
        else:
            pubkey = ss58_account_id(text)
    elif (
        isinstance(value, list)
        and len(value) == 32
        and all(type(byte) is int and 0 <= byte <= 255 for byte in value)
    ):
        pubkey = bytes(value)
    if pubkey is None:
        return None
    return DEV_ACCOUNT_NAMES.get(pubkey.hex())


def _check_patch_identity_fields(
    patch: dict[str, Any], violations: list[str]
) -> None:
    """Reject well-known dev accounts in ``sudo``/``session``/``balances``.

    A missing field is not a finding — spec shapes differ — but a field that
    resolves to a dev pubkey is: the matching private key is public, so the
    account grants its authority to everyone.
    """
    sudo = patch.get("sudo")
    if isinstance(sudo, dict):
        name = _dev_account_name(sudo.get("key"))
        if name is not None:
            violations.append(
                f"sudo.key is the well-known dev account {name}; production "
                "identities must be operator-supplied"
            )
    session = patch.get("session")
    keys = session.get("keys") if isinstance(session, dict) else None
    if isinstance(keys, list):
        for index, entry in enumerate(keys):
            if not isinstance(entry, (list, tuple)):
                continue
            for position, field in ((0, "stash"), (1, "controller")):
                if len(entry) <= position:
                    continue
                name = _dev_account_name(entry[position])
                if name is not None:
                    violations.append(
                        f"session.keys[{index}] {field} is the well-known dev "
                        f"account {name}; production identities must be "
                        "operator-supplied"
                    )
            if len(entry) > 2 and isinstance(entry[2], dict):
                for key_kind, key_value in sorted(entry[2].items()):
                    name = _dev_account_name(key_value)
                    if name is not None:
                        violations.append(
                            f"session.keys[{index}] {key_kind} is the well-known dev "
                            f"key {name}; production identities must be "
                            "operator-supplied"
                        )
    balances = patch.get("balances")
    endowed = balances.get("balances") if isinstance(balances, dict) else None
    if isinstance(endowed, list):
        for index, entry in enumerate(endowed):
            if not isinstance(entry, (list, tuple)) or not entry:
                continue
            name = _dev_account_name(entry[0])
            if name is not None:
                violations.append(
                    f"balances.balances[{index}] endows the well-known dev "
                    f"account {name}; production identities must be "
                    "operator-supplied"
                )


def _check_raw_identity_fields(
    raw_top: dict[str, str], violations: list[str]
) -> None:
    """Reject well-known dev accounts in raw genesis authority storage.

    ``Sudo.Key`` stores the bare SCALE ``AccountId``; ``System.Account`` (the
    endowed balances), ``Session.NextKeys`` (stash/controller validator ids
    plus concatenated 32-byte Aura/GRANDPA session keys) and
    ``Session.KeyOwner`` are maps whose storage keys end with the account
    or session public key under a concat hasher, so each key's trailing 32
    bytes identify the account.
    """
    sudo_raw = raw_top.get("0x" + storage_key("Sudo", "Key"))
    if sudo_raw is not None:
        try:
            sudo_bytes = bytes.fromhex(sudo_raw.removeprefix("0x"))
        except ValueError:
            sudo_bytes = b""
        if len(sudo_bytes) != 32:
            violations.append("raw Sudo.Key is not a 32-byte SCALE AccountId")
        else:
            name = DEV_ACCOUNT_NAMES.get(sudo_bytes.hex())
            if name is not None:
                violations.append(
                    f"raw Sudo.Key is the well-known dev account {name}; "
                    "production identities must be operator-supplied"
                )
    for pallet_item, label in (
        (("System", "Account"), "System.Account endowed balance"),
        (("Session", "NextKeys"), "Session.NextKeys stash/controller"),
        (("Session", "KeyOwner"), "Session.KeyOwner session key"),
    ):
        prefix = "0x" + storage_key(*pallet_item)
        for key in sorted(raw_top):
            if not key.startswith(prefix):
                continue
            name = DEV_ACCOUNT_NAMES.get(key[-64:])
            if name is not None:
                violations.append(
                    f"raw {label} entry is keyed by the well-known dev "
                    f"account {name}; production identities must be "
                    "operator-supplied"
                )
            if pallet_item == ("Session", "NextKeys"):
                raw_val = raw_top[key].removeprefix("0x")
                try:
                    val_bytes = bytes.fromhex(raw_val)
                except ValueError:
                    val_bytes = b""
                if len(val_bytes) >= 32 and len(val_bytes) % 32 == 0:
                    for offset in range(0, len(val_bytes), 32):
                        key_name = DEV_ACCOUNT_NAMES.get(
                            val_bytes[offset : offset + 32].hex()
                        )
                        if key_name is not None:
                            violations.append(
                                "raw Session.NextKeys value contains the well-known "
                                f"dev key {key_name}; production identities must be "
                                "operator-supplied"
                            )


def check_spec(
    spec: dict[str, Any], *, allow_seed_audit_policy: bool = False
) -> tuple[list[str], list[str]]:
    """Returns ``(violations, warnings)`` for a parsed chain spec.

    The public-testnet seed audit policy is a violation unless
    ``allow_seed_audit_policy`` downgrades it to a warning.
    """
    violations: list[str] = []
    warnings: list[str] = []

    raw_top = _find_raw_top(spec)
    if raw_top is not None:

        def raw_bool(pallet: str, item: str) -> tuple[bool | None, bool]:
            value = raw_top.get("0x" + storage_key(pallet, item))
            if value is None:
                return None, False
            try:
                encoded = bytes.fromhex(value.removeprefix("0x"))
            except ValueError:
                encoded = b""
            if encoded not in (b"\x00", b"\x01"):
                violations.append(
                    f"raw {pallet}.{item} is not an exact one-byte SCALE bool "
                    "(0x00 or 0x01)"
                )
                return None, True
            return encoded == b"\x01", True

        compute_enabled, _ = raw_bool("ComputeSettlement", "Enabled")
        if compute_enabled is True:
            violations.append("ComputeSettlement.Enabled must remain false pending compute production approval")
        rewards_halted, _ = raw_bool("ComputeGovernance", "RewardsHalted")
        if rewards_halted is not True:
            violations.append("ComputeGovernance.RewardsHalted must be present and true (no-reward mode)")
        governance_active, _ = raw_bool("ComputeGovernance", "GovernanceAuthorityActive")
        if governance_active is True:
            violations.append("ComputeGovernance activation requires separate production governance approval")
        for item in ("CouncilMembers", "SafetyMembers"):
            raw_members = raw_top.get("0x" + storage_key("ComputeGovernance", item))
            if raw_members is not None and raw_members != "0x00":
                violations.append(f"ComputeGovernance.{item} must be empty before production governance approval")
        policy_prefix = "0x" + storage_key("ComputeGovernance", "AdoptedTrackPolicies")
        if any(key.startswith(policy_prefix) for key in raw_top):
            violations.append("ComputeGovernance track policies require separate production governance approval")
        if "0x" + storage_key("ComputeSupply", "FixedSupplyAdoptionV1") in raw_top:
            violations.append("ComputeSupply adoption requires reviewed production issuance and migration approval")
        if "0x" + storage_key("ComputeSupply", "FreshGovernedGenesisV1") in raw_top:
            violations.append("ComputeSupply genesis provenance requires reviewed production governance approval")

        if "0x" + storage_key(*ALLOW_DEMO_KEY) in raw_top:
            violations.append(
                "raw spec carries FlPow.AllowDemoParams, which runtime spec 44 "
                "removed (ADR 0055); rebuild the spec for the current runtime"
            )

        unattested, unattested_present = raw_bool(*ALLOW_UNATTESTED_KEY)
        if not unattested_present:
            violations.append(
                "raw spec is missing Aggregation.AllowUnattested (genesis build always writes it)"
            )
        elif unattested is True:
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
        require_transcript, require_transcript_present = raw_bool(
            *REQUIRE_TRANSCRIPT_KEY
        )
        if not require_transcript_present:
            violations.append(
                "raw spec is missing FlPow.RequireTranscript (genesis build always writes it)"
            )
        elif require_transcript is False:
            violations.append(
                "FlPow.RequireTranscript is false (commitments without a training "
                "transcript are unauditable)"
            )

        # FL-005: the optional V2.1 field is retained for historical SCALE
        # decoding, but a production chain must reject new commitments that
        # do not bind the exact ordered masked-payload chunk set.
        require_payload_root, require_payload_root_present = raw_bool(
            *REQUIRE_PAYLOAD_ROOT_KEY
        )
        if not require_payload_root_present:
            violations.append(
                "raw spec is missing FlPow.RequirePayloadRoot "
                "(genesis build always writes it)"
            )
        elif require_payload_root is False:
            violations.append(
                "FlPow.RequirePayloadRoot is false (commitments may omit the "
                "masked-payload Merkle root)"
            )

        # FL-002: a production chain must have a calibrated default PoTT
        # audit-execution policy. OptionQuery changes the query type for a
        # missing key; an inserted StorageValue still stores the bare SCALE
        # u32 policy id.
        _check_raw_audit_policy_storage_shape(raw_top, violations)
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
            if not (
                len(policy_bytes) == 4
                and int.from_bytes(policy_bytes, "little") == 0
            ):
                violations.append(
                    "FlPow.DefaultAuditPolicy must be SCALE u32 policy id 0 "
                    "for the genesis audit policy"
                )
        raw_policy_zero = raw_top.get("0x" + _audit_policy_map_storage_key(0))
        if raw_policy_zero is None:
            violations.append(
                "raw spec is missing the exact FlPow.AuditPolicies[0] "
                "Blake2_128Concat storage entry"
            )
        else:
            decoded_policy = _decode_scale_audit_policy(raw_policy_zero)
            if decoded_policy is None:
                violations.append(
                    "raw FlPow.AuditPolicies[0] is not the fixed 78-byte SCALE "
                    "AuditExecutionPolicyData value"
                )
            elif not _valid_audit_policy_data(decoded_policy):
                violations.append(
                    "raw FlPow.AuditPolicies[0] is degenerate: epsilon must be "
                    "positive, scale <= 18, minReexecutedSteps must fit the "
                    "runtime, and both hashes must be non-zero"
                )
            else:
                _check_seed_audit_policy(
                    decoded_policy,
                    violations,
                    warnings,
                    allow_seed=allow_seed_audit_policy,
                )

        # S8: an unpriced task is one whose bond cannot be SHOWN to deter
        # cheating, so the economic safety condition is unverifiable for it.
        allow_unpriced, allow_unpriced_present = raw_bool(*ALLOW_UNPRICED_KEY)
        if not allow_unpriced_present:
            violations.append(
                "raw spec is missing TaskRegistry.AllowUnpriced (genesis build always writes it)"
            )
        elif allow_unpriced is True:
            violations.append(
                "TaskRegistry.AllowUnpriced is true (tasks may declare no round "
                "cost, so the S8 bond condition cannot be checked for them)"
            )
        _check_raw_identity_fields(raw_top, violations)
        return violations, warnings

    patch = _find_patch(spec)
    if patch is None:
        raise ValueError("spec has neither genesis.raw.top nor a runtimeGenesis patch")

    compute = patch.get("computeSettlement", {})
    if not isinstance(compute, dict) or compute.get("enabled", False) is not False:
        violations.append("computeSettlement.enabled must remain false pending compute production approval")
    governance = patch.get("computeGovernance", {})
    if not isinstance(governance, dict) or governance.get("rewardsHalted") is not True:
        violations.append("computeGovernance.rewardsHalted must be the JSON boolean true (no-reward mode)")
    if not isinstance(governance, dict) or any(governance.get(key, []) != [] for key in ("councilMembers", "safetyMembers", "trackPolicies")):
        violations.append("computeGovernance members and policies require separate production governance approval")
    fl_pow = patch.get("flPow") or {}
    aggregation = patch.get("aggregation") or {}
    if not isinstance(fl_pow, dict):
        violations.append("flPow patch section must be an object")
        fl_pow = {}
    if not isinstance(aggregation, dict):
        violations.append("aggregation patch section must be an object")
        aggregation = {}
    if "allowInsecureDemoParams" in fl_pow:
        violations.append(
            "flPow.allowInsecureDemoParams was removed in runtime spec 44 "
            "(ADR 0055); delete it from the patch"
        )
    # The runtime default is strict/false since MED-4, but production
    # patches must still set this explicitly so the posture is
    # self-documenting and survives any future default flip.
    if "allowUnattestedFinalize" not in aggregation:
        violations.append(
            "aggregation.allowUnattestedFinalize is absent (production specs "
            "must set it to false explicitly)"
        )
    elif aggregation.get("allowUnattestedFinalize") is not False:
        violations.append(
            "aggregation.allowUnattestedFinalize must be the JSON boolean false"
        )
    task_registry = patch.get("taskRegistry") or {}
    if not isinstance(task_registry, dict):
        violations.append("taskRegistry patch section must be an object")
        task_registry = {}
    # A2 (docs/PRODUCTION_READINESS.md): without a delay, a cheating worker
    # exits with its full bond before the probabilistic audit lands.
    if not _is_uint(
        task_registry.get("unbondingDelayBlocks"), bits=64, positive=True
    ):
        violations.append(
            "taskRegistry.unbondingDelayBlocks must be a positive JSON integer "
            "fitting u64 (instant unbonding lets cheaters escape audit slashing)"
        )
    if not _is_uint(fl_pow.get("dpBudgetLimitMilli"), bits=64, positive=True):
        violations.append(
            "flPow.dpBudgetLimitMilli must be a positive JSON integer fitting "
            "u64 (production DP budget must be explicit and enabled)"
        )
    # P2a (docs/FLPOW_SECURITY.md S1): the runtime default is the PERMISSIVE
    # rollout value (false), so production patches must set it explicitly. A
    # commitment without the PoTT binding is unauditable — the chain cannot
    # distinguish real training from a well-formed fabrication — so leaving
    # this off gives the chain no compute-integrity guarantee at all.
    if fl_pow.get("requireTranscript") is not True:
        violations.append(
            "flPow.requireTranscript must be the JSON boolean true "
            "(commitments without a training transcript are unauditable)"
        )
    if fl_pow.get("requirePayloadRoot") is not True:
        violations.append(
            "flPow.requirePayloadRoot must be the JSON boolean true "
            "(commitments must bind the exact masked-payload chunk set)"
        )
    # FL-002: ε and the reexecutor fingerprint must come from the chain.
    # A missing/degenerate default policy would let every verifier fall back
    # to its own local environment value and split the committee.
    audit_policy = fl_pow.get("defaultAuditPolicy") or {}
    if not _valid_audit_policy_data(audit_policy):
        violations.append(
            "flPow.defaultAuditPolicy is absent or degenerate (epsilon must be "
            "positive/quantized, scale <= 18, min_reexecuted_steps must fit "
            "the runtime, and both fingerprints must be non-zero)"
        )
    else:
        _check_seed_audit_policy(
            audit_policy,
            violations,
            warnings,
            allow_seed=allow_seed_audit_policy,
        )

    # S8 (docs/FLPOW_SECURITY.md): an unpriced task is one whose bond cannot
    # be shown to deter cheating. The runtime default is now STRICT (false,
    # MED-4); production patches should still set the field explicitly so the
    # posture is self-documenting and survives any future default flip.
    if task_registry.get("allowUnpricedTasks") is not False:
        violations.append(
            "taskRegistry.allowUnpricedTasks must be the JSON boolean false "
            "(otherwise tasks may declare no expected_round_cost and the S8 "
            "economic safety condition cannot be checked)"
        )
    _check_patch_identity_fields(patch, violations)
    return violations, warnings


# ---------------------------------------------------------------------------
# Optional fleet-calibration provenance gate
# ---------------------------------------------------------------------------


def _manifest_policy_fields(
    manifest: dict[str, Any], violations: list[str]
) -> dict[str, Any] | None:
    fingerprint = manifest.get("model_runtime_fingerprint")
    if not _is_hash_hex(fingerprint):
        violations.append(
            "calibration manifest model_runtime_fingerprint must be 32-byte "
            "lowercase hex"
        )
        fingerprint_bytes: list[int] | None = None
    else:
        fingerprint_bytes = list(bytes.fromhex(fingerprint))
        if fingerprint_bytes == SEED_MODEL_RUNTIME_FINGERPRINT:
            violations.append(
                "calibration manifest uses the public-testnet seed "
                "model_runtime_fingerprint"
            )

    epsilon_quantized = manifest.get("epsilon_quantized")
    epsilon_scale = manifest.get("epsilon_scale")
    min_steps = manifest.get("min_reexecuted_steps")
    training_steps = manifest.get("training_steps_per_round")
    audited_steps = manifest.get("audited_steps_per_round")
    if not _is_uint(epsilon_quantized, bits=64, positive=True):
        violations.append(
            "calibration manifest epsilon_quantized must fit a positive u64"
        )
    if not _is_uint(epsilon_scale, bits=32) or int(epsilon_scale or 0) > 18:
        violations.append(
            "calibration manifest epsilon_scale must be an integer in 0..=18"
        )
    if (
        not _is_uint(min_steps, bits=16, positive=True)
        or int(min_steps or 0) > CURRENT_AUDITED_STEPS_PER_ROUND
    ):
        violations.append(
            "calibration manifest min_reexecuted_steps must be in 1..runtime "
            f"AuditedStepsPerRound ({CURRENT_AUDITED_STEPS_PER_ROUND})"
        )
    if not _is_uint(training_steps, bits=32, positive=True):
        violations.append(
            "calibration manifest training_steps_per_round must be positive"
        )
    if audited_steps != CURRENT_AUDITED_STEPS_PER_ROUND:
        violations.append(
            "calibration manifest audited_steps_per_round must equal runtime "
            f"AuditedStepsPerRound ({CURRENT_AUDITED_STEPS_PER_ROUND})"
        )
    if min_steps != audited_steps:
        violations.append(
            "calibration manifest min_reexecuted_steps must equal its calibrated "
            "audited_steps_per_round"
        )
    if _is_uint(training_steps, bits=32, positive=True) and (
        isinstance(audited_steps, int) and audited_steps > training_steps
    ):
        violations.append(
            "calibration manifest audited steps exceed the training trajectory"
        )

    runtime_profile = manifest.get("runtime_profile")
    if not isinstance(runtime_profile, dict):
        violations.append("calibration manifest runtime_profile must be an object")
    else:
        try:
            validate_runtime_profile(runtime_profile)
            profile_hash = hashlib.sha256(
                _canonical_json_bytes(runtime_profile)
            ).hexdigest()
        except (TypeError, ValueError) as exc:
            profile_hash = None
            violations.append(
                f"calibration manifest runtime_profile is invalid: {exc}"
            )
        if profile_hash != fingerprint:
            violations.append(
                "calibration manifest runtime_profile does not match its fingerprint"
            )
        if runtime_profile.get("model") != manifest.get("model"):
            violations.append(
                "calibration manifest model does not match its runtime profile"
            )
        if runtime_profile.get("scale_log2") != DEFAULT_SCALE_LOG2:
            violations.append(
                "calibration manifest runtime_profile.scale_log2 must equal "
                f"the production worker DEFAULT_SCALE_LOG2={DEFAULT_SCALE_LOG2}"
            )
        if (
            runtime_profile.get("numeric_environment")
            not in PRODUCTION_NUMERIC_ENVIRONMENTS
        ):
            violations.append(
                "calibration manifest runtime_profile.numeric_environment "
                "must exactly equal a supported production profile "
                f"{list(PRODUCTION_NUMERIC_ENVIRONMENTS)!r}"
            )
        batch_size = runtime_profile.get("batch_size")
        if (
            _is_uint(audited_steps, bits=16, positive=True)
            and _is_uint(batch_size, bits=32, positive=True)
            and int(audited_steps) * int(batch_size)
            > MAX_AUDIT_RECORDS_PER_ROUND
        ):
            violations.append(
                "calibration manifest audited_steps_per_round * "
                "runtime_profile.batch_size exceeds the verifier disclosure "
                f"limit MAX_AUDIT_RECORDS_PER_ROUND={MAX_AUDIT_RECORDS_PER_ROUND}"
            )
        if runtime_profile.get("container_image") is None:
            violations.append(
                "calibration manifest runtime profile is not bound to an "
                "immutable OCI image"
            )

    represented = manifest.get("epsilon")
    if (
        _is_uint(epsilon_quantized, bits=64, positive=True)
        and _is_uint(epsilon_scale, bits=32)
        and int(epsilon_scale) <= 18
    ):
        try:
            actual = Decimal(str(represented))
        except (InvalidOperation, ValueError):
            actual = Decimal("NaN")
        expected = Decimal(int(epsilon_quantized)) / (
            Decimal(10) ** int(epsilon_scale)
        )
        if not actual.is_finite() or actual != expected:
            violations.append(
                "calibration manifest epsilon does not equal "
                "epsilon_quantized / 10^epsilon_scale"
            )

    if (
        fingerprint_bytes is None
        or not _is_uint(epsilon_quantized, bits=64, positive=True)
        or not _is_uint(epsilon_scale, bits=32)
        or int(epsilon_scale) > 18
        or not _is_uint(min_steps, bits=16, positive=True)
        or int(min_steps) > CURRENT_AUDITED_STEPS_PER_ROUND
    ):
        return None
    return {
        "epsilonQuantized": epsilon_quantized,
        "epsilonScale": epsilon_scale,
        "minReexecutedSteps": min_steps,
        "modelRuntimeFingerprint": fingerprint_bytes,
    }


def _validate_manifest_plan(
    manifest: dict[str, Any], violations: list[str]
) -> tuple[int, int, set[tuple[str, str]], float, float] | None:
    plan = manifest.get("validation_plan")
    if not isinstance(plan, dict) or plan.get("phase") != "validation":
        violations.append("calibration manifest validation_plan is malformed")
        return None
    round_count = plan.get("round_count")
    round_offset = plan.get("round_offset")
    if (
        not _is_uint(round_count, bits=64, positive=True)
        or int(round_count) > MAX_CAMPAIGN_ROUNDS
    ):
        violations.append(
            f"validation plan round_count must be in 1..{MAX_CAMPAIGN_ROUNDS}"
        )
        return None
    if not _is_uint(round_offset, bits=64) or int(round_offset) + int(
        round_count
    ) > 2**64:
        violations.append("validation plan round range must fit u64")
        return None
    expected_hash = hashlib.sha256(
        _canonical_json_bytes(
            list(range(int(round_offset), int(round_offset) + int(round_count)))
        )
    ).hexdigest()
    if plan.get("round_indices_sha256") != expected_hash:
        violations.append("validation plan round_indices_sha256 is inconsistent")

    confidence = plan.get("family_wise_confidence")
    max_fp = plan.get("max_fp")
    valid_confidence = not (
        not isinstance(confidence, (int, float))
        or isinstance(confidence, bool)
        or not 0.95 <= float(confidence) < 1
    )
    if not valid_confidence:
        violations.append("validation plan confidence must be at least 0.95")
    valid_max_fp = not (
        not isinstance(max_fp, (int, float))
        or isinstance(max_fp, bool)
        or not 0 < float(max_fp) <= 0.001
    )
    if not valid_max_fp:
        violations.append("validation plan max_fp must be at most 0.001")
    if not valid_confidence or not valid_max_fp:
        return None

    raw_strata = plan.get("environment_strata")
    if not isinstance(raw_strata, list) or not raw_strata:
        violations.append("validation plan must precommit environment strata")
        return None
    identities: list[tuple[str, str]] = []
    for index, stratum in enumerate(raw_strata):
        if not isinstance(stratum, dict) or set(stratum) != {
            "emit_environment_sha256",
            "audit_environment_sha256",
        }:
            violations.append(f"validation plan stratum {index} is malformed")
            continue
        identity = (
            stratum.get("emit_environment_sha256"),
            stratum.get("audit_environment_sha256"),
        )
        if not all(_is_hash_hex(value) for value in identity):
            violations.append(f"validation plan stratum {index} has bad hashes")
            continue
        identities.append(identity)  # type: ignore[arg-type]
    if identities != sorted(set(identities)):
        violations.append("validation plan strata are not canonical and unique")
    if not identities:
        return None
    return (
        int(round_count),
        int(round_offset),
        set(identities),
        float(confidence),
        float(max_fp),
    )


def _validate_manifest_evidence(
    manifest: dict[str, Any], violations: list[str]
) -> None:
    """Recheck the launch gates encoded by the generated manifest."""
    try:
        epsilon = Decimal(str(manifest.get("epsilon")))
        ceiling = Decimal(str(manifest.get("epsilon_ceiling")))
    except (InvalidOperation, ValueError):
        epsilon = ceiling = Decimal("NaN")
    if not ceiling.is_finite() or ceiling <= 0:
        violations.append(
            "calibration manifest epsilon_ceiling must be finite and positive"
        )
    elif not epsilon.is_finite() or epsilon > ceiling:
        violations.append(
            "calibration manifest epsilon exceeds its detection-sensitivity ceiling"
        )

    candidate_hash = manifest.get("epsilon_candidate_sha256")
    if not _is_hash_hex(candidate_hash):
        violations.append(
            "calibration manifest epsilon_candidate_sha256 must be 32-byte hex"
        )

    plan_result = _validate_manifest_plan(manifest, violations)
    validation = manifest.get("validation")
    if not isinstance(validation, dict):
        violations.append("calibration manifest validation must be an object")
        return
    if validation.get("independent_round_trials_attested") is not True:
        violations.append(
            "calibration manifest must attest independent held-out round trials"
        )
    if validation.get("complete_validation_corpus_attested") is not True:
        violations.append(
            "calibration manifest must attest a complete validation corpus"
        )
    if validation.get("distinct_physical_hosts_attested") is not True:
        violations.append(
            "calibration manifest must attest distinct physical hosts"
        )
    if validation.get("production_profile_scope_attested") is not True:
        violations.append(
            "calibration manifest must attest restriction to the calibrated "
            "production profile scope"
        )
    max_fp = validation.get("max_fp")
    confidence = validation.get("family_wise_confidence")
    if (
        not isinstance(max_fp, (int, float))
        or isinstance(max_fp, bool)
        or not 0 < max_fp <= 0.001
    ):
        violations.append("calibration manifest max_fp must be in (0, 0.001]")
        max_fp = None
    if (
        not isinstance(confidence, (int, float))
        or isinstance(confidence, bool)
        or not 0.95 <= confidence < 1
    ):
        violations.append(
            "calibration manifest family_wise_confidence must be in [0.95, 1)"
        )
        confidence = None
    strata = validation.get("strata")
    if not isinstance(strata, list) or not strata:
        violations.append("calibration manifest must contain validation strata")
        return
    if validation.get("bonferroni_strata") != len(strata):
        violations.append(
            "calibration manifest bonferroni_strata does not match strata length"
        )
    if plan_result is not None:
        _round_count, _round_offset, planned_strata, plan_confidence, plan_max_fp = (
            plan_result
        )
        if confidence != plan_confidence or max_fp != plan_max_fp:
            violations.append(
                "manifest validation targets do not match the frozen validation plan"
            )
        if len(strata) != len(planned_strata):
            violations.append(
                "manifest validation strata count does not match the frozen plan"
            )
    else:
        planned_strata = set()
    observed_strata: set[tuple[str, str]] = set()
    per_stratum_confidence = (
        1.0 - (1.0 - confidence) / len(strata)
        if confidence is not None and strata
        else None
    )
    total_trials = 0
    for index, stratum in enumerate(strata):
        if not isinstance(stratum, dict):
            violations.append(f"validation stratum {index} must be an object")
            continue
        trials = stratum.get("round_trials")
        failures = stratum.get("false_positives")
        inconclusive = stratum.get("inconclusive_rounds")
        upper = stratum.get("fp_upper_bound")
        stratum_confidence = stratum.get("confidence")
        stratum_max_fp = stratum.get("max_fp")
        identity = (
            stratum.get("emit_environment_sha256"),
            stratum.get("audit_environment_sha256"),
        )
        if not all(_is_hash_hex(value) for value in identity):
            violations.append(f"validation stratum {index} has bad environment hashes")
        else:
            observed_strata.add(identity)  # type: ignore[arg-type]
        if not _is_uint(trials, bits=64, positive=True):
            violations.append(
                f"validation stratum {index} round_trials must be positive"
            )
        else:
            total_trials += int(trials)
            if plan_result is not None and int(trials) != plan_result[0]:
                violations.append(
                    f"validation stratum {index} does not contain exactly "
                    f"the {plan_result[0]} planned rounds"
                )
        if not _is_uint(failures, bits=64) or (
            _is_uint(trials, bits=64, positive=True) and failures > trials
        ):
            violations.append(
                f"validation stratum {index} false_positives is invalid"
            )
        if inconclusive != 0:
            violations.append(
                f"validation stratum {index} contains inconclusive rounds"
            )
        expected_upper: float | None = None
        if (
            _is_uint(trials, bits=64, positive=True)
            and _is_uint(failures, bits=64)
            and failures <= trials
            and per_stratum_confidence is not None
        ):
            expected_upper = _exact_binomial_upper_bound(
                int(failures),
                int(trials),
                confidence=per_stratum_confidence,
            )
        if (
            not isinstance(upper, (int, float))
            or isinstance(upper, bool)
            or not 0 <= upper <= 1
            or max_fp is None
            or upper >= max_fp
        ):
            violations.append(
                f"validation stratum {index} does not establish fp_upper_bound < max_fp"
            )
        if (
            expected_upper is None
            or not isinstance(upper, (int, float))
            or isinstance(upper, bool)
            or not math.isclose(
                float(upper), expected_upper, rel_tol=1e-12, abs_tol=1e-15
            )
        ):
            violations.append(
                f"validation stratum {index} fp_upper_bound was not exactly recomputed"
            )
        if (
            per_stratum_confidence is None
            or not isinstance(stratum_confidence, (int, float))
            or isinstance(stratum_confidence, bool)
            or not math.isclose(
                float(stratum_confidence),
                per_stratum_confidence,
                rel_tol=0.0,
                abs_tol=1e-15,
            )
        ):
            violations.append(
                f"validation stratum {index} confidence is not Bonferroni-adjusted"
            )
        if stratum_max_fp != max_fp:
            violations.append(
                f"validation stratum {index} max_fp differs from the manifest"
            )
        expected_rate = (
            int(failures) / int(trials)
            if _is_uint(trials, bits=64, positive=True)
            and _is_uint(failures, bits=64)
            and failures <= trials
            else None
        )
        observed_rate = stratum.get("observed_fp_rate")
        if expected_rate is None or not isinstance(observed_rate, (int, float)) or (
            isinstance(observed_rate, bool)
            or not math.isclose(
                float(observed_rate), expected_rate, rel_tol=0.0, abs_tol=1e-15
            )
        ):
            violations.append(
                f"validation stratum {index} observed_fp_rate is inconsistent"
            )
        if stratum.get("passed") is not True:
            violations.append(f"validation stratum {index} is not marked passed")

    if plan_result is not None:
        round_count, _offset, planned_strata, _plan_confidence, _plan_max_fp = (
            plan_result
        )
        if observed_strata != planned_strata:
            violations.append(
                "manifest validation strata do not match the frozen plan"
            )
        if total_trials != round_count * len(planned_strata):
            violations.append(
                "manifest validation trial total does not cover every planned "
                "round in every stratum"
            )

    reports = manifest.get("reports")
    if not isinstance(reports, list) or not reports:
        violations.append("calibration manifest must reference input reports")
    else:
        phases = {report.get("phase") for report in reports if isinstance(report, dict)}
        if not {"calibration", "validation"}.issubset(phases):
            violations.append(
                "calibration manifest must reference calibration and validation reports"
            )
        report_hashes: set[str] = set()
        validation_rounds: dict[tuple[str, str], set[int]] = {}
        for index, report in enumerate(reports):
            if not isinstance(report, dict) or not _is_hash_hex(
                report.get("report_sha256")
            ):
                violations.append(
                    f"calibration manifest report {index} has no valid report_sha256"
                )
                continue
            report_hash = report["report_sha256"]
            if report_hash in report_hashes:
                violations.append(
                    f"calibration manifest report {index} duplicates a report hash"
                )
            report_hashes.add(report_hash)
            if not _is_hash_hex(report.get("bundle_sha256")):
                violations.append(
                    f"calibration manifest report {index} has no valid bundle_sha256"
                )
            if report.get("phase") != "validation":
                continue
            identity = (
                report.get("emit_environment_sha256"),
                report.get("audit_environment_sha256"),
            )
            if not all(_is_hash_hex(value) for value in identity):
                violations.append(
                    f"calibration manifest validation report {index} has bad "
                    "environment hashes"
                )
                continue
            typed_identity = identity  # type: ignore[assignment]
            rounds = report.get("round_indices")
            if (
                not isinstance(rounds, list)
                or not rounds
                or any(not _is_uint(value, bits=64) for value in rounds)
                or len(set(rounds)) != len(rounds)
            ):
                violations.append(
                    f"calibration manifest validation report {index} has invalid "
                    "round_indices"
                )
                continue
            seen = validation_rounds.setdefault(typed_identity, set())
            duplicates = seen.intersection(rounds)
            if duplicates:
                violations.append(
                    "calibration manifest repeats validation rounds in one "
                    f"environment stratum: first={min(duplicates)}"
                )
            seen.update(int(value) for value in rounds)

        if plan_result is not None:
            round_count, round_offset, planned, _confidence, _max_fp = plan_result
            expected = set(range(round_offset, round_offset + round_count))
            if set(validation_rounds) != planned:
                violations.append(
                    "calibration manifest validation report strata do not match plan"
                )
            for identity in planned:
                if validation_rounds.get(identity, set()) != expected:
                    violations.append(
                        "calibration manifest report references do not cover every "
                        "planned round for environment stratum "
                        f"{identity[0][:12]}->{identity[1][:12]}"
                    )


def _validated_candidate_policy(
    candidate: dict[str, Any], violations: list[str]
) -> dict[str, Any] | None:
    policy = candidate.get("policy")
    if not isinstance(policy, dict):
        violations.append("audit-policy candidate policy must be an object")
        return None
    if set(policy) != set(AUDIT_POLICY_FIELDS):
        violations.append(
            "audit-policy candidate policy must contain exactly the runtime's "
            "five audit-policy fields"
        )
        return None
    if not _is_uint(policy.get("epsilonQuantized"), bits=64, positive=True):
        violations.append("candidate epsilonQuantized must fit a positive u64")
    if not _is_uint(policy.get("epsilonScale"), bits=32) or int(
        policy.get("epsilonScale") or 0
    ) > 18:
        violations.append("candidate epsilonScale must be an integer in 0..=18")
    if (
        not _is_uint(policy.get("minReexecutedSteps"), bits=16, positive=True)
        or int(policy.get("minReexecutedSteps") or 0)
        > CURRENT_AUDITED_STEPS_PER_ROUND
    ):
        violations.append(
            "candidate minReexecutedSteps must be in 1..runtime "
            f"AuditedStepsPerRound ({CURRENT_AUDITED_STEPS_PER_ROUND})"
        )
    for field in ("modelRuntimeFingerprint", "calibrationManifestHash"):
        if not _valid_hash32_array(policy.get(field)):
            violations.append(f"candidate {field} must be a non-zero 32-byte array")

    if not (
        _is_uint(policy.get("epsilonQuantized"), bits=64, positive=True)
        and _is_uint(policy.get("epsilonScale"), bits=32)
        and int(policy["epsilonScale"]) <= 18
        and _is_uint(policy.get("minReexecutedSteps"), bits=16, positive=True)
        and int(policy["minReexecutedSteps"])
        <= CURRENT_AUDITED_STEPS_PER_ROUND
        and _valid_hash32_array(policy.get("modelRuntimeFingerprint"))
        and _valid_hash32_array(policy.get("calibrationManifestHash"))
    ):
        return None
    return {field: policy[field] for field in AUDIT_POLICY_FIELDS}


def _strict_spec_audit_policy(
    spec: dict[str, Any], violations: list[str]
) -> dict[str, Any] | None:
    raw_top = _find_raw_top(spec)
    if raw_top is not None:
        _check_raw_audit_policy_storage_shape(raw_top, violations)
        default_raw = raw_top.get("0x" + storage_key(*DEFAULT_AUDIT_POLICY_KEY))
        try:
            default_bytes = bytes.fromhex(
                str(default_raw or "").removeprefix("0x")
            )
        except ValueError:
            default_bytes = b""
        if not (
            len(default_bytes) == 4
            and int.from_bytes(default_bytes, "little") == 0
        ):
            violations.append(
                "raw FlPow.DefaultAuditPolicy must be SCALE u32 policy id 0 for the "
                "calibrated genesis policy"
            )
        raw_value = raw_top.get("0x" + _audit_policy_map_storage_key(0))
        if raw_value is None:
            violations.append(
                "raw spec is missing the exact FlPow.AuditPolicies[0] "
                "Blake2_128Concat storage entry"
            )
            return None
        decoded = _decode_scale_audit_policy(raw_value)
        if decoded is None:
            violations.append(
                "raw FlPow.AuditPolicies[0] is not the fixed 78-byte SCALE "
                "AuditExecutionPolicyData value"
            )
        return decoded

    patch = _find_patch(spec)
    if patch is None:
        violations.append("cannot locate genesis audit policy for provenance check")
        return None
    fl_pow = patch.get("flPow") or {}
    policy = fl_pow.get("defaultAuditPolicy")
    if not isinstance(policy, dict):
        violations.append("patch flPow.defaultAuditPolicy is missing")
        return None
    if set(policy) != set(AUDIT_POLICY_FIELDS):
        violations.append(
            "patch flPow.defaultAuditPolicy must contain exactly the runtime's "
            "five audit-policy fields"
        )
        return None
    return {field: policy[field] for field in AUDIT_POLICY_FIELDS}


def check_calibration_provenance(
    spec: dict[str, Any],
    manifest: dict[str, Any],
    candidate: dict[str, Any],
) -> list[str]:
    """Strictly bind fleet evidence -> candidate -> genesis policy.

    This is deliberately separate from :func:`check_spec`: development and
    public-testnet specs retain the structural check, while a production
    launch can explicitly require cryptographic provenance artifacts.
    """
    violations: list[str] = []
    if not isinstance(manifest, dict):
        return ["calibration manifest must be a JSON object"]
    if not isinstance(candidate, dict):
        return ["audit-policy candidate must be a JSON object"]

    if manifest.get("artifact") != CALIBRATION_MANIFEST_ARTIFACT:
        violations.append("calibration manifest has the wrong artifact type")
    if manifest.get("schema_version") != 2:
        violations.append("calibration manifest schema_version must be 2")
    if manifest.get("production_eligible") is not True:
        violations.append("calibration manifest must set production_eligible=true")
    if manifest.get("blockers") != []:
        violations.append("calibration manifest blockers must be an empty list")
    _validate_manifest_evidence(manifest, violations)

    claimed_manifest_hash = manifest.get("calibration_manifest_sha256")
    expected_manifest_hash: str | None = None
    if not _is_hash_hex(claimed_manifest_hash):
        violations.append(
            "calibration_manifest_sha256 must be 64 lowercase hex characters"
        )
    else:
        try:
            expected_manifest_hash = _digest_without(
                manifest, "calibration_manifest_sha256"
            )
        except (TypeError, ValueError):
            violations.append(
                "calibration manifest cannot be encoded as finite canonical JSON"
            )
        else:
            if claimed_manifest_hash != expected_manifest_hash:
                violations.append(
                    "calibration_manifest_sha256 does not match canonical manifest"
                )

    if candidate.get("artifact") != AUDIT_POLICY_CANDIDATE_ARTIFACT:
        violations.append("audit-policy candidate has the wrong artifact type")
    if candidate.get("schema_version") != CALIBRATION_ARTIFACT_SCHEMA_VERSION:
        violations.append("audit-policy candidate schema_version must be 1")
    if candidate.get("production_eligible") is not True:
        violations.append("audit-policy candidate must set production_eligible=true")
    try:
        _canonical_json_bytes(candidate)
    except (TypeError, ValueError):
        violations.append(
            "audit-policy candidate cannot be encoded as finite canonical JSON"
        )
    claimed_candidate_hash = candidate.get("policy_candidate_sha256")
    if not _is_hash_hex(claimed_candidate_hash):
        violations.append(
            "policy_candidate_sha256 must be 64 lowercase hex characters"
        )
    else:
        try:
            expected_candidate_hash = _digest_without(
                candidate, "policy_candidate_sha256"
            )
        except (TypeError, ValueError):
            violations.append(
                "audit-policy candidate cannot be hashed as finite canonical JSON"
            )
        else:
            if claimed_candidate_hash != expected_candidate_hash:
                violations.append(
                    "policy_candidate_sha256 does not match canonical candidate"
                )

    candidate_manifest_hash = candidate.get("calibration_manifest_sha256")
    if candidate_manifest_hash != claimed_manifest_hash:
        violations.append(
            "candidate calibration_manifest_sha256 does not match the manifest"
        )
    if (
        expected_manifest_hash is not None
        and candidate_manifest_hash != expected_manifest_hash
    ):
        violations.append(
            "candidate calibration_manifest_sha256 does not match the recomputed "
            "manifest hash"
        )

    if candidate.get("epsilon_candidate_sha256") != manifest.get(
        "epsilon_candidate_sha256"
    ):
        violations.append(
            "audit-policy candidate epsilon_candidate_sha256 does not match manifest"
        )
    if candidate.get("campaign_id") != manifest.get("campaign_id"):
        violations.append("audit-policy candidate campaign_id does not match manifest")
    for field in (
        "training_steps_per_round",
        "audited_steps_per_round",
        "validation_plan",
    ):
        if candidate.get(field) != manifest.get(field):
            violations.append(
                f"audit-policy candidate {field} does not match manifest"
            )
    verifier_profile = candidate.get("verifier_runtime_profile")
    if verifier_profile != manifest.get("runtime_profile"):
        violations.append(
            "audit-policy candidate verifier_runtime_profile does not match manifest"
        )
    if isinstance(verifier_profile, dict):
        if verifier_profile.get("scale_log2") != DEFAULT_SCALE_LOG2:
            violations.append(
                "audit-policy candidate verifier_runtime_profile.scale_log2 "
                "must equal the production worker "
                f"DEFAULT_SCALE_LOG2={DEFAULT_SCALE_LOG2}"
            )
        try:
            verifier_fingerprint = hashlib.sha256(
                _canonical_json_bytes(verifier_profile)
            ).hexdigest()
        except (TypeError, ValueError):
            verifier_fingerprint = None
        if verifier_fingerprint != manifest.get("model_runtime_fingerprint"):
            violations.append(
                "audit-policy candidate verifier runtime profile hash does not "
                "match manifest"
            )

    manifest_fields = _manifest_policy_fields(manifest, violations)
    candidate_policy = _validated_candidate_policy(candidate, violations)
    if candidate_policy is not None and _is_hash_hex(claimed_manifest_hash):
        expected_hash_bytes = list(bytes.fromhex(claimed_manifest_hash))
        if candidate_policy["calibrationManifestHash"] != expected_hash_bytes:
            violations.append(
                "candidate calibrationManifestHash bytes do not match the manifest hash"
            )
    if manifest_fields is not None and candidate_policy is not None:
        for candidate_field, manifest_value in manifest_fields.items():
            if candidate_policy[candidate_field] != manifest_value:
                violations.append(
                    f"candidate {candidate_field} does not match the calibration manifest"
                )

    spec_policy = _strict_spec_audit_policy(spec, violations)
    if spec_policy is not None and candidate_policy is not None:
        for field in AUDIT_POLICY_FIELDS:
            if spec_policy.get(field) != candidate_policy[field]:
                violations.append(
                    f"genesis audit policy {field} does not match the candidate"
                )
    return violations


def check_calibration_report_corpus(
    manifest: dict[str, Any], reports: list[dict[str, Any]]
) -> list[str]:
    """Bind archived primary reports to the manifest and recompute its trials."""
    violations: list[str] = []
    if not reports:
        return ["archived calibration reports are required for provenance"]
    valid_reports: list[dict[str, Any]] = []
    for index, report in enumerate(reports):
        try:
            validate_calibration_report(report)
        except (CalibrationArtifactError, TypeError, ValueError) as exc:
            violations.append(
                f"archived calibration report[{index}] is invalid: {exc}"
            )
        else:
            valid_reports.append(report)
    if len(valid_reports) != len(reports):
        return violations

    report_hashes = [report.get("report_sha256") for report in valid_reports]
    if len(set(report_hashes)) != len(report_hashes):
        violations.append("archived calibration report hashes must be unique")

    expected_refs = [
        {
            "report_sha256": report["report_sha256"],
            "bundle_sha256": report["bundle_sha256"],
            "phase": report["phase"],
            "emit_host_id": (report.get("emit_host") or {}).get("host_id"),
            "audit_host_id": (report.get("audit_host") or {}).get("host_id"),
            "emit_environment_sha256": (report.get("emit_host") or {}).get(
                "environment_sha256"
            ),
            "audit_environment_sha256": (report.get("audit_host") or {}).get(
                "environment_sha256"
            ),
            "round_indices": report.get("round_indices") or [],
            "total_rounds": report.get("total_rounds"),
            "round_offset": report.get("round_offset"),
            "shard": report.get("shard"),
        }
        for report in sorted(valid_reports, key=lambda item: item["report_sha256"])
    ]
    if manifest.get("reports") != expected_refs:
        violations.append(
            "calibration manifest report references do not exactly match the "
            "archived deep-validated reports"
        )

    validation_meta = manifest.get("validation")
    if not isinstance(validation_meta, dict):
        violations.append("calibration manifest validation must be an object")
        return violations
    plan = _validate_manifest_plan(manifest, violations)
    if plan is None:
        return violations
    round_count, round_offset, planned_strata, confidence, max_fp = plan
    expected_rounds = set(range(round_offset, round_offset + round_count))

    common_fields = {
        "campaign_id": manifest.get("campaign_id"),
        "model": manifest.get("model"),
        "model_runtime_fingerprint": manifest.get("model_runtime_fingerprint"),
        "training_steps_per_round": manifest.get("training_steps_per_round"),
        "steps_per_round": manifest.get("audited_steps_per_round"),
    }
    calibration_count = 0
    seen_rounds: dict[tuple[str, str], set[int]] = {
        identity: set() for identity in planned_strata
    }
    trials_by_stratum: dict[tuple[str, str], list[dict[str, Any]]] = {
        identity: [] for identity in planned_strata
    }
    for report in valid_reports:
        for field, expected in common_fields.items():
            if report.get(field) != expected:
                violations.append(
                    f"archived report {report['report_sha256']} {field} does "
                    "not match the manifest"
                )
        if report.get("runtime_profile") != manifest.get("runtime_profile"):
            violations.append(
                f"archived report {report['report_sha256']} runtime profile "
                "does not match the manifest"
            )
        if not report.get("distinct_host_ids"):
            violations.append(
                f"archived report {report['report_sha256']} is not cross-host"
            )
        if not report.get("runtime_compatible"):
            violations.append(
                f"archived report {report['report_sha256']} is runtime-incompatible"
            )
        if int(report.get("inconclusive_rounds", 0) or 0) != 0:
            violations.append(
                f"archived report {report['report_sha256']} is inconclusive"
            )
        if report.get("phase") == "calibration":
            calibration_count += 1
            continue

        validation = report.get("validation") or {}
        if validation.get("candidate_sha256") != manifest.get(
            "epsilon_candidate_sha256"
        ):
            violations.append(
                f"archived validation report {report['report_sha256']} is not "
                "bound to the manifest's frozen epsilon candidate"
            )
        try:
            report_epsilon = Decimal(str(validation.get("epsilon")))
            manifest_epsilon = Decimal(str(manifest.get("epsilon")))
        except InvalidOperation:
            report_epsilon = manifest_epsilon = Decimal("NaN")
        if (
            not report_epsilon.is_finite()
            or report_epsilon != manifest_epsilon
        ):
            violations.append(
                f"archived validation report {report['report_sha256']} epsilon "
                "does not match the manifest"
            )
        if validation.get("confidence") != confidence:
            violations.append(
                f"archived validation report {report['report_sha256']} "
                "confidence does not match the frozen plan"
            )
        if validation.get("max_fp") != max_fp:
            violations.append(
                f"archived validation report {report['report_sha256']} max_fp "
                "does not match the frozen plan"
            )
        identity = (
            str((report.get("emit_host") or {}).get("environment_sha256") or ""),
            str((report.get("audit_host") or {}).get("environment_sha256") or ""),
        )
        if identity not in planned_strata:
            violations.append(
                f"archived validation report {report['report_sha256']} uses an "
                "unplanned environment stratum"
            )
            continue
        for trial in report.get("round_results") or []:
            round_index = int(trial["round"])
            if round_index in seen_rounds[identity]:
                violations.append(
                    "archived reports contain a duplicate validation trial for "
                    f"stratum {identity[0][:12]}->{identity[1][:12]}, round "
                    f"{round_index}"
                )
                continue
            seen_rounds[identity].add(round_index)
            trials_by_stratum[identity].append(trial)

    if calibration_count == 0:
        violations.append("archived report corpus has no calibration report")
    if not any(report.get("phase") == "validation" for report in valid_reports):
        violations.append("archived report corpus has no validation report")

    raw_strata = validation_meta.get("strata")
    manifest_strata: dict[tuple[str, str], dict[str, Any]] = {}
    if isinstance(raw_strata, list):
        for stratum in raw_strata:
            if isinstance(stratum, dict):
                manifest_strata[
                    (
                        str(stratum.get("emit_environment_sha256") or ""),
                        str(stratum.get("audit_environment_sha256") or ""),
                    )
                ] = stratum
    if set(manifest_strata) != planned_strata:
        violations.append(
            "calibration manifest validation strata do not match the frozen plan"
        )
    if validation_meta.get("bonferroni_strata") != len(planned_strata):
        violations.append(
            "calibration manifest bonferroni_strata does not match the report corpus"
        )

    per_stratum_confidence = 1.0 - (1.0 - confidence) / len(planned_strata)
    for identity in sorted(planned_strata):
        if seen_rounds[identity] != expected_rounds:
            violations.append(
                "archived reports do not cover the exact frozen round set for "
                f"stratum {identity[0][:12]}->{identity[1][:12]}"
            )
        trials = trials_by_stratum[identity]
        determinate = [trial for trial in trials if trial.get("status") == "measured"]
        inconclusive = len(trials) - len(determinate)
        failures = sum(bool(trial.get("false_positive")) for trial in determinate)
        upper = (
            _exact_binomial_upper_bound(
                failures,
                len(determinate),
                confidence=per_stratum_confidence,
            )
            if determinate
            else None
        )
        expected_stratum = {
            "emit_environment_sha256": identity[0],
            "audit_environment_sha256": identity[1],
            "round_trials": len(determinate),
            "false_positives": failures,
            "inconclusive_rounds": inconclusive,
            "observed_fp_rate": (
                failures / len(determinate) if determinate else None
            ),
            "confidence": per_stratum_confidence,
            "fp_upper_bound": upper,
            "max_fp": max_fp,
            "passed": bool(
                upper is not None and upper < max_fp and inconclusive == 0
            ),
        }
        if manifest_strata.get(identity) != expected_stratum:
            violations.append(
                "calibration manifest stratum statistics do not match primary "
                f"report observations for {identity[0][:12]}->{identity[1][:12]}"
            )
    return violations


def check_epsilon_candidate(
    candidate: dict[str, Any],
    manifest: dict[str, Any],
    reports: list[dict[str, Any]],
) -> list[str]:
    """Bind the original epsilon-selection artifact to its evidence corpus.

    The policy candidate only carries the original candidate's digest.  A
    strict release check must therefore receive the original artifact and
    validate its selection blockers, safety ceiling, and calibration inputs.
    """
    violations: list[str] = []
    try:
        validate_epsilon_candidate_artifact(candidate)
    except (CalibrationArtifactError, TypeError, ValueError, OverflowError) as exc:
        return [f"epsilon candidate is invalid: {exc}"]

    claimed_hash = candidate.get("candidate_sha256")
    if claimed_hash != manifest.get("epsilon_candidate_sha256"):
        violations.append(
            "epsilon candidate digest does not match the calibration manifest"
        )
    if candidate.get("selection_ready") is not True:
        violations.append("epsilon candidate must set selection_ready=true")
    if candidate.get("blockers") != []:
        violations.append("epsilon candidate blockers must be an empty list")

    calibration_hashes = sorted(
        report["report_sha256"]
        for report in reports
        if report.get("phase") == "calibration"
        and isinstance(report.get("report_sha256"), str)
    )
    if candidate.get("calibration_reports") != calibration_hashes:
        violations.append(
            "epsilon candidate calibration_reports do not exactly match the "
            "archived calibration corpus"
        )

    calibration_reports = [
        report for report in reports if report.get("phase") == "calibration"
    ]
    recommendations: list[Decimal] = []
    derived_strata: set[tuple[str, str]] = set()
    for report in calibration_reports:
        selection = report.get("calibration_selection")
        if isinstance(selection, dict):
            try:
                recommendation = Decimal(
                    str(selection.get("recommended_epsilon"))
                )
            except InvalidOperation:
                recommendation = Decimal("NaN")
            if recommendation.is_finite() and recommendation > 0:
                recommendations.append(recommendation)
        emit_environment = (report.get("emit_host") or {}).get(
            "environment_sha256"
        )
        audit_environment = (report.get("audit_host") or {}).get(
            "environment_sha256"
        )
        if _is_hash_hex(emit_environment) and _is_hash_hex(audit_environment):
            derived_strata.add((emit_environment, audit_environment))
    if not recommendations:
        violations.append(
            "epsilon candidate cannot be derived from calibration recommendations"
        )
    else:
        try:
            quantized, represented = quantize_epsilon(
                max(recommendations), scale=candidate.get("epsilon_scale")
            )
        except (TypeError, ValueError, OverflowError) as exc:
            violations.append(
                f"epsilon candidate cannot be requantized from reports: {exc}"
            )
        else:
            if candidate.get("epsilon_quantized") != quantized:
                violations.append(
                    "epsilon candidate epsilon_quantized was not derived from "
                    "the archived calibration recommendations"
                )
            if candidate.get("epsilon") != represented:
                violations.append(
                    "epsilon candidate epsilon was not derived from the "
                    "archived calibration recommendations"
                )

    plan = candidate.get("validation_plan")
    planned_strata = set()
    if isinstance(plan, dict) and isinstance(plan.get("environment_strata"), list):
        for stratum in plan["environment_strata"]:
            if isinstance(stratum, dict):
                planned_strata.add(
                    (
                        stratum.get("emit_environment_sha256"),
                        stratum.get("audit_environment_sha256"),
                    )
                )
    if planned_strata != derived_strata:
        violations.append(
            "epsilon candidate validation strata were not derived from the "
            "archived calibration environments"
        )

    field_pairs = {
        "campaign_id": "campaign_id",
        "model": "model",
        "model_runtime_fingerprint": "model_runtime_fingerprint",
        "training_steps_per_round": "training_steps_per_round",
        "audited_steps_per_round": "audited_steps_per_round",
        "validation_plan": "validation_plan",
        "epsilon": "epsilon",
        "epsilon_quantized": "epsilon_quantized",
        "epsilon_scale": "epsilon_scale",
        "epsilon_ceiling": "epsilon_ceiling",
    }
    for candidate_field, manifest_field in field_pairs.items():
        if candidate.get(candidate_field) != manifest.get(manifest_field):
            violations.append(
                f"epsilon candidate {candidate_field} does not match the manifest"
            )
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spec", type=Path, help="Chain spec JSON (raw or patch style)")
    parser.add_argument(
        "--calibration-manifest",
        type=Path,
        help="fleet calibration manifest produced by calibrate_audit_epsilon.py",
    )
    parser.add_argument(
        "--audit-policy-candidate",
        type=Path,
        help="audit-policy candidate bound to --calibration-manifest",
    )
    parser.add_argument(
        "--epsilon-candidate",
        type=Path,
        help="original frozen epsilon-selection candidate",
    )
    parser.add_argument(
        "--calibration-reports",
        type=Path,
        nargs="+",
        help="all archived calibration and validation report artifacts",
    )
    parser.add_argument(
        "--allow-seed-audit-policy",
        action="store_true",
        help="downgrade the public-testnet seed audit policy ([1;32] runtime "
        "fingerprint / [2;32] manifest hash) from a violation to a warning. "
        "Only for CI structure checks and rehearsal builds before B4 "
        "calibration. The seed policy cannot draw audit committees. "
        "The on-chain reward halt remains mandatory.",
    )
    parser.add_argument(
        "--require-calibration-provenance",
        action="store_true",
        help="fail unless all provenance artifacts are supplied and exactly "
        "match the genesis audit policy",
    )
    args = parser.parse_args()

    artifacts_supplied = bool(
        args.calibration_manifest
        or args.epsilon_candidate
        or args.audit_policy_candidate
        or args.calibration_reports
    )
    if artifacts_supplied and not (
        args.calibration_manifest
        and args.epsilon_candidate
        and args.audit_policy_candidate
        and args.calibration_reports
    ):
        parser.error(
            "--calibration-manifest, --epsilon-candidate, "
            "--audit-policy-candidate and --calibration-reports must be "
            "provided together"
        )
    if args.require_calibration_provenance and args.allow_seed_audit_policy:
        parser.error(
            "--allow-seed-audit-policy contradicts --require-calibration-provenance"
        )
    if args.require_calibration_provenance and not artifacts_supplied:
        parser.error(
            "--require-calibration-provenance requires --calibration-manifest, "
            "--epsilon-candidate, --audit-policy-candidate and "
            "--calibration-reports"
        )

    try:
        spec = json.loads(args.spec.read_text(encoding="utf-8"))
        violations, warnings = check_spec(
            spec, allow_seed_audit_policy=args.allow_seed_audit_policy
        )
        if artifacts_supplied:
            manifest = read_calibration_artifact(args.calibration_manifest)
            epsilon_candidate = read_calibration_artifact(
                args.epsilon_candidate
            )
            candidate = read_calibration_artifact(args.audit_policy_candidate)
            reports = [
                read_calibration_artifact(path)
                for path in args.calibration_reports
            ]
            violations.extend(
                check_calibration_provenance(spec, manifest, candidate)
            )
            corpus_violations = check_calibration_report_corpus(
                manifest, reports
            )
            violations.extend(corpus_violations)
            # Candidate derivation dereferences validated report fields. An
            # invalid report is already a hard failure; do not attempt that
            # dependent recomputation on untrusted malformed input.
            if not corpus_violations:
                violations.extend(
                    check_epsilon_candidate(
                        epsilon_candidate,
                        manifest,
                        reports,
                    )
                )
    except (OSError, TypeError, ValueError, OverflowError) as exc:
        print(f"check_prod_spec: cannot inspect {args.spec}: {exc}", file=sys.stderr)
        return 2

    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    if violations:
        for violation in violations:
            print(f"VIOLATION: {violation}", file=sys.stderr)
        print(f"{args.spec}: NOT production-safe ({len(violations)} violation(s))")
        return 1
    if artifacts_supplied:
        print(f"{args.spec}: no-reward genesis structure and calibration provenance OK")
    else:
        print(
            f"{args.spec}: no-reward genesis structure OK "
            "(calibration provenance is not verified by this check)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
