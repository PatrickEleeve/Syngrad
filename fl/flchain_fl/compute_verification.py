"""Workload-specific V1 deterministic re-execution; no generic compute proof."""

from dataclasses import dataclass
from enum import Enum
import re
from typing import Callable

from .compute_artifacts import digest


class VerificationStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True)
class VerificationPolicy:
    policy_id: str
    image_digest: str
    input_sha256: str
    verifier_version: str


@dataclass(frozen=True)
class VerificationResult:
    status: VerificationStatus
    reason: str
    policy_id: str
    verifier_version: str
    input_sha256: str
    claimed_output_sha256: str
    recomputed_output_sha256: str | None = None


def verify_deterministic(
    policy: VerificationPolicy,
    *,
    input_bytes: bytes | None,
    output_bytes: bytes | None,
    actual_image_digest: str,
    recompute: Callable[[bytes], bytes],
) -> VerificationResult:
    """Run an admitted deterministic verifier, never submitted arbitrary code.

    The caller supplies the locally measured execution environment fingerprint,
    not a worker assertion. Missing data/environment and callback failures are
    infrastructure/evidence failures, not attributable worker FAIL.
    """

    def report(status, reason, actual=None):
        return VerificationResult(
            status,
            reason,
            policy.policy_id,
            policy.verifier_version,
            policy.input_sha256,
            digest(output_bytes) if output_bytes is not None else "",
            actual,
        )

    if (
        not policy.policy_id
        or not policy.verifier_version
        or not re.fullmatch(
            r"(?:[a-zA-Z0-9][a-zA-Z0-9._/:\-]*@)?sha256:[0-9a-f]{64}",
            policy.image_digest,
        )
    ):
        return report(
            VerificationStatus.INCONCLUSIVE, "unconfigured verification policy"
        )
    if input_bytes is None or output_bytes is None:
        return report(VerificationStatus.INCONCLUSIVE, "required artifact unavailable")
    if (
        digest(input_bytes) != policy.input_sha256
        or actual_image_digest != policy.image_digest
    ):
        return report(
            VerificationStatus.INCONCLUSIVE, "input or measured environment mismatch"
        )
    try:
        expected = recompute(input_bytes)
        if not isinstance(expected, bytes):
            raise TypeError("verifier must return bytes")
    except Exception:
        return report(
            VerificationStatus.INCONCLUSIVE, "deterministic re-execution unavailable"
        )
    actual = digest(expected)
    if expected != output_bytes:
        return report(
            VerificationStatus.FAIL, "re-executed deterministic output differs", actual
        )
    return report(
        VerificationStatus.PASS, "complete deterministic re-execution matches", actual
    )
