"""Fail-closed chain adapter contract.

submit_until is a conservative local wall-clock execution cutoff;
chain_submit_until and finalized_head are chain heights, never Unix timestamps.
finalized_block_hash identifies finalized_head, not the reservation creation block.
observed_at records when this head advanced, not merely when an RPC returned.
Adapters must obtain bindings and terminal rights from finalized chain storage.
"""

from dataclasses import dataclass
from .job import integer, identifier


@dataclass(frozen=True)
class FinalizedAuthorization:
    reservation_id: str
    generation: int
    provider_id: str
    island_id: str
    quote_hash: str
    maximum_raw: int
    submit_until: int
    finalized_block_hash: str
    observed_at: int
    finalized: bool
    job_id: str
    unit_id: str
    job_spec_hash: str
    chain_submit_until: int
    finalized_head: int
    accepts_receipts: bool = True
    pending_payment: bool = False
    terminal: bool = False
    payment_rights_extinguished: bool = False
    settled_charge_raw: int = 0

    def __post_init__(self):
        for name in (
            "reservation_id",
            "provider_id",
            "island_id",
            "quote_hash",
            "finalized_block_hash",
            "job_id",
            "unit_id",
            "job_spec_hash",
        ):
            identifier(getattr(self, name), name)
        for name in (
            "generation",
            "maximum_raw",
            "submit_until",
            "observed_at",
            "chain_submit_until",
            "finalized_head",
            "settled_charge_raw",
        ):
            integer(getattr(self, name), name)
        for name in (
            "finalized",
            "accepts_receipts",
            "pending_payment",
            "terminal",
            "payment_rights_extinguished",
        ):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be boolean")

    def require_fresh(self, now, max_age):
        if (
            not self.finalized
            or self.observed_at > now
            or now - self.observed_at > max_age
        ):
            raise PermissionError("fresh finalized chain observation required")

    def require_executable(self, now, max_age):
        self.require_fresh(now, max_age)
        if (
            not self.finalized
            or not self.accepts_receipts
            or self.pending_payment
            or self.observed_at > now
            or now - self.observed_at > max_age
            or self.submit_until <= now
            or self.finalized_head > self.chain_submit_until
            or self.terminal
        ):
            raise PermissionError("fresh finalized chain authorization required")


@dataclass(frozen=True)
class VerificationObservation:
    job_id: str
    unit_id: str
    output_manifest_hash: str
    policy_id: str
    report_digest: str
    decision: str

    def __post_init__(self):
        from .job import digest

        for name in ("job_id", "unit_id", "policy_id"):
            identifier(getattr(self, name), name)
        digest(self.output_manifest_hash)
        digest(self.report_digest)
        if self.decision not in ("accepted", "rejected", "inconclusive"):
            raise ValueError("unknown verification outcome")
