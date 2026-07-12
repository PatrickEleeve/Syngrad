"""Off-chain drivers that make the on-chain economics actually run.

Two daemons close the loop that the pallets expose but nothing previously
drove:

- :class:`AuditorDaemon` resolves ``PendingAudits``: for each selected
  commitment it re-executes the DP attestation from the worker's *revealed*
  ``(seed, sigma)`` (see :mod:`flchain_fl.dp_audit`) and casts committee
  votes (``vote_audit``). Failed verdicts automatically mark the worker
  slashable on-chain (fl-pow -> rewards observer); no separate Root call.
- :class:`SettlementDriver` settles each fully-elapsed epoch
  (``settle_epoch_rewards_batch``, a permissionless signed crank), which
  pays rewards from the task-escrow-funded pool, updates reputation, and
  slashes audit failures; it then prunes the settled epoch's bounded
  buffers once the on-chain retention window elapses.

Contributions are derived on-chain from verified commitments (fl-pow ->
rewards observer); the drivers no longer mirror them with Root extrinsics.
Audit verdicts require a ceil(2c/3) threshold of the DPoS delegate
committee — configure the operator with the committee keys it controls.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .dp_audit import audit_dp_attestation


@dataclass(frozen=True)
class AuditReveal:
    """What a worker reveals to the auditor for one selected commitment."""

    dp_noise_seed: bytes
    dp_sigma: float
    local_entropy: bytes
    chain_beacon: bytes
    beacon_block: int
    dp_vrf_pre_output: bytes
    dp_vrf_proof: bytes
    claimed_privatized_norm: float | None = None
    reexecuted_clipped_norm: float | None = None
    max_gradient_norm: float | None = None


@dataclass
class AuditOutcome:
    worker: str
    task_id: int
    epoch: int
    shard_index: int
    passed: bool
    reason: str


PASS_SCORE_BPS = 10_000


def _as_dp_policy(policy: Any):
    # Normalize a revealed policy (dict or DpPolicy) for the audit check.
    if policy is None:
        return None
    from .vss_prover import DpPolicy

    if isinstance(policy, DpPolicy):
        return policy
    if isinstance(policy, dict) and "Some" in policy:
        policy = policy["Some"]
    return DpPolicy(
        sample_rate_milli=int(policy["sample_rate_milli"]),
        clip_norm_quantized=int(policy["clip_norm_quantized"]),
        accountant_id=int(policy["accountant_id"]),
    )


class AuditorDaemon:
    """Resolves pending on-chain audits from worker-revealed DP material."""

    def __init__(
        self,
        chain_client: Any,
        *,
        min_dp_sigma_quantized: int = 0,
        committee_uris: list[str] | None = None,
    ) -> None:
        self._chain = chain_client
        self._min_dp_sigma_quantized = int(min_dp_sigma_quantized)
        # Committee keys this operator votes with (audit verdicts need a
        # ceil(2c/3) threshold of the DPoS delegate set).
        self._committee_uris = list(committee_uris or [])

    def resolve_pending(
        self,
        task_id: int,
        reveals: dict[tuple[str, int, int, int], AuditReveal],
    ) -> list[AuditOutcome]:
        """Resolve every pending audit for ``task_id``.

        ``reveals`` maps ``(worker, task_id, epoch, shard_index)`` to ONLY the
        secret derivation material. Commitment, quantized sigma and policy are
        always read from chain storage; a worker may not self-report them.
        """
        outcomes: list[AuditOutcome] = []
        commitments = self._chain.list_commitments(task_id)
        for entry in self._chain.list_pending_audits(task_id):
            worker = str(entry["worker"])
            epoch = int(entry["epoch"])
            shard_index = int(entry["shard_index"])
            reveal = reveals.get((worker, task_id, epoch, shard_index))
            if reveal is None:
                passed, reason = False, "worker did not reveal DP audit material"
            else:
                commitment = next(
                    (
                        item
                        for item in commitments
                        if str(item.get("worker", item.get("worker_id", ""))) == worker
                        and int(item.get("epoch", -1)) == epoch
                        and int(item.get("shard_index", -1)) == shard_index
                    ),
                    None,
                )
                if commitment is None:
                    passed, reason = False, "matching verified on-chain commitment not found"
                elif not self._chain.validate_dp_noise_beacon(
                    worker,
                    reveal.beacon_block,
                    bytes(reveal.chain_beacon),
                    int(commitment.get("submitted_at", reveal.beacon_block)),
                ):
                    passed, reason = False, "DP reveal uses a stale or non-canonical chain beacon"
                elif not self._chain.verify_dp_vrf(
                    worker,
                    task_id=task_id,
                    epoch=epoch,
                    shard_index=shard_index,
                    chain_beacon=bytes(reveal.chain_beacon),
                    pre_output=bytes(reveal.dp_vrf_pre_output),
                    proof=bytes(reveal.dp_vrf_proof),
                    expected_output=bytes(reveal.local_entropy),
                ):
                    passed, reason = False, "DP reveal has an invalid registered-key VRF proof"
                else:
                    onchain_commitment = commitment.get("dp_noise_commitment", b"")
                    if isinstance(onchain_commitment, str):
                        onchain_commitment = onchain_commitment.removeprefix("0x")
                    else:
                        onchain_commitment = bytes(onchain_commitment)
                    result = audit_dp_attestation(
                        dp_noise_seed=reveal.dp_noise_seed,
                        dp_sigma=reveal.dp_sigma,
                        dp_noise_commitment=onchain_commitment,
                        dp_sigma_quantized=int(commitment["dp_sigma_quantized"]),
                        min_dp_sigma_quantized=self._min_dp_sigma_quantized,
                        dp_policy=_as_dp_policy(commitment.get("dp_policy")),
                        local_entropy=reveal.local_entropy,
                        chain_beacon=reveal.chain_beacon,
                        task_id=task_id,
                        epoch=epoch,
                        shard_index=shard_index,
                    )
                    passed, reason = result.passed, result.reason

            self._chain.resolve_audit(
                task_id=task_id,
                worker=worker,
                epoch=epoch,
                shard_index=shard_index,
                passed=passed,
                audit_score_bps=PASS_SCORE_BPS if passed else 0,
                committee_uris=self._committee_uris or None,
            )
            # A failed committee verdict marks the worker slashable on-chain
            # automatically (fl-pow -> rewards observer).
            outcomes.append(
                AuditOutcome(
                    worker=worker,
                    task_id=task_id,
                    epoch=epoch,
                    shard_index=shard_index,
                    passed=passed,
                    reason=reason,
                )
            )
        return outcomes

    def wait_and_resolve(
        self,
        task_id: int,
        reveals: dict[tuple[str, int, int, int], AuditReveal] | None = None,
        *,
        reveal_provider: Callable[[str, int, int, int], AuditReveal | None] | None = None,
        timeout: float = 30.0,
        interval: float = 2.0,
    ) -> list[AuditOutcome]:
        """Poll for audits to materialize (entropy-delayed), then resolve.

        Audit selections resolve ``AuditEntropyDelayBlocks`` after submission,
        so right after a round the queue may still be empty. Polls until at
        least one audit appears or the timeout passes (a round may genuinely
        select none), then resolves everything present.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._chain.list_pending_audits(task_id):
                break
            time.sleep(interval)
        selected = dict(reveals or {})
        if reveal_provider is not None:
            for entry in self._chain.list_pending_audits(task_id):
                key = (
                    str(entry["worker"]),
                    int(task_id),
                    int(entry["epoch"]),
                    int(entry["shard_index"]),
                )
                reveal = reveal_provider(*key)
                if reveal is not None:
                    selected[key] = reveal
        return self.resolve_pending(task_id, selected)


@dataclass
class SettlementSnapshot:
    epoch: int
    contributions_recorded: int
    reward_balances: dict[str, int] = field(default_factory=dict)
    reputations: dict[str, int] = field(default_factory=dict)
    slash_counts: dict[str, int] = field(default_factory=dict)


class SettlementDriver:
    """Records contributions and settles epochs on the rewards pallet."""

    def __init__(self, chain_client: Any, *, quality_score: int = 10_000) -> None:
        self._chain = chain_client
        self._quality_score = int(quality_score)

    def record_contributions(self, task_id: int, epoch: int) -> int:
        """Count the epoch's verified commitments (for logging).

        Contributions are recorded on-chain automatically when fl-pow
        verifies a commitment (FlPowObserver wiring into the rewards
        pallet); there is no Root mirror call any more. This helper only
        counts them so operator logs stay informative."""
        return sum(
            1
            for commitment in self._chain.list_commitments(task_id)
            if int(commitment.get("epoch", -1)) == int(epoch)
        )

    def settle(
        self,
        epoch: int,
        *,
        task_id: int | None = None,
        max_recipients: int = 32,
        workers: list[str] | None = None,
    ) -> SettlementSnapshot:
        """Settle ``epoch`` (rewards + reputation + slashes) and prune it."""
        self._chain.settle_epoch_rewards_batch(epoch=epoch, max_recipients=max_recipients)
        if task_id is not None:
            # The settled epoch's slots can be reclaimed; keep the current one.
            # Pruning is retention-gated on-chain (RetentionNotElapsed while
            # the epoch is still inside the window) — tolerate that and let a
            # later pass reclaim it.
            for prune in (
                self._chain.prune_verified_commitments,
                # AuditResults is append-only on-chain; without this prune the
                # buffer eventually fills and audit resolution deadlocks.
                self._chain.prune_audit_results,
            ):
                try:
                    prune(task_id, before_epoch=epoch + 1)
                except Exception as exc:  # noqa: BLE001 - retention window
                    if "RetentionNotElapsed" not in str(exc):
                        raise
        snapshot = SettlementSnapshot(epoch=epoch, contributions_recorded=0)
        for worker in workers or []:
            snapshot.reward_balances[worker] = self._chain.get_reward_balance(worker)
            snapshot.reputations[worker] = self._chain.get_reputation(worker)
            snapshot.slash_counts[worker] = self._chain.get_slash_count(worker)
        return snapshot
