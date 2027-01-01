"""Off-chain drivers that make the on-chain economics actually run.

Two daemons close the loop that the pallets expose but nothing previously
drove:

- :class:`AuditorDaemon` resolves ``PendingAudits``: for each selected
  commitment it checks consistency of the worker's revealed ``(seed, sigma)``
  with the DP attestation (see :mod:`flchain_fl.dp_audit`) and casts committee
  votes (``vote_audit``). This check does not prove that DP-SGD executed or that
  the public scalar came from training. Failed verdicts automatically mark the
  worker slashable on-chain (fl-pow -> rewards observer); no separate Root call.
- :class:`SettlementDriver` settles each fully-elapsed epoch
  (``settle_epoch_rewards_batch``, a permissionless signed crank), which
  pays rewards from the task-escrow-funded pool, updates reputation, and
  slashes audit failures; it then prunes the settled epoch's bounded
  buffers once the on-chain retention window elapses.

Contributions are derived on-chain from protocol-admitted commitments (fl-pow
-> rewards observer); the drivers no longer mirror them with Root extrinsics.
Audit verdicts use the sampled audit committee commit/reveal path; configure
the operator with the committee keys it controls.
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
    # Legacy protocol-6 scalar fields. They are worker claims and are not
    # passed into the verifier as independent re-execution evidence in spec 39.
    claimed_privatized_norm: float | None = None
    reexecuted_clipped_norm: float | None = None
    max_gradient_norm: float | None = None
    # P2b PoTT opening carried in the same selected-only envelope as the DP
    # material.  The file transport must preserve this field: dropping it
    # turns every otherwise honest transcript audit into a malformed reveal.
    transcript: dict[str, Any] | None = None


@dataclass
class AuditOutcome:
    worker: str
    task_id: int
    epoch: int
    shard_index: int
    passed: bool
    reason: str
    # MED-7: ``False`` when the outcome is NOT a vote — the reveal simply has
    # not arrived yet and the on-chain audit was left pending (a grace state),
    # as opposed to a resolved failure verdict.
    resolved: bool = True


PASS_SCORE_BPS = 10_000


def _as_dp_policy(policy: Any):
    # Normalize a revealed policy (dict or DpPolicy) for the audit check.
    if policy is None:
        return None
    from .dp import DpPolicy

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
        # Committee keys this operator votes with (P1 commit/reveal).
        self._committee_uris = list(committee_uris or [])

    def resolve_pending(
        self,
        task_id: int,
        reveals: dict[tuple[str, int, int, int], AuditReveal],
        *,
        fail_on_missing_reveal: bool = True,
    ) -> list[AuditOutcome]:
        """Resolve every pending audit for ``task_id``.

        ``reveals`` maps ``(worker, task_id, epoch, shard_index)`` to ONLY the
        secret derivation material. Commitment, quantized sigma and policy are
        always read from chain storage; a worker may not self-report them.

        MED-7: a missing reveal is only a FAILURE verdict when the caller has
        explicitly decided the reveal window elapsed (``fail_on_missing_reveal``).
        Otherwise (the ``wait_and_resolve`` grace path) the audit is left
        pending on-chain and reported with ``resolved=False`` — lateness alone
        must not cast a failure vote, because a reveal that simply has not
        arrived yet would wrongly mark the worker slashable.
        """
        outcomes: list[AuditOutcome] = []
        commitments = self._chain.list_commitments(task_id)
        for entry in self._chain.list_pending_audits(task_id):
            worker = str(entry["worker"])
            epoch = int(entry["epoch"])
            shard_index = int(entry["shard_index"])
            reveal = reveals.get((worker, task_id, epoch, shard_index))
            if reveal is None:
                if not fail_on_missing_reveal:
                    # Reveal not yet arrived: do NOT vote. Leave the on-chain
                    # audit pending for a later pass.
                    outcomes.append(
                        AuditOutcome(
                            worker=worker,
                            task_id=task_id,
                            epoch=epoch,
                            shard_index=shard_index,
                            passed=False,
                            reason="worker DP reveal not yet available (audit pending)",
                            resolved=False,
                        )
                    )
                    continue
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
                    passed, reason = (
                        False,
                        "matching verified on-chain commitment not found",
                    )
                else:
                    if (
                        "submitted_at" not in commitment
                        or commitment["submitted_at"] is None
                    ):
                        outcomes.append(
                            AuditOutcome(
                                worker=worker,
                                task_id=task_id,
                                epoch=epoch,
                                shard_index=shard_index,
                                passed=False,
                                reason="verified commitment is missing submitted_at (audit pending)",
                                resolved=False,
                            )
                        )
                        continue
                    try:
                        submitted_at = int(commitment["submitted_at"])
                        beacon_ok = bool(
                            self._chain.validate_dp_noise_beacon(
                                worker,
                                reveal.beacon_block,
                                bytes(reveal.chain_beacon),
                                submitted_at,
                            )
                        )
                    except Exception as exc:  # noqa: BLE001 - infra/RPC failure defers audit
                        outcomes.append(
                            AuditOutcome(
                                worker=worker,
                                task_id=task_id,
                                epoch=epoch,
                                shard_index=shard_index,
                                passed=False,
                                reason=f"DP beacon verifier unavailable ({exc})",
                                resolved=False,
                            )
                        )
                        continue
                    if not beacon_ok:
                        passed, reason = (
                            False,
                            "DP reveal uses a stale or non-canonical chain beacon",
                        )
                    else:
                        try:
                            vrf_ok = self._chain.verify_dp_vrf(
                                worker,
                                task_id=task_id,
                                epoch=epoch,
                                shard_index=shard_index,
                                chain_beacon=bytes(reveal.chain_beacon),
                                pre_output=bytes(reveal.dp_vrf_pre_output),
                                proof=bytes(reveal.dp_vrf_proof),
                                expected_output=bytes(reveal.local_entropy),
                            )
                        except (
                            AttributeError,
                            TypeError,
                            RuntimeError,
                            ImportError,
                            ConnectionError,
                            ValueError,
                            OSError,
                        ) as exc:
                            # Verifier implementation/deployment/RPC failure: leave
                            # the audit pending instead of voting fail/slash
                            # (Codex P1).
                            outcomes.append(
                                AuditOutcome(
                                    worker=worker,
                                    task_id=task_id,
                                    epoch=epoch,
                                    shard_index=shard_index,
                                    passed=False,
                                    reason=f"DP VRF verifier unavailable ({exc})",
                                    resolved=False,
                                )
                            )
                            continue
                        if not vrf_ok:
                            passed, reason = (
                                False,
                                "DP reveal has an invalid registered-key VRF proof",
                            )
                        else:
                            onchain_commitment = commitment.get(
                                "dp_noise_commitment", b""
                            )
                            if isinstance(onchain_commitment, str):
                                onchain_commitment = onchain_commitment.removeprefix(
                                    "0x"
                                )
                            else:
                                onchain_commitment = bytes(onchain_commitment)
                            result = audit_dp_attestation(
                                dp_noise_seed=reveal.dp_noise_seed,
                                dp_sigma=reveal.dp_sigma,
                                dp_noise_commitment=onchain_commitment,
                                dp_sigma_quantized=int(
                                    commitment["dp_sigma_quantized"]
                                ),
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
        reveal_provider: Callable[[str, int, int, int], AuditReveal | None]
        | None = None,
        timeout: float = 30.0,
        interval: float = 2.0,
    ) -> list[AuditOutcome]:
        """Poll for audits to materialize (entropy-delayed), then resolve.

        Audit selections resolve ``AuditEntropyDelayBlocks`` after submission,
        so right after a round the queue may still be empty. Polls until at
        least one audit appears or the timeout passes (a round may genuinely
        select none), then resolves everything present.

        MED-7: audits whose reveal has not arrived yet are NOT failed — they
        are left pending on-chain and excluded from the returned list (a
        ``resolved=False`` outcome would otherwise be counted as a failure by
        callers that only distinguish pass/fail). The production audit loop
        re-drives them on a later pass, where ``resolve_pending`` votes
        failure only once the reveal deadline has elapsed.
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
        outcomes = self.resolve_pending(task_id, selected, fail_on_missing_reveal=False)
        return [outcome for outcome in outcomes if outcome.resolved]


@dataclass
class SettlementSnapshot:
    epoch: int
    contributions_recorded: int
    complete: bool = True
    batches_submitted: int = 0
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

    def _count_epoch_recipients(self, epoch: int, task_id: int | None) -> int:
        """Distinct workers with a verified commitment this epoch.

        Mirrors the rewards pallet's ``EpochContributions`` entries (one per
        worker per epoch), used to bound the settle pagination loop. Unknown
        (no task) yields 0, which falls back to a single settle call."""
        if task_id is None:
            return 0
        try:
            commitments = self._chain.list_commitments(task_id)
        except Exception:  # noqa: BLE001 - best-effort bound for the loop
            return 0
        workers = {
            str(commitment.get("worker") or commitment.get("worker_id") or "")
            for commitment in commitments
            if int(commitment.get("epoch", -1)) == int(epoch)
        }
        return len(workers)

    #: Hard cap on settle batches so a stuck chain cannot loop forever.
    #: 1024 * default 32 recipients covers an epoch far larger than
    #: ``MaxActiveTasks`` (10_000) without being derived from one task's
    #: commitment list (Codex P1).
    _MAX_SETTLE_BATCHES = 1024

    def settle(
        self,
        epoch: int,
        *,
        task_id: int | None = None,
        max_recipients: int = 32,
        max_batches: int | None = None,
        workers: list[str] | None = None,
    ) -> SettlementSnapshot:
        """Settle ``epoch`` (rewards + reputation + slashes) and prune it.

        MED-6: ``settle_epoch_rewards_batch`` settles at most
        ``max_recipients`` workers per call (the pallet removes each settled
        worker's contribution and marks the epoch settled once every entry is
        drained). Drive the WHOLE epoch to completion with a pagination loop
        instead of settling a single 32-recipient slice. The pallet drains the
        global ``EpochContributions[epoch]`` map, so the loop must continue
        until ``SettledEpochs`` is set — not until this task's commitments
        are exhausted (Codex P1).
        """
        batch_size = max(1, int(max_recipients))
        batch_budget = max(
            1,
            int(self._MAX_SETTLE_BATCHES if max_batches is None else max_batches),
        )
        batches_submitted = 0
        settled = getattr(self._chain, "is_epoch_settled", None)
        if callable(settled):
            for _ in range(batch_budget):
                if settled(epoch):
                    break
                self._chain.settle_epoch_rewards_batch(
                    epoch=epoch, max_recipients=batch_size
                )
                batches_submitted += 1
            if not settled(epoch):
                # A blocked audit can leave every recipient deferred while the
                # pallet cursor rotates. Yield to the operator's next tick so
                # vote closing/retry work runs again instead of submitting up
                # to 1024 fee-paying, no-progress extrinsics synchronously.
                return SettlementSnapshot(
                    epoch=epoch,
                    contributions_recorded=0,
                    complete=False,
                    batches_submitted=batches_submitted,
                )
        else:
            # Test fakes without SettledEpochs: bound by this task's observed
            # recipients. Production SubstrateRPCClient always exposes
            # ``is_epoch_settled``.
            expected_recipients = self._count_epoch_recipients(epoch, task_id)
            iterations = max(1, (expected_recipients + batch_size - 1) // batch_size)
            for _ in range(iterations):
                self._chain.settle_epoch_rewards_batch(
                    epoch=epoch, max_recipients=batch_size
                )
                batches_submitted += 1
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
        snapshot = SettlementSnapshot(
            epoch=epoch,
            contributions_recorded=0,
            complete=True,
            batches_submitted=batches_submitted,
        )
        for worker in workers or []:
            snapshot.reward_balances[worker] = self._chain.get_reward_balance(worker)
            snapshot.reputations[worker] = self._chain.get_reputation(worker)
            snapshot.slash_counts[worker] = self._chain.get_slash_count(worker)
        return snapshot
