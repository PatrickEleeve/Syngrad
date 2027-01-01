#!/usr/bin/env python3
"""Per-validator verifier sidecar loop (M4).

Runs next to each validator with THAT validator's delegate key
(``CHAIN_SIGNER_URI``). Every pass it checks each configured task's current
aggregation round: if the round is ``Attesting`` it recomputes the
chain-checkable dimensions (aggregate sketch from the on-chain
``RoundOpenings`` of the frozen ``RoundParticipants``; advisory
participant-root comparison; transcript root is not checkable until the
Phase 6 DA layer) and submits a hash-bound ``attest_round`` vote. With
``ceil(2c/3)`` validators running this loop, rounds finalize (or get
challenged) without the ``finalize_unattested`` dev bridge — the
production-spec posture is ``aggregation.allow_unattested_finalize=false``.

P2b transcript audit (optional but load-bearing): set ``VERIFIER_POTT=1``
and ``VERIFIER_EVAL_MODEL`` and each pass ALSO plays this account's part in
the commit-reveal audit vote, re-executing a beacon-selected slice of the
audited worker's claimed trajectory (docs/FLPOW_SECURITY.md S1). When PoTT is
disabled or its chain policy is
unavailable/incompatible, the verifier abstains; it never converts that
infrastructure gap into a worker PASS or FAIL.

Spec 14 loss reporting (optional): set ``VERIFIER_EVAL_MODEL``
(``demo``/``demo-v2``/``mnist-cnn``; requires torch and the independent DA store
``VERIFIER_DA_URL``/``VERIFIER_DA_DIR``) and an approving pass also
evaluates the round's v2 DA checkpoint on the fixed validation set
(``VERIFIER_EVAL_SEED``/``VERIFIER_EVAL_SAMPLES``) and submits
``report_round_loss`` alongside the vote.

Deploy (docker compose profile ``verifier``, one per validator machine):

  CHAIN_RPC_URL=ws://node:9944 CHAIN_SIGNER_URI=<validator-suri> \
      TASK_ID=0 python scripts/verifier_loop.py

Reuses the operator-loop skeleton: reconnect on websocket death, idempotent
passes (duplicate votes are rejected deterministically on-chain and
tolerated here), exception-tolerant.
"""

from __future__ import annotations

import json
import os
import time
import traceback
from functools import lru_cache

from flchain_fl.chain_client import SubstrateRPCClient
from flchain_fl.verifier import RoundVerifier

RPC_URL = os.getenv("CHAIN_RPC_URL", "ws://node:9944")
TASK_IDS = [
    int(raw)
    for raw in os.getenv("VERIFIER_TASK_IDS", os.getenv("TASK_ID", "0")).split(",")
    if raw.strip()
]
INTERVAL = float(os.getenv("VERIFIER_INTERVAL_SECONDS", "15"))
# Per-shard rounds phase 3: one verifier instance per (task, shard).
SHARDS = [
    int(raw) for raw in os.getenv("VERIFIER_SHARDS", "0").split(",") if raw.strip()
]
POTT = os.getenv("VERIFIER_POTT", "").strip().lower() in {"1", "true", "yes", "on"}

_LOCAL_EPSILON_OVERRIDE_MODES = frozenset(
    {"dev", "development", "devnet", "local", "test"}
)


def _validate_local_epsilon_override(*, enabled: bool, deployment_mode: str) -> None:
    """Fail closed unless a local epsilon override is explicitly non-production."""
    mode = deployment_mode.strip().lower()
    if enabled and mode not in _LOCAL_EPSILON_OVERRIDE_MODES:
        allowed = ", ".join(sorted(_LOCAL_EPSILON_OVERRIDE_MODES))
        raise RuntimeError(
            "FLCHAIN_DEV_ALLOW_LOCAL_EPSILON requires an explicit development "
            f"deployment mode ({allowed}); got {mode or '<empty>'}"
        )


def _validated_audit_vote_state_path(
    *, state_path: str | None, deployment_mode: str
) -> str | None:
    """Require durable nonce state anywhere a production verifier can vote."""
    normalized = str(state_path or "").strip()
    if deployment_mode.strip().lower() == "production" and not normalized:
        raise RuntimeError(
            "production VERIFIER_POTT requires FLCHAIN_AUDIT_VOTE_STATE; "
            "an unrevealed on-chain commitment is slashable"
        )
    return normalized or None


def _build_verifier_audit_reveal_store(
    chain,
    *,
    deployment_mode: str,
    environ: dict[str, str] | None = None,
):
    """Build this verifier's read-only reveal repository.

    A missing or unreachable object is handled by ``AuditCommitteeVoter`` as
    an inconclusive abstention. Unsafe repository selection is a startup
    configuration error and therefore fails before this account can vote.
    """
    from flchain_fl.audit_object_store import (
        AuditRevealStoreRole,
        build_audit_reveal_store,
    )

    store_env = dict(os.environ if environ is None else environ)
    mode = deployment_mode.strip().lower()
    configured_mode = store_env.get("FLCHAIN_DEPLOYMENT_MODE", "").strip().lower()
    if configured_mode and configured_mode != mode:
        raise RuntimeError(
            "audit reveal deployment mode differs from FLCHAIN_DEPLOYMENT_MODE"
        )
    store_env["FLCHAIN_DEPLOYMENT_MODE"] = mode
    production = mode == "production"
    backend = store_env.get("FLCHAIN_AUDIT_REVEAL_STORE", "").strip().lower()
    directory = store_env.get("FLCHAIN_DP_AUDIT_REVEAL_DIR", "").strip()
    rehearsal = store_env.get("FLCHAIN_SINGLE_HOST_REHEARSAL", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }

    if not backend:
        if production:
            raise RuntimeError(
                "production verifiers require FLCHAIN_AUDIT_REVEAL_STORE=s3 or gcs; "
                "local storage requires both FLCHAIN_AUDIT_REVEAL_STORE=local "
                "and FLCHAIN_SINGLE_HOST_REHEARSAL=1"
            )
        if not directory:
            raise RuntimeError(
                "VERIFIER_POTT requires FLCHAIN_AUDIT_REVEAL_STORE or "
                "FLCHAIN_DP_AUDIT_REVEAL_DIR"
            )
        store_env["FLCHAIN_AUDIT_REVEAL_STORE"] = "local"
        backend = "local"

    if (
        production
        and backend not in {"s3", "gcs"}
        and not (backend == "local" and rehearsal)
    ):
        raise RuntimeError(
            "production verifiers require the remote s3 or gcs audit reveal store; "
            "FLCHAIN_AUDIT_REVEAL_STORE=local is allowed only with "
            "FLCHAIN_SINGLE_HOST_REHEARSAL=1"
        )

    genesis_reader = getattr(chain, "get_genesis_hash", None)
    if not callable(genesis_reader):
        raise RuntimeError(  # noqa: TRY004 - capability/configuration error
            "chain client cannot pin the audit reveal genesis hash"
        )
    try:
        genesis_hash = genesis_reader()
    except Exception as exc:
        raise RuntimeError("could not read the connected chain genesis hash") from exc

    return build_audit_reveal_store(
        store_env,
        role=AuditRevealStoreRole.READER,
        genesis_hash=genesis_hash,
        verifier=getattr(chain, "verify_audit_reveal_signature", None),
    )


@lru_cache(maxsize=32)
def _derive_local_runtime_fingerprint(
    model_name: str,
    batch_size: int,
    max_grad_norm: float,
    scale_log2: int,
    lora_base: str | None = None,
    lora_revision: str | None = None,
) -> bytes:
    """Fingerprint the verifier code and numerical runtime actually in use.

    The LoRA base is part of the cache key: its weights are bound into the
    fingerprint (``model_identity``), so a verifier restaged onto another
    base must not keep returning the old digest.
    """
    from flchain_fl.model_zoo import build_trainer
    from flchain_fl.runtime_profile import (
        build_runtime_profile,
        runtime_profile_fingerprint,
    )

    profile = build_runtime_profile(
        build_trainer(
            model_name,
            batch_size=batch_size,
            max_grad_norm=max_grad_norm,
            lora_base=lora_base,
            lora_revision=lora_revision,
        ),
        model_name=model_name,
        batch_size=batch_size,
        max_grad_norm=max_grad_norm,
        scale_log2=scale_log2,
    )
    return bytes.fromhex(runtime_profile_fingerprint(profile))


def _declared_scale_log2s() -> tuple[int, ...]:
    """Transcript scales this verifier declares (`VERIFIER_SCALE_LOG2S`).

    The runtime fingerprint covers the transcript's `scale_log2`, which each
    commitment chooses, so one replay setup has one fingerprint per scale.
    Default: the PoTT default scale only.
    """
    from flchain_fl.pott import DEFAULT_SCALE_LOG2

    raw = os.getenv("VERIFIER_SCALE_LOG2S", "").strip()
    if not raw:
        return (DEFAULT_SCALE_LOG2,)
    try:
        values = tuple(dict.fromkeys(int(part) for part in raw.split(",") if part.strip()))
    except ValueError as exc:
        raise RuntimeError("VERIFIER_SCALE_LOG2S must be comma-separated integers") from exc
    if not values:
        raise RuntimeError("VERIFIER_SCALE_LOG2S must name at least one scale")
    return values


def declare_verifier_runtime_fingerprints(
    chain,
    *,
    model_name: str,
    batch_size: int,
    max_grad_norm: float,
    scale_log2s: tuple[int, ...],
    lora_base: str | None = None,
    lora_revision: str | None = None,
) -> dict:
    """ADR 0050: declare the runtimes this verifier can replay, or refuse.

    Audit and challenge committees are drawn only from pooled verifiers whose
    declaration holds the audit policy's fingerprint. An account outside the
    pool (for example a bootstrap delegate) has nothing to declare. A pooled
    verifier that cannot declare raises, so the daemon refuses to start
    instead of sitting in the pool where it can never be drawn.
    """
    checker = getattr(chain, "is_pooled_verifier", None)
    if not callable(checker) or not checker(None):
        return {"event": "runtime_fingerprints_not_pooled_verifier"}
    try:
        fingerprints = [
            _derive_local_runtime_fingerprint(
                model_name,
                batch_size,
                max_grad_norm,
                scale_log2,
                lora_base,
                lora_revision,
            )
            for scale_log2 in scale_log2s
        ]
        chain.set_verifier_runtime_fingerprints(fingerprints)
    except Exception as exc:  # noqa: BLE001 - fatal at startup
        raise RuntimeError(
            f"runtime-fingerprint declaration failed: {str(exc)[:200]}; refusing "
            "to start a pooled verifier no committee can draw (ADR 0050)"
        ) from exc
    return {
        "event": "runtime_fingerprints_declared",
        "fingerprints": [value.hex() for value in fingerprints],
    }


def _build_global_model_provider(chain, trainer, *, deployment_mode):
    """ADR 0046: the float32 model an audited round had to start from.

    `init` is this verifier's own deterministic build (the same seeded model
    zoo the worker uses); the delta is the chain-anchored DA checkpoint read
    from the verifier's independent replica. Development without a DA store
    skips the start-state comparison; production refuses to run without it.
    """
    from flchain_fl.global_model import canonical_global_delta, global_start_state
    from flchain_fl.model_vector import flatten_trainable_state
    from flchain_fl.verifier import DAFetcher

    fetcher = DAFetcher.from_env()
    if fetcher is None:
        if deployment_mode == "production":
            raise RuntimeError(
                "production PoTT verifiers need VERIFIER_DA_URL or VERIFIER_DA_DIR "
                "to check that audited rounds started from the global model"
            )
        return None
    init, _manifest = flatten_trainable_state(trainer.model)
    cache: dict[tuple[int, int], list[float]] = {}

    def provider(*, task_id, epoch, shard_index):
        del shard_index  # the global model spans every shard window
        key = (int(task_id), int(epoch))
        if key not in cache:
            delta = canonical_global_delta(
                chain, fetcher, task_id=int(task_id), epoch=int(epoch), length=len(init)
            )
            if len(cache) >= 4:
                cache.pop(next(iter(cache)))
            cache[key] = global_start_state(init, delta)
        return cache[key]

    return provider


def _current_deployment_mode() -> str:
    from flchain_fl.config import normalize_deployment_mode

    return normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "production"))


def _reject_production_dev_keys(deployment_mode: str) -> None:
    if deployment_mode == "production" and os.getenv(
        "CHAIN_ALLOW_DEV_KEYS", "0"
    ).strip().lower() in {"1", "true", "yes", "on"}:
        raise RuntimeError(
            "CHAIN_ALLOW_DEV_KEYS=1 is forbidden in FLCHAIN_DEPLOYMENT_MODE=production"
        )


def _is_transport_error(exc: BaseException) -> bool:
    """True when *exc* indicates a broken WS/transport connection that needs reconnect."""
    if isinstance(exc, (OSError, ConnectionError, TimeoutError)):
        return True
    cls_name = type(exc).__name__.lower()
    mod_name = type(exc).__module__.lower()
    if "websocket" in mod_name or "websocket" in cls_name:
        return True
    message = str(exc).lower()
    return any(
        marker in message
        for marker in (
            "connection closed",
            "connection reset",
            "broken pipe",
            "socket is already closed",
            "eof",
        )
    )


def build_audit_voter(chain):
    """This account's commit-reveal audit voter, or `None` if PoTT is off.

    Built with a real `TranscriptAuditor` when the model family is
    configured. A verifier without one cannot substantiate either worker
    verdict, so this refuses to build instead of relying on reveal presence.
    """
    if not POTT:
        return None
    from flchain_fl.audit_committee import AuditCommitteeVoter, DpEnvelopeEvaluator
    from flchain_fl.pott import POTT_VERSION_CURRENT
    from flchain_fl.step_reexec import TorchStepReexecutor
    from flchain_fl.transcript_audit import TranscriptAuditor

    deployment_mode = _current_deployment_mode()
    _reject_production_dev_keys(deployment_mode)
    reveal_store = _build_verifier_audit_reveal_store(
        chain,
        deployment_mode=deployment_mode,
    )
    model_name = os.getenv("VERIFIER_EVAL_MODEL", "").strip()
    if not model_name:
        raise RuntimeError(
            "VERIFIER_POTT=1 needs VERIFIER_EVAL_MODEL: without the model "
            "family the auditor cannot re-execute a step, and a verifier that "
            "votes without re-executing is the pre-P2b behaviour"
        )

    verifier_batch_size = int(os.getenv("VERIFIER_EVAL_BATCH_SIZE", "8"))
    verifier_max_grad_norm = float(os.getenv("MAX_GRADIENT_NORM", "10.0"))
    lora_base = os.getenv("FLCHAIN_LORA_BASE", "").strip() or None
    lora_revision = os.getenv("FLCHAIN_LORA_REVISION", "").strip() or None

    def build_verifier_trainer():
        from flchain_fl.model_zoo import build_trainer

        return build_trainer(
            model_name,
            batch_size=verifier_batch_size,
            max_grad_norm=verifier_max_grad_norm,
            lora_base=lora_base,
            lora_revision=lora_revision,
        )

    profile_trainer = build_verifier_trainer()
    print(
        json.dumps(
            declare_verifier_runtime_fingerprints(
                chain,
                model_name=model_name,
                batch_size=verifier_batch_size,
                max_grad_norm=verifier_max_grad_norm,
                scale_log2s=_declared_scale_log2s(),
                lora_base=lora_base,
                lora_revision=lora_revision,
            )
        ),
        flush=True,
    )
    expected_static_hyper = {
        "batch_size": verifier_batch_size,
        "clip_norm": verifier_max_grad_norm,
        "optimizer": type(profile_trainer.optimizer).__name__,
        "dtype": str(next(profile_trainer.model.parameters()).dtype),
        "learning_rate": float(
            profile_trainer.optimizer.param_groups[0].get("lr", 0.0)
        ),
        # The chain fingerprint covers this verifier's PoTT source, so the
        # calibrated profile also fixes the transcript format: a v1
        # transcript cannot dodge v2's mandatory openings (ADR 0045).
        "pott_version": POTT_VERSION_CURRENT,
    }

    def factory():
        trainer = build_verifier_trainer()
        return trainer.model, trainer.optimizer, trainer.loss_fn

    if POTT_VERSION_CURRENT >= 4:
        # The fingerprint check below ties this verifier's model to the chain
        # policy, so its frozen base is the policy's: a worker committing any
        # other `frozen_root` FAILs on the execution profile instead of
        # forcing an abstention on every audited step (ADR 0052).
        from flchain_fl.trainer import LocalTrainer

        expected_static_hyper["frozen_root"] = LocalTrainer.frozen_parameters_root(
            profile_trainer.model
        ).hex()

    epsilon_raw = os.getenv("VERIFIER_POTT_EPSILON", "").strip()
    dev_epsilon_override = os.getenv(
        "FLCHAIN_DEV_ALLOW_LOCAL_EPSILON", ""
    ).strip().lower() in {"1", "true", "yes", "on"}
    _validate_local_epsilon_override(
        enabled=dev_epsilon_override,
        deployment_mode=deployment_mode,
    )
    audit_vote_state_path = _validated_audit_vote_state_path(
        state_path=os.getenv("FLCHAIN_AUDIT_VOTE_STATE"),
        deployment_mode=deployment_mode,
    )

    def epsilon_provider(*, worker, task_id, epoch, shard_index):
        """Prefer the chain audit-execution policy; never infer ε from env in
        production.

        FL-002: `VERIFIER_POTT_EPSILON` is a dev-only calibration override.
        Without the explicit dev flag it is ignored. A missing snapshot or
        runtime fingerprint raises ``AuditPolicyIncompatible`` and therefore
        becomes an INCONCLUSIVE abstention.
        """
        from flchain_fl.transcript_audit import (
            AuditPolicyIncompatible,
            AuditPolicyUnavailable,
        )

        chain_policy = getattr(chain, "audit_execution_policy", None)
        if not callable(chain_policy):
            raise AuditPolicyUnavailable("chain client has no audit-policy reader")
        try:
            policy = chain_policy(task_id, worker, epoch, shard_index)
        except Exception as exc:  # noqa: BLE001 - converted to abstention
            raise AuditPolicyUnavailable(str(exc)[:120]) from exc
        if not policy:
            raise AuditPolicyUnavailable("no chain audit-policy snapshot")

        chain_fingerprint = bytes(policy.get("model_runtime_fingerprint") or b"")
        transcript_meta_reader = getattr(chain, "get_commitment_transcript_meta", None)
        if not callable(transcript_meta_reader):
            raise AuditPolicyIncompatible(
                "chain client cannot read the committed transcript profile"
            )
        try:
            transcript_meta = transcript_meta_reader(
                task_id, worker, epoch, shard_index
            )
            training_steps = int((transcript_meta or {})["num_leaves"])
            if training_steps <= 0:
                raise ValueError("committed transcript length must be positive")
            scale_log2 = int((transcript_meta or {})["scale_log2"])
            local_fingerprint = _derive_local_runtime_fingerprint(
                model_name,
                verifier_batch_size,
                verifier_max_grad_norm,
                scale_log2,
                lora_base,
                lora_revision,
            )
        except Exception as exc:  # noqa: BLE001 - abstain, never worker FAIL
            raise AuditPolicyIncompatible(
                f"cannot derive local verifier runtime profile: {str(exc)[:120]}"
            ) from exc
        if len(chain_fingerprint) != 32:
            raise AuditPolicyIncompatible(
                "chain model runtime fingerprint is malformed"
            )
        if chain_fingerprint != local_fingerprint:
            raise AuditPolicyIncompatible(
                "locally derived verifier runtime fingerprint does not match "
                "the chain policy"
            )

        resolved = dict(policy)
        resolved["expected_hyper_params"] = {
            **expected_static_hyper,
            "num_steps": training_steps,
            "scale_log2": scale_log2,
        }
        # Derived from a runtime whose fingerprint equals the chain policy's,
        # so a worker whose revealed profile differs left the chain-pinned
        # profile: the auditor may FAIL it instead of abstaining (ADR 0044).
        resolved["expected_hyper_params_chain_bound"] = True
        if epsilon_raw and dev_epsilon_override:
            resolved["epsilon"] = float(epsilon_raw)
        return resolved

    auditor = TranscriptAuditor(
        chain,
        reexecutor=TorchStepReexecutor(factory),
        epsilon=epsilon_provider,
        global_model=_build_global_model_provider(
            chain,
            profile_trainer,
            deployment_mode=deployment_mode,
        ),
    )
    return AuditCommitteeVoter(
        chain,
        account_pubkey=chain.account_pubkey(None),
        reveal_store=reveal_store,
        # The envelope's DP seed/sigma, delayed beacon and registered-key VRF
        # are independent of PoTT step replay. The voter conjoins both
        # tri-state outcomes: only DP PASS + PoTT PASS can become a PASS vote.
        evaluator=DpEnvelopeEvaluator(chain),
        auditor=auditor,
        state_path=audit_vote_state_path,
        require_persistent_state=(deployment_mode == "production"),
        grace_blocks=int(os.getenv("VERIFIER_AUDIT_GRACE_BLOCKS", "20")),
    )


def build_chain() -> SubstrateRPCClient:
    deployment_mode = _current_deployment_mode()
    _reject_production_dev_keys(deployment_mode)
    signer_uri = os.getenv("CHAIN_SIGNER_URI")
    if not signer_uri:
        raise SystemExit(
            "CHAIN_SIGNER_URI is required (this validator's delegate key); "
            "set it before starting the verifier loop"
        )
    return SubstrateRPCClient(
        RPC_URL,
        signer_uri=signer_uri,
        auto_seal=False,
    )


def _build_chain_with_retry() -> SubstrateRPCClient:
    while True:
        try:
            return build_chain()
        except OSError as exc:
            # Startup dependency (node not up yet) — keep retrying instead of
            # dying on first boot. Config errors (SystemExit for a missing
            # CHAIN_SIGNER_URI, RuntimeError for a rejected dev key) are not
            # caught here and fail fast.
            print(
                f"verifier startup dependency unavailable: {exc}; "
                f"retrying in {INTERVAL}s",
                flush=True,
            )
            time.sleep(INTERVAL)


def _audit_tasks_for_pass(
    verifiers: dict[tuple[int, int], RoundVerifier],
) -> tuple[int, ...]:
    """Unique task order for one sidecar pass, independent of shard count."""
    return tuple(dict.fromkeys(task_id for task_id, _shard in verifiers))


def main() -> None:
    chain = _build_chain_with_retry()
    verifiers = {
        (task_id, shard): RoundVerifier(chain, task_id, shard_index=shard)
        for task_id in TASK_IDS
        for shard in SHARDS
    }
    audit_voter = build_audit_voter(chain)

    print(
        f"verifier loop: rpc={RPC_URL} tasks={TASK_IDS} interval={INTERVAL}s",
        flush=True,
    )
    while True:
        try:
            for (task_id, _shard), verifier in verifiers.items():
                try:
                    verdict = verifier.run_once()
                    if verdict is not None:
                        print(verdict.to_json(), flush=True)
                except Exception as exc:
                    # Deterministic "nothing to do"/"already voted" outcomes
                    # are expected; transport errors propagate to reconnect.
                    message = str(exc)
                    if any(
                        marker in message
                        for marker in (
                            "DuplicateAttestation",
                            "PhaseMismatch",
                            "NotCommitteeMember",
                            "ProposalHashMismatch",
                        )
                    ):
                        continue
                    if _is_transport_error(exc):
                        raise
                    traceback.print_exc()
            # Audit voting is task-scoped, not shard-scoped. Running it inside
            # the loop above let a multi-shard verifier commit for the first
            # shard and reveal during the second shard in the SAME outer pass.
            # Drive it exactly once per unique task after all round checks.
            if audit_voter is not None:
                for task_id in _audit_tasks_for_pass(verifiers):
                    try:
                        for event in audit_voter.run_once(task_id):
                            print(json.dumps(event), flush=True)
                    except Exception as exc:
                        message = str(exc)
                        if any(
                            marker in message
                            for marker in (
                                "AuditVoteClosed",
                                "AuditNotFound",
                                "NotCommitteeMember",
                            )
                        ):
                            continue
                        if _is_transport_error(exc):
                            raise
                        traceback.print_exc()
        except Exception:
            traceback.print_exc()
            # A node restart leaves the websocket permanently broken;
            # rebuild the client (and the verifiers holding it).
            try:
                chain = build_chain()
                verifiers = {
                    (task_id, shard): RoundVerifier(chain, task_id, shard_index=shard)
                    for task_id in TASK_IDS
                    for shard in SHARDS
                }
                # Rebuild the voter too: it holds the dead client, and its
                # PERSISTED pending commitments are replayed from disk, so an
                # owed reveal survives the reconnect (an unrevealed
                # commitment is slashed on-chain).
                audit_voter = build_audit_voter(chain)
                print("rpc client reconnected", flush=True)
            except Exception:
                traceback.print_exc()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
