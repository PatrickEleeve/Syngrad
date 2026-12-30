#!/usr/bin/env python3
"""End-to-end verifiable collaborative training demo: honest workers vs. cheater.

Demonstrates Syngrad's Proof-of-Training-Transcript (PoTT) deterministic step
re-execution on CPU with real PyTorch training — no GPU, Rust toolchain, Docker,
or live blockchain node required:

  1. Three honest workers and one cheating worker start each round from the
     exact same global model weights.
  2. Honest workers train with PyTorch (`LocalTrainer` + `PottSession` +
     `PrfIndexLoader`), commit to their PoTT transcript and quantized update
     Merkle root, and submit reveals.
  3. The cheating worker skips real forward/backward training, fabricates
     poisoned parameter steps with a valid PoTT v4 optimizer-state layout and
     authentic Merkle transcript (passing every structural check including
     trajectory continuity, Merkle paths, and ADR 0045 update binding), and
     submits the poisoned update.
  4. `TranscriptAuditor` + `TorchStepReexecutor` re-executes sampled steps:
     - Honest workers PASS (`score_bps=10000`, `max_deviation <= epsilon`),
       including Protocol 13's 3-step continuous rollout window when
       `audited_steps >= 5`.
     - The cheating worker FAILS (`reexecution_mismatch`), emits a verifiable
       `evidence_hash`, is excluded from aggregation, and is slashed in the
       local bond/reward ledger until its bond is depleted and it is evicted.
  5. Only verified honest dequantized committed updates are aggregated into
     the global model, driving evaluation loss down round over round.

Note: This is a single-machine local demonstration using `InMemoryChainClient`
and synthetic regression data — not a multi-host fleet calibration or
production reward payout.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
from pathlib import Path
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "fl"))

TASK_ID = 1
BATCH_SIZE = 4
UPDATE_BITS = 24
UPDATE_CLIP = 5.0
EPOCH_REWARD_POOL = 30.0
INITIAL_BOND = 100.0
SLASH_PENALTY = 25.0


def _ansi(code: str, text: str, *, use_color: bool) -> str:
    if not use_color:
        return text
    return f"\033[{code}m{text}\033[0m"


def _build_dataset(torch: Any, *, seed: int, size: int = 24):
    """Deterministic synthetic linear regression dataset: y = w*x + b."""
    gen = torch.Generator().manual_seed(seed)
    true_w = torch.tensor([[2.0, -1.5, 0.5]])
    true_b = torch.tensor([0.75])
    xs = torch.randn(size, 3, generator=gen)
    noise = 0.05 * torch.randn(size, 1, generator=gen)
    ys = xs @ true_w.T + true_b + noise

    class _RegressionDataset:
        def __init__(self) -> None:
            self._items = [
                {"input": xs[i], "target": ys[i]} for i in range(size)
            ]

        def __len__(self) -> int:
            return len(self._items)

        def __getitem__(self, index: int) -> dict[str, Any]:
            return self._items[index]

    return _RegressionDataset(), xs, ys


def _build_model(torch: Any):
    class DemoLinearModel(torch.nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.linear = torch.nn.Linear(3, 1)

        def forward(self, input, **kwargs):  # noqa: A002
            return self.linear(input)

    return DemoLinearModel()


def _eval_mse(torch: Any, state_dict: dict[str, Any], xs: Any, ys: Any) -> float:
    model = _build_model(torch)
    model.load_state_dict(state_dict)
    model.eval()
    with torch.no_grad():
        pred = model(xs)
        return float(torch.nn.functional.mse_loss(pred, ys).item())


def _make_auditor_factory(torch: Any, lr: float):
    def build():
        model = _build_model(torch)
        optimizer = torch.optim.SGD(model.parameters(), lr=lr, momentum=0.9)
        loss_fn = lambda output, batch: torch.nn.functional.mse_loss(  # noqa: E731
            output, batch["target"]
        )
        return model, optimizer, loss_fn

    return build


def _run_cheater_fabricated_steps(
    torch: Any,
    *,
    trainer: Any,
    recorder: Any,
    num_steps: int,
    poison_grad: float = 0.75,
) -> None:
    """Simulate a cheating worker that skips real training and fabricates steps.

    Instead of running forward/backward passes over the dataset, the cheater
    injects a deterministic fabricated gradient into SGD (producing poisoned
    parameters and a genuine PoTT v4 typed optimizer-state layout) and records
    every step through the same `TranscriptRecorder` pipeline as honest workers.

    Because every step is recorded cleanly before `finish_round` and before the
    audit beacon is revealed, all structural checks (trajectory continuity,
    Merkle inclusion paths, ADR 0049 optimizer successor commitments, and
    ADR 0045 update binding) pass — ONLY deterministic PoTT re-execution
    (`reexecution_mismatch`) catches the cheater.
    """
    from flchain_fl.pott import quantize_norm

    pott_v4 = (
        int(recorder.transcript.hyper_params.get("pott_version", 1)) >= 4
    )
    trainer.model.train()
    for step in range(num_steps):
        state_before = trainer.flatten_parameters(
            trainer.model, trainable_only=pott_v4
        )
        optimizer_before = trainer.flatten_optimizer_state(
            trainer.optimizer, typed=pott_v4
        )
        batch_indices = trainer.data_loader.indices_for_step(step)

        trainer.optimizer.zero_grad()
        for param in trainer.model.parameters():
            if param.requires_grad:
                param.grad = torch.full_like(param, poison_grad)
        step_grad_norm = trainer.compute_gradient_norm(trainer.model)
        trainer.optimizer.step()

        recorder.record_step(
            index=step,
            state_before=state_before,
            optimizer_before=optimizer_before,
            state_after=trainer.flatten_parameters(
                trainer.model, trainable_only=pott_v4
            ),
            grad_norm_quantized=quantize_norm(
                step_grad_norm,
                scale_log2=recorder.transcript.scale_log2,
            ),
            batch_indices=batch_indices,
        )


def _read_production_rewards_halted() -> tuple[bool, str]:
    """Read ADR 0088 rewardsHalted flag from production-genesis-patch.json."""
    patch_path = ROOT / "chain" / "specs" / "production-genesis-patch.json"
    if not patch_path.is_file():
        return True, "default-halted"
    payload = json.loads(patch_path.read_text(encoding="utf-8"))
    halted = bool(payload.get("computeGovernance", {}).get("rewardsHalted", True))
    return halted, str(patch_path.relative_to(ROOT)).replace("\\", "/")


class _FaultingReexecutor:
    """Simulated verifier infrastructure fault (e.g. OOM / runtime failure)."""

    def __init__(self, inner: Any) -> None:
        if hasattr(inner, "parameter_layout"):
            self.parameter_layout = inner.parameter_layout

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("simulated verifier runtime unavailable (OOM/env fault)")

    def recompute_with_optimizer(self, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("simulated verifier runtime unavailable (OOM/env fault)")

    def recompute_candidates_with_optimizer(self, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("simulated verifier runtime unavailable (OOM/env fault)")


def _tamper_reveal_state_after(reveal: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy of a genuine reveal with one committed state_after mutated."""
    tampered = copy.deepcopy(reveal)
    steps_list = tampered.get("steps")
    if isinstance(steps_list, list) and steps_list:
        first_step = steps_list[0]
        state_after = first_step.get("state_after")
        if isinstance(state_after, list) and state_after:
            state_after[0] = float(state_after[0]) + 0.5
            return tampered
    raise RuntimeError("expected non-empty reveal['steps'][0]['state_after']")


def run_demo(args: argparse.Namespace) -> dict[str, Any]:
    try:
        import torch
    except ImportError as exc:
        raise RuntimeError(
            "PyTorch is required for demo_verifiable_training.py. "
            "Install CPU PyTorch with:\n"
            "  pip install numpy==2.3.5\n"
            "  pip install torch==2.13.0 --index-url https://download.pytorch.org/whl/cpu"
        ) from exc

    from flchain_fl.chain_client import InMemoryChainClient
    from flchain_fl.data_loader import PrfIndexLoader
    from flchain_fl.gradient_quantizer import quantize_vector
    from flchain_fl.model_vector import flatten_state, unflatten
    from flchain_fl.pott import (
        DEFAULT_SCALE_LOG2,
        MAX_AUDIT_RECORDS_PER_ROUND,
        UPDATE_BINDING_COORDS,
        derive_audit_steps,
        derive_update_coordinates,
    )
    from flchain_fl.pott_session import PottConfig, PottSession
    from flchain_fl.sketch import coordinate_merkle_root
    from flchain_fl.step_reexec import TorchStepReexecutor
    from flchain_fl.trainer import LocalTrainer, TrainerConfig
    from flchain_fl.transcript_audit import (
        AuditVerdict,
        FINDING_LEAF_MISMATCH,
        FINDING_LEAF_PATH_INVALID,
        FINDING_NOT_REEXECUTABLE,
        FINDING_STEP_MISMATCH,
        TranscriptAuditor,
        default_epsilon,
    )

    if not math.isfinite(args.learning_rate) or args.learning_rate <= 0:
        raise ValueError("--learning-rate must be a finite positive number")
    if args.audited_steps * BATCH_SIZE > MAX_AUDIT_RECORDS_PER_ROUND:
        raise ValueError(
            f"--audited-steps * {BATCH_SIZE} ({args.audited_steps * BATCH_SIZE}) "
            f"exceeds MAX_AUDIT_RECORDS_PER_ROUND ({MAX_AUDIT_RECORDS_PER_ROUND})"
        )

    class _DemoChainClient(InMemoryChainClient):
        def __init__(self) -> None:
            super().__init__()
            self.transcript_metas: dict[
                tuple[int, str, int, int], dict[str, Any]
            ] = {}

        def get_commitment_transcript_meta(
            self, task_id: int, worker: str, epoch: int, shard_index: int
        ) -> dict[str, Any] | None:
            return self.transcript_metas.get(
                (int(task_id), str(worker), int(epoch), int(shard_index))
            )

    start_wall = time.monotonic()
    use_color = (not args.no_color) and (not args.json) and sys.stdout.isatty()
    lr = args.learning_rate

    torch.manual_seed(args.seed)
    global_model = _build_model(torch)
    global_state = {
        k: v.detach().clone() for k, v in global_model.state_dict().items()
    }

    _, eval_xs, eval_ys = _build_dataset(torch, seed=args.seed + 999, size=64)
    initial_loss = _eval_mse(torch, global_state, eval_xs, eval_ys)

    honest_names = [
        f"worker-{name}"
        for name in (["alice", "bob", "carol", "dave", "erin"][: args.honest_workers])
    ]
    while len(honest_names) < args.honest_workers:
        honest_names.append(f"worker-honest-{len(honest_names)}")

    cheater_names = [
        f"worker-{name}"
        for name in (["mallory", "sybil", "eve"][: args.cheating_workers])
    ]
    while len(cheater_names) < args.cheating_workers:
        cheater_names.append(f"worker-cheater-{len(cheater_names)}")

    all_workers = [(name, False) for name in honest_names] + [
        (name, True) for name in cheater_names
    ]

    ledger: dict[str, dict[str, Any]] = {
        name: {
            "role": "cheater" if is_cheater else "honest",
            "bond": INITIAL_BOND,
            "rewards": 0.0,
            "slashed": 0.0,
            "audits_passed": 0,
            "audits_failed": 0,
            "evicted": False,
        }
        for name, is_cheater in all_workers
    }

    if not args.json:
        print(_ansi("1;36", "=" * 76, use_color=use_color))
        print(
            _ansi(
                "1;36",
                " Syngrad — Verifiable Collaborative Training Demo (PoTT Audit)",
                use_color=use_color,
            )
        )
        print(_ansi("1;36", "=" * 76, use_color=use_color))
        print(
            f" Workers : {args.honest_workers} honest ({', '.join(honest_names)}) + "
            f"{args.cheating_workers} cheater ({', '.join(cheater_names)})"
        )
        print(
            f" Protocol: {args.rounds} rounds × {args.steps} SGD steps/round | "
            f"{args.audited_steps} PoTT audited steps/round | "
            f"ε = {default_epsilon(DEFAULT_SCALE_LOG2):.2e}"
        )
        print(f" Initial global eval MSE loss: {initial_loss:.4f}\n")

    rounds_report: list[dict[str, Any]] = []
    all_honest_passed = True
    all_cheaters_caught = True
    active_cheater_rounds = 0
    cheater_reexec_caught_count = 0
    last_honest_audit_sample: dict[str, Any] | None = None

    with tempfile.TemporaryDirectory(prefix="syngrad-demo-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        worker_datasets = {
            name: _build_dataset(torch, seed=args.seed + idx + 1, size=24)[0]
            for idx, (name, _) in enumerate(all_workers)
        }

        chain = _DemoChainClient()
        chain.create_task(TASK_ID, "0x" + "00" * 32)
        chain.tasks[TASK_ID].epoch = 0
        chain.update_binding_params = {
            TASK_ID: {"quantization_bits": UPDATE_BITS, "num_shards": 1}
        }
        worker_sessions: dict[str, Any] = {}
        for worker_id, _ in all_workers:
            worker_dir = tmp_root / worker_id
            worker_dir.mkdir(parents=True, exist_ok=True)
            session = PottSession(
                PottConfig(
                    task_id=TASK_ID,
                    shard_index=0,
                    worker_id=worker_id,
                    state_dir=str(worker_dir),
                    keep_rounds=max(8, args.rounds + 1),
                )
            )
            init_loader = PrfIndexLoader(
                worker_datasets[worker_id],
                seed=b"\x00" * 32,
                batch_size=BATCH_SIZE,
            )
            data_root_bytes, n_records = session.compute_data_root(init_loader)
            chain.commit_task_dataset(
                TASK_ID, data_root_bytes, n_records, worker_id=worker_id
            )
            worker_sessions[worker_id] = session

        base_reexecutor = TorchStepReexecutor(_make_auditor_factory(torch, lr))
        auditor = TranscriptAuditor(
            chain,
            reexecutor=base_reexecutor,
        )

        for epoch in range(1, args.rounds + 1):
            chain.tasks[TASK_ID].epoch = epoch
            round_beacon = hashlib.sha256(
                f"syngrad-demo-beacon-{args.seed}-{epoch}".encode()
            ).digest()
            audit_beacon = hashlib.sha256(
                f"syngrad-demo-audit-{args.seed}-{epoch}".encode()
            ).digest()

            verified_deltas: list[dict[str, Any]] = []
            round_workers_summary: list[dict[str, Any]] = []
            active_workers = 0
            evicted_workers = 0

            if not args.json:
                print(
                    _ansi(
                        "1;37",
                        f"── Round {epoch}/{args.rounds} " + "─" * 58,
                        use_color=use_color,
                    )
                )

            for worker_id, is_cheater in all_workers:
                if ledger[worker_id]["bond"] < SLASH_PENALTY:
                    ledger[worker_id]["evicted"] = True
                    evicted_workers += 1
                    entry_summary = {
                        "worker_id": worker_id,
                        "role": "cheater" if is_cheater else "honest",
                        "verdict": "evicted",
                        "evicted": True,
                        "passed": False,
                        "score_bps": 0,
                        "steps_reexecuted": 0,
                        "max_deviation": 0.0,
                        "findings": [],
                        "evidence_hash": None,
                    }
                    round_workers_summary.append(entry_summary)
                    if not args.json:
                        badge = _ansi(
                            "1;90", "EVICTED (bond depleted)", use_color=use_color
                        )
                        role_tag = (
                            _ansi("33", "[cheater]", use_color=use_color)
                            if is_cheater
                            else _ansi("36", "[honest ]", use_color=use_color)
                        )
                        print(f"  {worker_id:<15} {role_tag} {badge}")
                    continue

                active_workers += 1
                if is_cheater:
                    active_cheater_rounds += 1

                model = _build_model(torch)
                model.load_state_dict(
                    {k: v.detach().clone() for k, v in global_state.items()}
                )
                optimizer = torch.optim.SGD(model.parameters(), lr=lr, momentum=0.9)
                dataset = worker_datasets[worker_id]
                trainer = LocalTrainer(
                    model=model,
                    optimizer=optimizer,
                    data_loader=PrfIndexLoader(
                        dataset, seed=b"\x00" * 32, batch_size=BATCH_SIZE
                    ),
                    loss_fn=lambda output, batch: torch.nn.functional.mse_loss(
                        output, batch["target"]
                    ),
                    config=TrainerConfig(max_grad_norm=2.0),
                )

                session = worker_sessions[worker_id]
                recorder = session.begin_round(
                    trainer,
                    epoch=epoch,
                    beacon=round_beacon,
                    num_steps=args.steps,
                    dp_sigma=0.0,
                )
                before_flat, manifest = flatten_state(trainer.model.state_dict())
                if is_cheater:
                    _run_cheater_fabricated_steps(
                        torch,
                        trainer=trainer,
                        recorder=recorder,
                        num_steps=args.steps,
                    )
                else:
                    trainer.train_steps(args.steps)
                after_state = {
                    k: v.detach().clone()
                    for k, v in trainer.model.state_dict().items()
                }
                after_flat = flatten_state(after_state)[0]
                meta = session.finish_round(recorder)
                assert meta is not None

                delta_flat = [
                    a - b for a, b in zip(after_flat, before_flat, strict=True)
                ]
                norm = sum(d * d for d in delta_flat) ** 0.5
                clip_scale = (
                    1.0
                    if norm <= UPDATE_CLIP or norm == 0.0
                    else UPDATE_CLIP / norm
                )
                quantized = quantize_vector(
                    delta_flat, scale=1 << UPDATE_BITS, clip_norm=UPDATE_CLIP
                )
                salts = [
                    hashlib.sha256(
                        f"{worker_id}-{epoch}-{i}".encode()
                    ).digest()[:16]
                    for i in range(len(quantized))
                ]
                update_root = coordinate_merkle_root(quantized, salts)
                session.record_update(
                    epoch,
                    quantized_values=quantized,
                    salts=salts,
                    clip_scale=clip_scale,
                    num_shards=1,
                )

                committed_meta = {
                    "training_commitment": meta["training_commitment"],
                    "transcript_root": meta["transcript_root"],
                    "num_leaves": meta["num_leaves"],
                    "scale_log2": meta["scale_log2"],
                }
                chain.transcript_metas[(TASK_ID, worker_id, epoch, 0)] = committed_meta
                chain.tasks[TASK_ID].submissions.append(
                    {
                        "worker": worker_id,
                        "epoch": epoch,
                        "shard_index": 0,
                        "update_root": update_root,
                        "vector_meta": {"vector_len": len(quantized)},
                    }
                )
                chain.audit_beacons[(TASK_ID, worker_id, epoch, 0)] = (
                    audit_beacon,
                    meta["num_leaves"],
                )

                steps = derive_audit_steps(
                    audit_beacon, meta["num_leaves"], args.audited_steps
                )
                coordinates = derive_update_coordinates(
                    audit_beacon, len(quantized), UPDATE_BINDING_COORDS
                )
                reveal = session.build_audit_reveal(
                    epoch, steps, update_coordinates=coordinates
                )

                audit_result = auditor.audit(
                    worker=worker_id,
                    task_id=TASK_ID,
                    epoch=epoch,
                    shard_index=0,
                    steps=steps,
                    reveal=reveal,
                )

                finding_kinds = [f.kind for f in audit_result.findings]
                if audit_result.passed:
                    if not is_cheater:
                        last_honest_audit_sample = {
                            "worker_id": worker_id,
                            "epoch": epoch,
                            "steps": list(steps),
                            "reveal": reveal,
                        }
                    ledger[worker_id]["audits_passed"] += 1
                    dequantized_flat = [q / (1 << UPDATE_BITS) for q in quantized]
                    dequantized_nested = unflatten(dequantized_flat, manifest)
                    verified_deltas.append(
                        {
                            k: torch.tensor(
                                dequantized_nested[k],
                                dtype=global_state[k].dtype,
                                device=global_state[k].device,
                            )
                            for k in global_state
                        }
                    )
                    if is_cheater:
                        all_cheaters_caught = False
                else:
                    ledger[worker_id]["audits_failed"] += 1
                    slash_amt = min(ledger[worker_id]["bond"], SLASH_PENALTY)
                    ledger[worker_id]["bond"] -= slash_amt
                    ledger[worker_id]["slashed"] += slash_amt
                    if ledger[worker_id]["bond"] < SLASH_PENALTY:
                        ledger[worker_id]["evicted"] = True
                    if not is_cheater:
                        all_honest_passed = False
                    elif FINDING_STEP_MISMATCH in finding_kinds:
                        cheater_reexec_caught_count += 1

                entry_summary = {
                    "worker_id": worker_id,
                    "role": "cheater" if is_cheater else "honest",
                    "verdict": audit_result.verdict.value,
                    "evicted": False,
                    "passed": audit_result.passed,
                    "score_bps": audit_result.score_bps,
                    "steps_reexecuted": audit_result.steps_reexecuted,
                    "max_deviation": audit_result.max_deviation,
                    "findings": finding_kinds,
                    "evidence_hash": (
                        audit_result.evidence.hex()
                        if audit_result.evidence is not None
                        else None
                    ),
                }
                round_workers_summary.append(entry_summary)

                if not args.json:
                    badge = (
                        _ansi("1;32", "PASS", use_color=use_color)
                        if audit_result.passed
                        else _ansi("1;31", "FAIL (SLASHED)", use_color=use_color)
                    )
                    role_tag = (
                        _ansi("33", "[cheater]", use_color=use_color)
                        if is_cheater
                        else _ansi("36", "[honest ]", use_color=use_color)
                    )
                    detail = (
                        f"reexec={audit_result.steps_reexecuted}/{len(steps)} "
                        f"max_dev={audit_result.max_deviation:.2e}"
                    )
                    if not audit_result.passed:
                        unique_findings = list(dict.fromkeys(finding_kinds))
                        ev_hash = entry_summary["evidence_hash"]
                        ev_preview = f"{ev_hash[:12]}..." if ev_hash else "none"
                        detail += (
                            f" finding={','.join(unique_findings)} "
                            f"evidence={ev_preview}"
                        )
                    print(f"  {worker_id:<15} {role_tag} {badge:<20} {detail}")

            # Aggregate only verified honest dequantized updates into the global model
            if verified_deltas:
                for key in global_state:
                    avg_delta = sum(d[key] for d in verified_deltas) / len(
                        verified_deltas
                    )
                    global_state[key] = global_state[key] + avg_delta

                reward_each = EPOCH_REWARD_POOL / len(verified_deltas)
                for entry in round_workers_summary:
                    if entry["passed"]:
                        ledger[entry["worker_id"]]["rewards"] += reward_each

            round_loss = _eval_mse(torch, global_state, eval_xs, eval_ys)
            rounds_report.append(
                {
                    "epoch": epoch,
                    "accepted_workers": len(verified_deltas),
                    "rejected_workers": active_workers - len(verified_deltas),
                    "evicted_workers": evicted_workers,
                    "eval_mse_loss": round_loss,
                    "workers": round_workers_summary,
                }
            )
            if not args.json:
                print(
                    f"  → Aggregated {len(verified_deltas)}/{active_workers} "
                    f"active verified updates | Global eval MSE loss: "
                    f"{_ansi('1;32', f'{round_loss:.4f}', use_color=use_color)}\n"
                )

        # Scenario checks on the final honest transcript:
        # 1) Post-commit transcript tampering -> FAIL (transcript_leaf_mismatch)
        # 2) Verifier infrastructure fault -> INCONCLUSIVE (abstain, zero slash)
        assert last_honest_audit_sample is not None
        sample_worker = last_honest_audit_sample["worker_id"]
        sample_epoch = last_honest_audit_sample["epoch"]
        sample_steps = last_honest_audit_sample["steps"]
        sample_reveal = last_honest_audit_sample["reveal"]

        tampered_reveal = _tamper_reveal_state_after(sample_reveal)
        tampered_audit = auditor.audit(
            worker=sample_worker,
            task_id=TASK_ID,
            epoch=sample_epoch,
            shard_index=0,
            steps=sample_steps,
            reveal=tampered_reveal,
        )
        tampered_findings = [f.kind for f in tampered_audit.findings]
        tampered_caught = (
            tampered_audit.verdict == AuditVerdict.FAIL
            and bool(
                {FINDING_LEAF_MISMATCH, FINDING_LEAF_PATH_INVALID}
                & set(tampered_findings)
            )
        )

        faulty_auditor = TranscriptAuditor(
            chain,
            reexecutor=_FaultingReexecutor(base_reexecutor),
        )
        fault_audit = faulty_auditor.audit(
            worker=sample_worker,
            task_id=TASK_ID,
            epoch=sample_epoch,
            shard_index=0,
            steps=sample_steps,
            reveal=sample_reveal,
        )
        fault_findings = [f.kind for f in fault_audit.findings]
        fault_inconclusive = (
            fault_audit.verdict == AuditVerdict.INCONCLUSIVE
            and FINDING_NOT_REEXECUTABLE in fault_findings
        )

    real_rewards_halted, rewards_flag_source = _read_production_rewards_halted()
    final_loss = rounds_report[-1]["eval_mse_loss"]
    loss_reduction_pct = (
        (1.0 - final_loss / initial_loss) * 100.0 if initial_loss > 0 else 0.0
    )
    elapsed_s = time.monotonic() - start_wall
    success = (
        all_honest_passed
        and all_cheaters_caught
        and active_cheater_rounds > 0
        and cheater_reexec_caught_count == active_cheater_rounds
        and tampered_caught
        and fault_inconclusive
        and real_rewards_halted
        and final_loss < initial_loss
    )

    guarantees: dict[str, dict[str, Any]] = {
        "honest_training": {
            "status": "PASS" if all_honest_passed else "FAIL",
            "detail": "all honest rounds re-executed within tolerance",
        },
        "fabricated_training": {
            "status": "FAIL" if (all_cheaters_caught and cheater_reexec_caught_count == active_cheater_rounds) else "PASS",
            "findings": [FINDING_STEP_MISMATCH],
            "action": "excluded_and_slashed",
        },
        "tampered_transcript": {
            "status": tampered_audit.verdict.value.upper(),
            "findings": list(dict.fromkeys(tampered_findings)),
            "evidence_hash": (
                tampered_audit.evidence.hex()
                if tampered_audit.evidence is not None
                else None
            ),
            "action": "excluded_and_slashed" if tampered_caught else "unexpected",
        },
        "verifier_infra_fault": {
            "status": fault_audit.verdict.value.upper(),
            "findings": list(dict.fromkeys(fault_findings)),
            "slashed": 0.0,
            "action": "abstain_no_slash" if fault_inconclusive else "unexpected",
        },
        "real_onchain_rewards": {
            "status": "DISABLED" if real_rewards_halted else "ENABLED",
            "source": rewards_flag_source,
            "detail": "ADR 0088 kill-switch halted in public-testnet candidate; local ledger only",
        },
    }

    report: dict[str, Any] = {
        "summary": {
            "success": success,
            "rounds": args.rounds,
            "honest_workers": args.honest_workers,
            "cheating_workers": args.cheating_workers,
            "all_honest_passed": all_honest_passed,
            "all_cheaters_caught": all_cheaters_caught,
            "cheater_reexecution_catches": cheater_reexec_caught_count,
            "tampered_transcript_caught": tampered_caught,
            "verifier_fault_inconclusive": fault_inconclusive,
            "real_rewards_disabled": real_rewards_halted,
            "initial_eval_mse_loss": initial_loss,
            "final_eval_mse_loss": final_loss,
            "loss_reduction_pct": loss_reduction_pct,
            "elapsed_seconds": round(elapsed_s, 3),
        },
        "guarantees": guarantees,
        "ledger": ledger,
        "rounds": rounds_report,
    }

    if not args.json:
        print(_ansi("1;36", "=" * 76, use_color=use_color))
        print(_ansi("1;36", " Core Protocol Guarantees (5-Outcome Verification)", use_color=use_color))
        print(_ansi("1;36", "=" * 76, use_color=use_color))
        print(
            f"  Honest training       : {_ansi('1;32', guarantees['honest_training']['status'], use_color=use_color):<14} "
            f"(all honest rounds re-executed within ε)"
        )
        print(
            f"  Fabricated training   : {_ansi('1;31', guarantees['fabricated_training']['status'], use_color=use_color):<14} "
            f"(reexecution_mismatch → excluded & slashed)"
        )
        print(
            f"  Tampered transcript   : {_ansi('1;31', guarantees['tampered_transcript']['status'], use_color=use_color):<14} "
            f"({','.join(guarantees['tampered_transcript']['findings'])} → caught pre-replay)"
        )
        print(
            f"  Verifier infra fault  : {_ansi('1;33', guarantees['verifier_infra_fault']['status'], use_color=use_color):<14} "
            f"({','.join(guarantees['verifier_infra_fault']['findings'])} → abstain, zero slash)"
        )
        print(
            f"  Real on-chain rewards : {_ansi('1;35', guarantees['real_onchain_rewards']['status'], use_color=use_color):<14} "
            f"(ADR 0088 kill-switch in {rewards_flag_source})"
        )
        print(_ansi("1;36", "=" * 76, use_color=use_color))
        print(_ansi("1;36", " Settlement Summary (Local Simulation)", use_color=use_color))
        print(_ansi("1;36", "=" * 76, use_color=use_color))
        print(
            f"  {'Worker':<15} {'Role':<9} {'Passed':>6} {'Failed':>6} "
            f"{'Bond':>10} {'Slashed':>10} {'Rewards':>10}"
        )
        print("  " + "-" * 72)
        for worker_id, _ in all_workers:
            row = ledger[worker_id]
            print(
                f"  {worker_id:<15} {row['role']:<9} "
                f"{row['audits_passed']:>6} {row['audits_failed']:>6} "
                f"{row['bond']:>9.1f}  {row['slashed']:>9.1f}  {row['rewards']:>9.1f}"
            )
        print("  " + "-" * 72)
        print(
            f"  Global MSE loss: {initial_loss:.4f} → {final_loss:.4f} "
            f"({loss_reduction_pct:.2f}% reduction) in {elapsed_s:.2f}s"
        )
        status_text = (
            _ansi("1;32", "DEMO PASSED — 5/5 guarantees verified, honest model converged", use_color=use_color)
            if success
            else _ansi("1;31", "DEMO FAILED", use_color=use_color)
        )
        print(f"  Result: {status_text}")
        print(_ansi("1;36", "=" * 76, use_color=use_color))

    return report


def main(argv: list[str] | None = None) -> int:
    from flchain_fl.pott import MAX_AUDIT_RECORDS_PER_ROUND

    parser = argparse.ArgumentParser(
        description=(
            "Run a local end-to-end verifiable collaborative training demo "
            "(honest workers vs. cheating worker caught by PoTT step re-execution)."
        )
    )
    parser.add_argument("--rounds", type=int, default=5, help="Training rounds (default: 5)")
    parser.add_argument("--steps", type=int, default=8, help="SGD steps per round (default: 8)")
    parser.add_argument(
        "--audited-steps",
        type=int,
        default=5,
        help="Sampled PoTT steps re-executed per audit (default: 5)",
    )
    parser.add_argument(
        "--honest-workers",
        type=int,
        default=3,
        help="Number of honest workers (default: 3)",
    )
    parser.add_argument(
        "--cheating-workers",
        type=int,
        default=1,
        help="Number of cheating workers (default: 1)",
    )
    parser.add_argument("--learning-rate", type=float, default=0.05, help="SGD learning rate")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument("--json", action="store_true", help="Print JSON report only")
    parser.add_argument("--output", type=Path, help="Optional path to write JSON report")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")
    args = parser.parse_args(argv)

    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    if args.steps < 2:
        parser.error("--steps must be at least 2")
    if args.audited_steps < 1 or args.audited_steps > args.steps:
        parser.error("--audited-steps must be between 1 and --steps")
    if args.audited_steps * BATCH_SIZE > MAX_AUDIT_RECORDS_PER_ROUND:
        parser.error(
            f"--audited-steps * {BATCH_SIZE} ({args.audited_steps * BATCH_SIZE}) "
            f"exceeds MAX_AUDIT_RECORDS_PER_ROUND ({MAX_AUDIT_RECORDS_PER_ROUND})"
        )
    if not math.isfinite(args.learning_rate) or args.learning_rate <= 0:
        parser.error("--learning-rate must be a finite positive number")
    if args.honest_workers < 1:
        parser.error("--honest-workers must be at least 1")
    if args.cheating_workers < 1:
        parser.error("--cheating-workers must be at least 1")

    report = run_demo(args)
    payload = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    if args.json:
        print(payload)
    return 0 if report["summary"]["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
