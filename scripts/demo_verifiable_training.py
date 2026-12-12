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
  3. The cheating worker fabricates a training step (`state_after`), rebuilds
     its own forged Merkle transcript tree (defeating naive structural checks),
     and submits a poisoned update.
  4. `TranscriptAuditor` + `TorchStepReexecutor` re-executes sampled steps:
     - Honest workers PASS (`score_bps=10000`, `max_deviation <= epsilon`).
     - The cheating worker FAILS (`reexecution_mismatch`), emits a verifiable
       `evidence_hash`, is excluded from aggregation, and is slashed in the
       local bond/reward ledger.
  5. Only verified honest updates are aggregated into the global model, driving
     evaluation loss down round over round.

Note: This is a single-machine local demonstration using `InMemoryChainClient`
and synthetic regression data — not a multi-host fleet calibration or
production reward payout.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "fl"))

TASK_ID = 1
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


def _forge_cheater_reveal(
    *,
    reveal: dict[str, Any],
    session: Any,
    epoch: int,
    perturbation: float = 0.35,
) -> tuple[dict[str, Any], bytes]:
    """Simulate a cheating worker fabricating a training step + Merkle tree.

    The cheater mutates `state_after` on an audited step and rebuilds its own
    transcript Merkle tree so that structural Merkle inclusion checks pass —
    only deterministic PoTT step re-execution catches it.
    """
    from flchain_fl.pott import (
        merkle_path,
        merkle_root,
        optimizer_state_hash,
        state_hash,
        transcript_leaf,
    )

    forged = copy.deepcopy(reveal)
    victim = forged["steps"][-1]
    victim["state_after"] = [value + perturbation for value in victim["state_after"]]

    transcript = session._store.get(TASK_ID, epoch, 0)
    leaves = list(transcript.leaves)
    version = int(forged["hyper_params"]["pott_version"])
    scale_log2 = int(forged["scale_log2"])

    new_before_hash = state_hash(
        victim["state_before"], scale_log2=scale_log2, version=version
    )
    new_opt_hash = optimizer_state_hash(
        victim["optimizer_before"], scale_log2=scale_log2, version=version
    )
    new_after_hash = state_hash(
        victim["state_after"], scale_log2=scale_log2, version=version
    )

    leaves[victim["index"]] = transcript_leaf(
        victim["index"],
        new_before_hash,
        new_opt_hash,
        new_after_hash,
        victim["grad_norm_quantized"],
    )
    forged_root = merkle_root(leaves)
    forged["transcript_root"] = forged_root.hex()

    if "trajectory" in forged and victim["index"] < len(forged["trajectory"]):
        forged["trajectory"][victim["index"]]["state_after_hash"] = new_after_hash.hex()

    for entry in forged["steps"]:
        entry["leaf_path"] = [
            node.hex() for node in merkle_path(leaves, entry["index"])
        ]

    return forged, forged_root


def run_demo(args: argparse.Namespace) -> dict[str, Any]:
    try:
        import torch
    except ImportError as exc:
        raise RuntimeError(
            "PyTorch is required for demo_verifiable_training.py. "
            "Install CPU PyTorch with:\n"
            "  pip install torch --index-url https://download.pytorch.org/whl/cpu"
        ) from exc

    from flchain_fl.chain_client import InMemoryChainClient
    from flchain_fl.data_loader import PrfIndexLoader
    from flchain_fl.gradient_quantizer import quantize_vector
    from flchain_fl.model_vector import flatten_state
    from flchain_fl.pott import (
        DEFAULT_SCALE_LOG2,
        UPDATE_BINDING_COORDS,
        derive_audit_steps,
        derive_update_coordinates,
    )
    from flchain_fl.pott_session import PottConfig, PottSession
    from flchain_fl.sketch import coordinate_merkle_root
    from flchain_fl.step_reexec import TorchStepReexecutor
    from flchain_fl.trainer import LocalTrainer, TrainerConfig
    from flchain_fl.transcript_audit import (
        FINDING_STEP_MISMATCH,
        TranscriptAuditor,
        default_epsilon,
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
    cheater_reexec_caught_count = 0

    with tempfile.TemporaryDirectory(prefix="syngrad-demo-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        worker_datasets = {
            name: _build_dataset(torch, seed=args.seed + idx + 1, size=24)[0]
            for idx, (name, _) in enumerate(all_workers)
        }

        for epoch in range(1, args.rounds + 1):
            round_beacon = hashlib.sha256(
                f"syngrad-demo-beacon-{args.seed}-{epoch}".encode()
            ).digest()
            audit_beacon = hashlib.sha256(
                f"syngrad-demo-audit-{args.seed}-{epoch}".encode()
            ).digest()

            verified_deltas: list[dict[str, Any]] = []
            round_workers_summary: list[dict[str, Any]] = []

            if not args.json:
                print(
                    _ansi(
                        "1;37",
                        f"── Round {epoch}/{args.rounds} " + "─" * 58,
                        use_color=use_color,
                    )
                )

            for worker_id, is_cheater in all_workers:
                worker_dir = tmp_root / worker_id / f"epoch-{epoch}"
                worker_dir.mkdir(parents=True, exist_ok=True)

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
                        dataset, seed=b"\x00" * 32, batch_size=4
                    ),
                    loss_fn=lambda output, batch: torch.nn.functional.mse_loss(
                        output, batch["target"]
                    ),
                    config=TrainerConfig(max_grad_norm=2.0),
                )

                chain = InMemoryChainClient()
                chain.create_task(TASK_ID, "0x" + "00" * 32)
                session = PottSession(
                    PottConfig(
                        task_id=TASK_ID,
                        shard_index=0,
                        worker_id=worker_id,
                        state_dir=str(worker_dir),
                    )
                )
                session.ensure_dataset_committed(chain, trainer.data_loader)

                recorder = session.begin_round(
                    trainer,
                    epoch=epoch,
                    beacon=round_beacon,
                    num_steps=args.steps,
                    dp_sigma=0.0,
                )
                before_flat = flatten_state(trainer.model.state_dict())[0]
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

                data_root_bytes = session.compute_data_root(trainer.data_loader)[0]
                chain.tasks[TASK_ID].epoch = epoch
                chain.commit_task_dataset(TASK_ID, data_root_bytes, len(dataset))
                chain.tasks[TASK_ID].epoch = epoch - 1
                chain.dataset_commitments[(TASK_ID, "")]["effective_from_epoch"] = 0

                steps = derive_audit_steps(
                    audit_beacon, meta["num_leaves"], args.audited_steps
                )
                coordinates = derive_update_coordinates(
                    audit_beacon, len(quantized), UPDATE_BINDING_COORDS
                )
                reveal = session.build_audit_reveal(
                    epoch, steps, update_coordinates=coordinates
                )

                committed_meta = {
                    "training_commitment": meta["training_commitment"],
                    "transcript_root": meta["transcript_root"],
                    "num_leaves": meta["num_leaves"],
                    "scale_log2": meta["scale_log2"],
                }

                if is_cheater:
                    reveal, forged_root = _forge_cheater_reveal(
                        reveal=reveal,
                        session=session,
                        epoch=epoch,
                        perturbation=0.35,
                    )
                    committed_meta["transcript_root"] = forged_root

                chain.commitment_meta = committed_meta
                chain.get_commitment_transcript_meta = lambda *_a, **_k: committed_meta
                chain.tasks[TASK_ID].submissions.append(
                    {
                        "worker": "",
                        "epoch": epoch,
                        "shard_index": 0,
                        "update_root": update_root,
                        "vector_meta": {"vector_len": len(quantized)},
                    }
                )
                chain.update_binding_params = {
                    TASK_ID: {"quantization_bits": UPDATE_BITS, "num_shards": 1}
                }
                chain.audit_beacons[(TASK_ID, "", epoch, 0)] = (
                    audit_beacon,
                    meta["num_leaves"],
                )

                auditor = TranscriptAuditor(
                    chain,
                    reexecutor=TorchStepReexecutor(_make_auditor_factory(torch, lr)),
                )
                audit_result = auditor.audit(
                    worker="",
                    task_id=TASK_ID,
                    epoch=epoch,
                    shard_index=0,
                    steps=steps,
                    reveal=reveal,
                )

                finding_kinds = [f.kind for f in audit_result.findings]
                if audit_result.passed:
                    ledger[worker_id]["audits_passed"] += 1
                    verified_deltas.append(
                        {
                            k: after_state[k] - global_state[k]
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
                    if not is_cheater:
                        all_honest_passed = False
                    elif FINDING_STEP_MISMATCH in finding_kinds:
                        cheater_reexec_caught_count += 1

                entry_summary = {
                    "worker_id": worker_id,
                    "role": "cheater" if is_cheater else "honest",
                    "verdict": audit_result.verdict.value,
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
                        detail += (
                            f" finding={','.join(finding_kinds)} "
                            f"evidence={entry_summary['evidence_hash'][:12]}..."
                        )
                    print(f"  {worker_id:<15} {role_tag} {badge:<20} {detail}")

            # Aggregate only verified honest updates into the global model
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
                    "rejected_workers": len(all_workers) - len(verified_deltas),
                    "eval_mse_loss": round_loss,
                    "workers": round_workers_summary,
                }
            )
            if not args.json:
                print(
                    f"  → Aggregated {len(verified_deltas)}/{len(all_workers)} "
                    f"verified updates | Global eval MSE loss: "
                    f"{_ansi('1;32', f'{round_loss:.4f}', use_color=use_color)}\n"
                )

    final_loss = rounds_report[-1]["eval_mse_loss"]
    loss_reduction_pct = (
        (1.0 - final_loss / initial_loss) * 100.0 if initial_loss > 0 else 0.0
    )
    elapsed_s = time.monotonic() - start_wall
    expected_cheater_catches = args.rounds * args.cheating_workers
    success = (
        all_honest_passed
        and all_cheaters_caught
        and cheater_reexec_caught_count == expected_cheater_catches
        and final_loss < initial_loss
    )

    report: dict[str, Any] = {
        "summary": {
            "success": success,
            "rounds": args.rounds,
            "honest_workers": args.honest_workers,
            "cheating_workers": args.cheating_workers,
            "all_honest_passed": all_honest_passed,
            "all_cheaters_caught": all_cheaters_caught,
            "cheater_reexecution_catches": cheater_reexec_caught_count,
            "initial_eval_mse_loss": initial_loss,
            "final_eval_mse_loss": final_loss,
            "loss_reduction_pct": loss_reduction_pct,
            "elapsed_seconds": round(elapsed_s, 3),
        },
        "ledger": ledger,
        "rounds": rounds_report,
    }

    if not args.json:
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
            f"({loss_reduction_pct:.1f}% reduction) in {elapsed_s:.2f}s"
        )
        status_text = (
            _ansi("1;32", "DEMO PASSED — all cheaters caught, honest model converged", use_color=use_color)
            if success
            else _ansi("1;31", "DEMO FAILED", use_color=use_color)
        )
        print(f"  Result: {status_text}")
        print(_ansi("1;36", "=" * 76, use_color=use_color))

    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run a local end-to-end verifiable collaborative training demo "
            "(honest workers vs. cheating worker caught by PoTT step re-execution)."
        )
    )
    parser.add_argument("--rounds", type=int, default=5, help="Training rounds (default: 5)")
    parser.add_argument("--steps", type=int, default=6, help="SGD steps per round (default: 6)")
    parser.add_argument(
        "--audited-steps",
        type=int,
        default=3,
        help="Sampled PoTT steps re-executed per audit (default: 3)",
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
    args = parser.parse_args()

    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    if args.steps < 2:
        parser.error("--steps must be at least 2")
    if args.audited_steps < 1 or args.audited_steps > args.steps:
        parser.error("--audited-steps must be between 1 and --steps")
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
