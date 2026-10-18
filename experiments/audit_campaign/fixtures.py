"""Thin adapters around the locked trainer, recorder and TranscriptAuditor.

The chain is explicitly simulated. These counterexamples test the auditor API,
not admission, authenticated remote envelopes, finality or settlement.
"""

from __future__ import annotations

import copy
import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import calibrate_audit_epsilon as cal
from flchain_fl.data_loader import PrfIndexLoader, _default_collate
from flchain_fl.gradient_quantizer import quantize_vector
from flchain_fl.model_vector import flatten_state
from flchain_fl.pott import (
    UPDATE_BINDING_COORDS,
    derive_audit_steps,
    derive_update_coordinates,
    merkle_root,
    optimizer_state_hash,
    state_hash,
    transcript_leaf,
)
from flchain_fl.sketch import coordinate_merkle_root
from flchain_fl.pott_session import PottConfig, PottSession
from flchain_fl.step_reexec import TorchStepReexecutor
from flchain_fl.trainer import LocalTrainer
from flchain_fl.transcript_audit import TranscriptAuditor


def seed_for(config: dict, round_id: int, purpose: str) -> bytes:
    return hashlib.sha256(
        cal.canonical_json_bytes([config["seed_namespace"], round_id, purpose])
    ).digest()


@dataclass
class LocalChainContext:
    task_id: int
    epoch: int
    shard_index: int
    worker: str
    data_root: bytes
    n_records: int
    metadata: dict[str, Any]
    #: ADR 0045: the committed dense update and the delayed audit beacon.
    #: Simulated chain facts, like everything else in this context.
    update_root: bytes | None = None
    vector_len: int = 0
    audit_beacon: bytes = b""

    def dataset_commitment_at(self, task_id, epoch, worker):
        if (task_id, epoch, worker) != (self.task_id, self.epoch, self.worker):
            return None
        return self.data_root, self.n_records

    def get_commitment_transcript_meta(self, task_id, worker, epoch, shard_index):
        if (task_id, worker, epoch, shard_index) != (
            self.task_id,
            self.worker,
            self.epoch,
            self.shard_index,
        ):
            return None
        return self.metadata

    def update_binding_context(self, task_id, worker, epoch, shard_index):
        if self.update_root is None or (task_id, worker, epoch, shard_index) != (
            self.task_id,
            self.worker,
            self.epoch,
            self.shard_index,
        ):
            return None
        return {
            "has_update": True,
            "beacon": self.audit_beacon,
            "update_root": self.update_root,
            "vector_len": self.vector_len,
            "quantization_bits": UPDATE_QUANTIZATION_BITS,
            "num_shards": 1,
        }


#: The worker's dense V2 update encoding for the simulated commitment.
UPDATE_QUANTIZATION_BITS = 24
UPDATE_CLIP_NORM = 10.0


def build_trainer(config):
    return cal.build(config["model"], config["batch_size"], config["max_grad_norm"])


def reexecutor(config):
    def factory():
        trainer = build_trainer(config)
        return trainer.model, trainer.optimizer, trainer.loss_fn

    return TorchStepReexecutor(factory)


def prepare(config, round_id, state_dir):
    trainer = build_trainer(config)
    session = PottSession(
        PottConfig(
            task_id=1,
            shard_index=0,
            worker_id="local-research-worker",
            state_dir=str(state_dir),
            scale_log2=config["scale_log2"],
        )
    )
    # Public synthetic fixture salt. It is not a worker credential.
    Path(session.salt_path).write_text(
        '{"salt":"' + seed_for(config, round_id, "dataset-salt").hex() + '"}'
    )
    recorder = session.begin_round(
        trainer,
        epoch=round_id,
        beacon=seed_for(config, round_id, "training-beacon"),
        num_steps=config["k"],
        dp_sigma=0.0,
    )
    if not recorder.retains_states:
        raise RuntimeError(
            "the requested trajectory exceeds the existing retention budget"
        )
    # The worker's update is `after - before` over `state_dict()` (ADR 0045).
    recorder.update_before = flatten_state(trainer.model.state_dict())[0]
    return trainer, session, recorder


class _OneBatch:
    def __init__(self, loader, index):
        self.dataset = loader.dataset
        self.indices = loader.indices_for_step(index)

    def indices_for_step(self, _index):
        return self.indices

    def __iter__(self):
        yield _default_collate([self.dataset[i] for i in self.indices])


class _OffsetRecorder:
    def __init__(self, recorder, index):
        self.recorder, self.index = recorder, index
        self.transcript = recorder.transcript

    def record_step(self, **kwargs):
        kwargs["index"] = self.index
        return self.recorder.record_step(**kwargs)


def train_with_skips(trainer, recorder, k, skipped_steps):
    """Skip forward, backward and optimizer work at preselected indices.

    Every other transition calls the existing LocalTrainer, with only batch
    and transcript indices adapted. No post-hoc corruption is called savings.
    """
    loader = trainer.data_loader
    skipped = set(skipped_steps)
    v4 = recorder.pott_version >= 4
    for index in range(k):
        if index in skipped:
            state = LocalTrainer.flatten_parameters(trainer.model, trainable_only=v4)
            recorder.record_step(
                index=index,
                state_before=state,
                optimizer_before=LocalTrainer.flatten_optimizer_state(
                    trainer.optimizer, typed=v4
                ),
                state_after=state,
                grad_norm_quantized=0,
                batch_indices=loader.indices_for_step(index),
            )
        else:
            trainer.data_loader = _OneBatch(loader, index)
            trainer.transcript_recorder = _OffsetRecorder(recorder, index)
            trainer.train_steps(1)
    trainer.data_loader, trainer.transcript_recorder = loader, recorder


def commit_context(config, round_id, session, recorder, trainer=None):
    metadata = session.finish_round(recorder)
    if metadata is None:
        raise RuntimeError("no retained transcript metadata")
    root, count = session.compute_data_root(
        # The records are already the public fixed fixture; no new data source.
        PrfIndexLoader(
            session._records,
            seed=recorder.transcript.seed,
            batch_size=config["batch_size"],
        )
    )
    context = LocalChainContext(
        1, round_id, 0, "local-research-worker", root, count, metadata
    )
    context.audit_beacon = seed_for(config, round_id, "audit-beacon")
    if trainer is not None:
        # Commit the honest dense update exactly as the V2 worker does.
        after = flatten_state(trainer.model.state_dict())[0]
        delta = [a - b for a, b in zip(after, recorder.update_before, strict=True)]
        norm = sum(d * d for d in delta) ** 0.5
        clip_scale = (
            1.0 if norm <= UPDATE_CLIP_NORM or norm == 0.0 else UPDATE_CLIP_NORM / norm
        )
        quantized = quantize_vector(
            delta, scale=1 << UPDATE_QUANTIZATION_BITS, clip_norm=UPDATE_CLIP_NORM
        )
        salts = [
            hashlib.sha256(
                seed_for(config, round_id, "update-salt") + i.to_bytes(8, "big")
            ).digest()[:16]
            for i in range(len(quantized))
        ]
        session.record_update(
            round_id,
            quantized_values=quantized,
            salts=salts,
            clip_scale=clip_scale,
            num_shards=1,
        )
        context.update_root = coordinate_merkle_root(quantized, salts)
        context.vector_len = len(quantized)
    return context


def reveal(session, chain, round_id, steps):
    """The worker's audit reveal, opening the beacon-selected update coordinates."""
    coordinates = (
        derive_update_coordinates(
            chain.audit_beacon, chain.vector_len, UPDATE_BINDING_COORDS
        )
        if chain.vector_len
        else None
    )
    return session.build_audit_reveal(round_id, steps, update_coordinates=coordinates)


def selected_steps(config, round_id):
    # Deterministic *simulated* delayed beacon, derived only after commitment.
    # Its public derivation is reproducibility machinery, not unpredictability evidence.
    return derive_audit_steps(
        seed_for(config, round_id, "audit-beacon"), config["k"], config["m"]
    )


def splice(config, session, recorder, chain, round_id, *, optimizer=False):
    """Forge leaf 1 BEFORE sampling; rebuild a correct Merkle commitment.

    A malicious worker need not use the honest recorder's continuity guard.
    The changed step genuinely re-executes; its surrounding states do not join.
    """
    index = 1
    states = session._states.load(chain.task_id, round_id, chain.shard_index)
    entry = states[index]
    previous_after = list(states[index - 1]["state_after"])
    if optimizer:
        if not entry["optimizer_before"]:
            raise ValueError(
                "optimizer-splice fixture requires a populated optimizer state"
            )
        entry["optimizer_before"] = []
    else:
        entry["state_before"][0] += 0.25
    batch_indices = recorder.transcript.steps[index]["batch_indices"]
    entry["state_after"] = reexecutor(config).step(
        state_before=entry["state_before"],
        optimizer_before=entry["optimizer_before"],
        batch=[session._records[i] for i in batch_indices],
        hyper_params=recorder.transcript.hyper_params,
    )
    session._states._steps = states
    session._states.flush(chain.task_id, round_id, chain.shard_index)
    leaves = recorder.transcript.leaves
    version = recorder.transcript.hyper_params.get("pott_version", 1)
    hashes = {
        key: state_hash(entry[key], scale_log2=config["scale_log2"], version=version)
        for key in ("state_before", "state_after")
    }
    hashes["optimizer_before"] = optimizer_state_hash(
        entry["optimizer_before"], scale_log2=config["scale_log2"], version=version
    )
    leaves[index] = transcript_leaf(
        index,
        hashes["state_before"],
        hashes["optimizer_before"],
        hashes["state_after"],
        recorder.transcript.steps[index]["grad_norm_quantized"],
    )
    # A self-consistent forger also rewrites its retained per-step hashes, so
    # a v2 reveal's trajectory skeleton rebuilds the forged root (ADR 0042).
    recorder.transcript.steps[index].update(
        {f"{key}_hash": digest.hex() for key, digest in hashes.items()}
    )
    session._store.put(recorder.transcript)
    chain.metadata = dict(chain.metadata, transcript_root=merkle_root(leaves))
    return {
        "forged_step": index,
        "parameter_boundary_broken": previous_after != entry["state_before"],
        "optimizer_reset": optimizer,
        "post_hoc_replay_steps": 1,
        "claimed_compute_savings": False,
    }


def policy(config, fingerprint):
    def resolve(**_scope):
        # Exercise the existing policy path, labelled as a simulated snapshot.
        trainer = build_trainer(config)
        local = cal._runtime_profile(
            trainer,
            model_name=config["model"],
            batch_size=config["batch_size"],
            max_grad_norm=config["max_grad_norm"],
            scale_log2=config["scale_log2"],
        )
        if cal.runtime_profile_fingerprint(local) != fingerprint:
            from flchain_fl.transcript_audit import AuditPolicyIncompatible

            raise AuditPolicyIncompatible("local runtime fingerprint differs")
        return {
            "policy_id": 1,
            "epsilon": config["epsilon"],
            "min_reexecuted_steps": config["m"],
        }

    return resolve


def audit(config, chain, reveal, steps, fingerprint, case="honest"):
    chain = copy.deepcopy(chain)
    payload = copy.deepcopy(reveal)
    backend = reexecutor(config)
    scope = {
        "worker": chain.worker,
        "task_id": chain.task_id,
        "epoch": chain.epoch,
        "shard_index": chain.shard_index,
    }
    provider = policy(config, fingerprint)
    if case.startswith("wrong_") and case.endswith("_label"):
        key = {
            "wrong_task_label": "task_id",
            "wrong_epoch_label": "epoch",
            "wrong_shard_label": "shard_index",
        }[case]
        payload[key] += 1
    elif case == "wrong_api_scope":
        scope["epoch"] += 1
    elif case == "replay_new_epoch":
        chain.epoch += 1
        scope["epoch"] = chain.epoch
        payload["epoch"] = chain.epoch
        # Recommitted old roots in a new scoped simulated chain record.
        # Chain admission of this record is not exercised here.
    elif case == "final_update_mismatch":
        # The committed update root is not the one this trajectory's delta
        # produced (ADR 0045 binds the two through coordinate openings).
        chain.update_root = b"\x91" * 32
    elif case == "missing_reveal":
        payload = None
    elif case in {"reexecutor_exception", "nonfinite_reexecutor"}:

        class Fault:
            def step(self, **kwargs):
                if case == "reexecutor_exception":
                    raise RuntimeError("injected verifier failure")
                return [float("nan")] * len(kwargs["state_before"])

        backend = Fault()
    elif case == "incompatible_profile":
        provider = policy(config, "00" * 32)
    return TranscriptAuditor(chain, reexecutor=backend, epsilon=provider).audit(
        **scope,
        reveal=payload,
        steps=steps,
    )


def encode_reveal(reveal):
    """Use existing lossless record codec without expanding every state scalar."""
    encoded = copy.deepcopy(reveal)
    for entry in encoded["steps"]:
        for opened in entry["batch"]:
            opened["record"] = cal._encode_record(opened["record"])
    return encoded


def decode_reveal(reveal):
    decoded = copy.deepcopy(reveal)
    for entry in decoded["steps"]:
        for opened in entry["batch"]:
            opened["record"] = cal._decode_record(opened["record"])
    return decoded


#: Per-coordinate drift the momentum forger adds to every forged step, on top
#: of the plain gradient step. Small enough to stay a plausible update, large
#: enough that `k` steps move the model far outside the audit tolerance.
STEER_PER_STEP = 1e-3


def _momentum_buffers(trainer, value):
    """Overwrite (or create) every SGD momentum buffer with a constant."""
    import torch

    optimizer = trainer.optimizer
    for group in optimizer.param_groups:
        for param in group["params"]:
            optimizer.state[param]["momentum_buffer"] = torch.full_like(
                param, float(value)
            )


def _momentum(trainer):
    group = trainer.optimizer.param_groups[0]
    lr, mu = float(group["lr"]), float(group.get("momentum", 0.0))
    if mu == 0.0 or group.get("dampening", 0) or group.get("nesterov", False):
        raise ValueError("fixture assumes SGD with plain momentum")
    return lr, mu


def train_with_forged_momentum(trainer, recorder, k, *, steer=STEER_PER_STEP):
    """Steer every step after 0 by `+steer` per coordinate via the momentum buffer.

    PyTorch SGD does `b' = mu*b + g; theta' = theta - lr*b'`. With the buffer
    reset to `b = -steer/(lr*mu)` before each step, the step lands on
    `theta - lr*g + steer`: the honest gradient step plus an attacker-chosen
    drift. Every step is a real forward/backward on the committed batch (no
    compute is saved) and parameters chain exactly; only the optimizer state
    is discontinuous, which no leaf records.
    """
    lr, mu = _momentum(trainer)
    loader = trainer.data_loader
    for index in range(k):
        if index > 0:
            _momentum_buffers(trainer, -steer / (lr * mu))
        trainer.data_loader = _OneBatch(loader, index)
        trainer.transcript_recorder = _OffsetRecorder(recorder, index)
        trainer.train_steps(1)
    trainer.data_loader, trainer.transcript_recorder = loader, recorder


def train_with_injected_initial_momentum(trainer, k, *, value):
    """Start the round from an attacker-chosen momentum buffer, then train honestly.

    Every step after 0 is the trainer's own continuation, so both parameters
    and optimizer state chain; the only free choice is `o_0`, which drifts the
    trajectory by about `lr*value/(1-mu)` per coordinate.
    """
    _momentum(trainer)
    _momentum_buffers(trainer, value)
    trainer.train_steps(k)
