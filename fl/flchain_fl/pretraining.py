"""Local byte-level causal LM pretraining; no pretrained weights or downloads."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import tempfile

import torch
from torch import nn

from .trainer import LocalTrainer, TrainerConfig


@dataclass(frozen=True)
class LMConfig:
    context: int = 64
    width: int = 128
    heads: int = 4
    layers: int = 2
    seed: int = 0

    def __post_init__(self):
        for name in ("context", "width", "heads", "layers"):
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.width % self.heads:
            raise ValueError("width must be divisible by heads")
        if type(self.seed) is not int or not 0 <= self.seed < 2**63:
            raise ValueError("seed must be an integer in [0, 2**63)")


class ByteLM(nn.Module):
    """Randomly initialized decoder-only Transformer with a 256-byte vocabulary."""

    def __init__(self, config: LMConfig):
        super().__init__()
        self.config = config
        self.tokens = nn.Embedding(256, config.width)
        self.positions = nn.Embedding(config.context, config.width)
        # Build independently: TransformerEncoder otherwise clones equal weights.
        self.blocks = nn.ModuleList(
            [
                nn.TransformerEncoderLayer(
                    config.width,
                    config.heads,
                    4 * config.width,
                    dropout=0.0,
                    batch_first=True,
                    norm_first=True,
                )
                for _ in range(config.layers)
            ]
        )
        self.norm = nn.LayerNorm(config.width)
        self.head = nn.Linear(config.width, 256, bias=False)

    def forward(self, input_ids, labels=None):
        length = input_ids.shape[1]
        x = self.tokens(input_ids) + self.positions(
            torch.arange(length, device=input_ids.device)
        )
        mask = torch.ones(length, length, dtype=torch.bool, device=x.device).triu(1)
        for block in self.blocks:
            x = block(x, src_mask=mask)
        return self.head(self.norm(x))


class ByteBatches:
    """Packed next-byte targets; deterministic cursor survives train_steps calls."""

    def __init__(self, path: str, context: int, batch_size: int):
        if type(batch_size) is not int or batch_size <= 0:
            raise ValueError("batch_size must be positive")
        raw = Path(path).read_bytes()
        raw.decode("utf-8")  # Reject accidental binary inputs.
        self.digest = hashlib.sha256(raw).hexdigest()
        self.tokens = torch.tensor(list(raw), dtype=torch.long)
        self.context, self.batch_size, self.cursor = context, batch_size, 0
        self.count = (len(raw) - 1) // context
        if self.count < 1:
            raise ValueError("text must contain at least context + 1 UTF-8 bytes")

    def record(self, index):
        start = index * self.context
        return {
            "input_ids": self.tokens[start : start + self.context],
            "labels": self.tokens[start + 1 : start + self.context + 1],
        }

    @property
    def records(self):
        return [self.record(i) for i in range(self.count)]

    def __iter__(self):
        while True:
            end = min(self.cursor + self.batch_size, self.count)
            records = [self.record(i) for i in range(self.cursor, end)]
            self.cursor = end % self.count
            yield {key: torch.stack([r[key] for r in records]) for key in records[0]}


def build_pretrainer(
    path: str,
    *,
    batch_size=4,
    max_grad_norm=1.0,
    config: LMConfig | None = None,
    learning_rate=0.03,
):
    config = config or LMConfig()
    if not math.isfinite(learning_rate) or learning_rate <= 0:
        raise ValueError("learning_rate must be positive and finite")
    data = ByteBatches(path, config.context, batch_size)
    with torch.random.fork_rng(devices=[]):
        torch.manual_seed(config.seed)
        model = ByteLM(config)
    trainer = LocalTrainer(
        model,
        torch.optim.SGD(model.parameters(), lr=learning_rate, momentum=0.9),
        data,
        config=TrainerConfig(max_grad_norm=max_grad_norm),
    )
    trainer.model_identity = {"family": "byte-lm-local-v1", **asdict(config)}
    return trainer


@torch.no_grad()
def evaluate(trainer, path: str):
    data = ByteBatches(
        path, trainer.model.config.context, trainer.data_loader.batch_size
    )
    model = trainer.model
    was_training = model.training
    model.eval()
    total, tokens = 0.0, 0
    try:
        for start in range(0, data.count, data.batch_size):
            rows = [
                data.record(i)
                for i in range(start, min(start + data.batch_size, data.count))
            ]
            batch = {
                k: torch.stack([r[k] for r in rows]).to(next(model.parameters()).device)
                for k in rows[0]
            }
            loss = trainer.loss_fn(model(**batch), batch)
            count = batch["labels"].numel()
            total += loss.item() * count
            tokens += count
    finally:
        model.train(was_training)
    loss = total / tokens
    try:
        byte_perplexity = math.exp(loss)
    except OverflowError:
        byte_perplexity = float("inf")
    return {"loss": loss, "byte_perplexity": byte_perplexity, "tokens": tokens}


def checkpoint_identity(trainer):
    return {
        "config": asdict(trainer.model.config),
        "dataset_sha256": trainer.data_loader.digest,
        "batch_size": trainer.data_loader.batch_size,
        "max_grad_norm": trainer.config.max_grad_norm,
        "learning_rate": trainer.optimizer.param_groups[0]["lr"],
    }


def save_checkpoint(trainer, path: str, steps: int):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "identity": checkpoint_identity(trainer),
        "model": trainer.model.state_dict(),
        "optimizer": trainer.optimizer.state_dict(),
        "cursor": trainer.data_loader.cursor,
        "steps": steps,
    }
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            torch.save(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, destination)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def load_checkpoint(trainer, path: str) -> int:
    state = torch.load(path, map_location="cpu", weights_only=True)
    if state.get("version") != 1 or state.get("identity") != checkpoint_identity(
        trainer
    ):
        raise ValueError("checkpoint configuration or training dataset mismatch")
    cursor, steps = state["cursor"], state["steps"]
    if type(cursor) is not int or not 0 <= cursor < trainer.data_loader.count:
        raise ValueError("invalid checkpoint cursor")
    if type(steps) is not int or steps < 0:
        raise ValueError("invalid checkpoint step count")
    trainer.model.load_state_dict(state["model"], strict=True)
    trainer.optimizer.load_state_dict(state["optimizer"])
    trainer.data_loader.cursor = cursor
    return steps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", required=True)
    parser.add_argument("--validation", required=True)
    parser.add_argument("--checkpoint", required=True)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument(
        "--steps", type=int, default=100, help="additional steps this run"
    )
    parser.add_argument("--batch-size", type=int, default=4)
    for name, default in asdict(LMConfig()).items():
        parser.add_argument("--" + name, type=int, default=default)
    args = parser.parse_args()
    if args.steps <= 0:
        parser.error("--steps must be positive")
    if Path(args.checkpoint).exists() and not args.resume:
        parser.error("checkpoint already exists; use --resume or a new path")
    config = LMConfig(**{k: getattr(args, k) for k in asdict(LMConfig())})
    trainer = build_pretrainer(args.train, config=config, batch_size=args.batch_size)
    completed = load_checkpoint(trainer, args.checkpoint) if args.resume else 0
    before = evaluate(trainer, args.validation)
    result = trainer.train_steps(args.steps)
    after = evaluate(trainer, args.validation)
    save_checkpoint(trainer, args.checkpoint, completed + result.num_steps)
    print(
        json.dumps(
            {
                "steps": completed + result.num_steps,
                "parameters": sum(p.numel() for p in trainer.model.parameters()),
                "validation_before": before,
                "validation_after": after,
            }
        )
    )


if __name__ == "__main__":
    main()
