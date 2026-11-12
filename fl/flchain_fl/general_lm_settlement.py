"""Explicit development adapter: sharded LM output -> replay -> v1 receipts.

Not installed in the funded workload registry. An operator must supply exact
contract terms, attempt binding and a fresh finalized-authorization callback.
Only CPU replay is admissible here; generic CUDA/FSDP receipts remain disabled.
Delivery/reconciliation is delegated to the existing settlement port. No new
receipt encoding, token arithmetic, payment ledger or chain bypass is defined.
"""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile

from .compute_checkpoint_store import (
    CheckpointMetadata,
    _load_checkpoint,
    pin_checkpoint_obligations,
    materialize_checkpoint,
    publish_checkpoint,
)
from .compute_receipt_signer import ReceiptSignerJournal, ReceiptAuthorizationError
from .general_lm import sha256
from .general_lm_checkpoint import read_snapshot, runtime_identity, snapshot_files
from .general_lm_verifier import completed_snapshot, verify

POLICY = "general-lm-cpu-replay-dev-v1"
MAX_BYTES = 256 * 1024**2


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def binding(receipt, attempt):
    if type(attempt) is not int or attempt < 1:
        raise ValueError("positive attempt required")
    terms = receipt.to_dict()
    # These are outputs of verification, never caller-supplied authority.
    del terms["output_manifest_hash"], terms["evidence_hash"]
    return {"version": 1, "policy": POLICY, "attempt": attempt, "terms": terms}


def _metadata(spec):
    prefix = f"step-{spec['steps']:08d}/"
    states = tuple(sorted(f"{prefix}state-{r}.pt" for r in range(spec["world_size"])))
    return CheckpointMetadata(
        kind="checkpoint",
        workload_digest=digest(spec),
        environment_digest=digest(runtime_identity()),
        step=spec["steps"],
        format="general-lm-rank-local-v2",
        world_size=spec["world_size"],
        rank_cursors=(spec["steps"],) * spec["world_size"],
        model_files=states,
        optimizer_files=states,
        rng_files=tuple(
            sorted(f"{prefix}rank-{r}.pt" for r in range(spec["world_size"]))
        ),
        config_files=tuple(
            sorted(("binding.json", "result.json", prefix + "manifest.json"))
        ),
    )


def publish_output(
    store, output, spec, receipt, attempt, *, tenant, retain_until, safety_period=60
):
    """Publish only a complete v2 snapshot through existing bounded CAS shards."""
    output = Path(output)
    snapshot = completed_snapshot(output, spec, MAX_BYTES)
    manifest = read_snapshot(snapshot, spec, max_bytes=MAX_BYTES)
    if manifest["version"] != 2:
        raise ValueError("rank-local checkpoint v2 required")
    files = {
        f"{snapshot.name}/{name}": snapshot / name
        for name in (*manifest["files"], "manifest.json")
    }
    for name in (
        "result.json",
        "checkpoint.json",
        *[f"rank-{r}.json" for r in range(spec["world_size"])],
    ):
        files[name] = output / name
    with tempfile.TemporaryDirectory(prefix="lm-binding-") as temporary:
        bound = Path(temporary).resolve() / "binding.json"
        bound.write_bytes(canonical(binding(receipt, attempt)))
        files["binding.json"] = bound
        return publish_checkpoint(
            store,
            files,
            metadata=_metadata(spec),
            tenant=tenant,
            readers=("verifier",),
            obligations=("settlement",),
            retain_until=retain_until,
            safety_period=safety_period,
        )


class GeneralModelReceiptAdapter:
    """Development-only glue to the real durable journal and settlement port.

    authorize(receipt, attempt) must re-read finalized contract, current attempt
    fence, cancellation/expiry and accepted CAS publication. Unknown must not
    return True. This is a trusted service port, not a worker-facing API.
    """

    def __init__(
        self,
        *,
        deployment,
        store,
        tenant,
        spec,
        model,
        tokens,
        receipt,
        attempt,
        output_hash,
        signer,
        journal_path,
        authorize,
        settlement_port,
        timeout=120,
    ):
        if deployment != "local-dev":
            raise ValueError(
                "general model settlement requires local-dev qualification"
            )
        if spec["device"] != "cpu" or spec["parallelism"] not in ("single", "ddp"):
            raise ValueError("generic GPU settlement is not qualified")
        if not callable(authorize):
            raise TypeError("fresh finalized authorization callback required")
        self.store, self.tenant = store, tenant
        self.spec = json.loads(canonical(spec))
        self.model, self.tokens = model, tokens
        self.template, self.attempt = receipt, attempt
        self.bound = binding(receipt, attempt)
        self.output_hash = output_hash
        self.authorize, self.port, self.timeout = authorize, settlement_port, timeout
        self.journal = ReceiptSignerJournal(
            journal_path, signer, acceptance=self._accept
        )

    def verification(self):
        manifest = _load_checkpoint(
            self.store, self.output_hash, self.tenant, "verifier"
        )
        pin_checkpoint_obligations(
            self.store,
            self.output_hash,
            ("settlement",),
            tenant=self.tenant,
            principal="verifier",
        )
        if (
            manifest.metadata != _metadata(self.spec)
            or sum(f.size for f in manifest.files) > MAX_BYTES
        ):
            raise ValueError("checkpoint profile/budget mismatch")
        prefix = f"step-{self.spec['steps']:08d}/"
        expected_files = {prefix + name for name in snapshot_files(self.spec, 2)}
        expected_files |= {
            prefix + "manifest.json",
            "binding.json",
            "result.json",
            "checkpoint.json",
        }
        expected_files |= {f"rank-{r}.json" for r in range(self.spec["world_size"])}
        if {f.path for f in manifest.files} != expected_files:
            raise ValueError("checkpoint output file set mismatch")
        with tempfile.TemporaryDirectory(prefix="lm-bound-replay-") as temporary:
            root = Path(temporary).resolve()
            candidate = root / "candidate"

            def fetch(shard, stream):
                stream.write(
                    self.store.read(
                        shard.manifest_hash, tenant=self.tenant, principal="verifier"
                    )
                )

            materialize_checkpoint(
                manifest, candidate, fetch_shard=fetch, resume_dir=root / "transfer"
            )
            if (candidate / "binding.json").read_bytes() != canonical(self.bound):
                raise ValueError("checkpoint contract/attempt mismatch")
            result = verify(
                self.spec,
                self.model,
                self.tokens,
                candidate,
                timeout=self.timeout,
                max_bytes=MAX_BYTES,
            )
        report = {
            "version": 1,
            "policy": POLICY,
            "binding": self.bound,
            "output_manifest_hash": self.output_hash,
            "spec_hash": digest(self.spec),
            "runtime": runtime_identity(),
            "verifier_sha256": sha256(
                Path(__file__).with_name("general_lm_verifier.py")
            ),
            "adapter_sha256": sha256(__file__),
            "verification": result,
        }
        if result["status"] != "PASS":
            raise ReceiptAuthorizationError("complete CPU replay required")
        # Evidence is durable and ACL-protected before a signing intent exists.
        evidence = self.store.publish(
            canonical(report),
            tenant=self.tenant,
            readers=("verifier",),
            obligations=("settlement",),
            retain_until=manifest.retain_until,
            safety_period=manifest.safety_period,
        )
        return replace(
            self.template,
            output_manifest_hash=bytes.fromhex(self.output_hash),
            evidence_hash=bytes.fromhex(evidence.manifest_hash),
        )

    def _accept(self, receipt):
        # Recheck around replay: authorization can expire while it runs.
        if self.authorize(receipt, self.attempt) is not True:
            return False
        expected = self.verification()
        return receipt == expected and self.authorize(receipt, self.attempt) is True

    def receipt_intent(self):
        receipt = self.verification()
        if self.authorize(receipt, self.attempt) is not True:
            raise ReceiptAuthorizationError("finalized authorization unavailable")
        signature = self.journal.sign(receipt)
        return {
            "receipt": receipt.to_dict(),
            "signature": "0x" + signature.hex(),
            "receipt_id": receipt.receipt_id,
        }

    def deliver_receipt(self, intent):
        # Check scope even for caller-supplied/recovered intents; the ordinary
        # port reconciles exact finalized receipt ID before any retransmission.
        from .compute_protocol import ComputeReceipt

        receipt = ComputeReceipt.from_dict(intent["receipt"])
        if (
            binding(receipt, self.attempt) != self.bound
            or receipt.output_manifest_hash.hex() != self.output_hash
        ):
            raise ReceiptAuthorizationError("receipt contract/output mismatch")
        if self.journal.sign(receipt).hex() != intent["signature"].removeprefix("0x"):
            raise ReceiptAuthorizationError("receipt differs from durable signature")
        return self.port.deliver_receipt(intent)

    def close(self):
        self.journal.close()
