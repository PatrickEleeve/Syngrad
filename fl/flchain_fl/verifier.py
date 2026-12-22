"""Per-validator round-verifier sidecar (M4).

Each validator runs one verifier daemon (scripts/verifier_loop.py) with its
OWN delegate key (``CHAIN_SIGNER_URI``). For every aggregation round in
``Attesting`` the verifier recomputes what is checkable from ON-CHAIN data
alone and casts an ``attest_round`` vote bound to the proposal's canonical
binding hash. ``ceil(2c/3)`` matching votes finalize (or challenge) the
round on-chain, replacing the ``finalize_unattested`` dev bridge.

Verdict dimensions (spec 13 — what the chain lets an independent party
recompute today):

* ``sketch``           — VERIFIABLE for V2.1 rounds: the aggregate sketch is
  recomputed as the wrapping-i128 elementwise sum of the frozen
  participants' verified ``RoundOpenings`` contributions and hashed
  (``flchain_fl.sketch.aggregate_sketch_hash``); it must equal the
  proposal's ``aggregate_sketch_hash``. This is the same computation the
  chain itself performs in ``propose_aggregate``, re-executed independently.
* ``participant_root`` — ADVISORY: the canonical chain-side derivation
  (sha256 over the frozen participant accounts, see
  ``participant_root_from_accounts``) is compared, but legacy aggregators
  derive their ``participant_root`` from gRPC worker-id strings, so a
  mismatch alone is NOT proof of misbehaviour and never triggers a
  rejection by itself.
* ``transcript_root``  — VERIFIABLE when the round's DA transcript payload
  declares the ``flchain-transcript-root-v1`` binding (leaders since the
  binding landed): the proposal's ``transcript_root`` must equal the
  blake2b-256 of the manifest-sha256-bound transcript bytes. Legacy
  proposals (root = the aggregator's internal anchor hash, no binding
  declared) stay unverified.

Voting policy: approve iff every VERIFIABLE dimension passed; reject iff a
verifiable dimension FAILED; abstain (no vote) when nothing was verifiable
(e.g. legacy V2.0 rounds without on-chain openings — those still need the
dev bridge or a Phase 6 DA-backed verifier).

Import policy: standard library + the dependency-light ``sketch`` /
``receipts`` / ``da_manifest`` / ``da_checkpoint`` / ``loss_eval`` modules
only (same rule as ``round_watchdog.py``), so the module unit-tests on
hosts without torch / grpc / substrate-interface. Torch is only imported
when checkpoint loss evaluation is explicitly enabled
(``VERIFIER_EVAL_MODEL``). The chain client is injected by the caller.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

from .config import normalize_deployment_mode
from .ops_report import OpsReportWriter
from .sketch import aggregate_sketch_hash, wrap_i128

__all__ = [
    "VerifierVerdict",
    "RoundVerifier",
    "DAFetcher",
    "checkpoint_window_is_shards",
    "fetch_manifest_checkpoint",
    "fetch_verified_checkpoint",
    "participant_root_from_accounts",
]

_BLOCKED_DA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "instance-data",
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)


def _validate_da_url(url: str) -> str:
    """Allow only http(s) URLs and reject cloud metadata / link-local SSRF targets."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"DA URL scheme {parsed.scheme!r} is not allowed; only http(s) is permitted"
        )
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise ValueError("DA URL must include a hostname")
    if hostname in _BLOCKED_DA_HOSTS:
        raise ValueError(f"DA URL host {hostname!r} is blocked (metadata SSRF)")
    try:
        addr = ipaddress.ip_address(hostname)
    except ValueError:
        addr = None
    if addr is not None:
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if (
            addr.is_link_local
            or addr.is_unspecified
            or addr.is_multicast
            or str(addr) in _BLOCKED_DA_HOSTS
        ):
            raise ValueError(
                f"DA URL IP {hostname!r} is blocked (link-local/metadata SSRF)"
            )
    return url.rstrip("/")


def _validate_da_key(key: str) -> str:
    """Reject traversal, absolute paths, null bytes, or backslash separators."""
    if not isinstance(key, str) or not key or "\x00" in key or "\\" in key:
        raise ValueError(f"invalid DA object key: {key!r}")
    if key.startswith("/"):
        raise ValueError(f"DA object key must be relative: {key!r}")
    parts = PurePosixPath(key).parts
    if not parts or any(part in ("..", "") for part in parts):
        raise ValueError(f"DA object key escapes root: {key!r}")
    return key


class DAFetcher:
    """Fetch DA objects from an INDEPENDENTLY configured store (M6).

    The verifier must never trust the aggregator's own copy: configure a
    separate replica via ``VERIFIER_DA_URL`` (http(s) base URL, e.g. an S3
    website/presigned gateway) or ``VERIFIER_DA_DIR`` (a directory the
    verifier host syncs/mounts itself). Import-light: stdlib only."""

    def __init__(
        self,
        base_url: str | None = None,
        base_dir: str | None = None,
        backend_name: str | None = None,
    ) -> None:
        if not base_url and not base_dir:
            raise ValueError("DAFetcher needs a base_url or base_dir")
        self._base_url = _validate_da_url(base_url) if base_url else None
        self._base_dir = Path(base_dir).expanduser() if base_dir else None
        self.backend_name = str(
            backend_name or ("local" if self._base_dir is not None else "s3")
        )

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "DAFetcher | None":
        environ = env if env is not None else dict(os.environ)
        base_url = environ.get("VERIFIER_DA_URL", "").strip() or None
        base_dir = environ.get("VERIFIER_DA_DIR", "").strip() or None
        if not base_url and not base_dir:
            return None
        backend_name = environ.get("VERIFIER_DA_BACKEND", "").strip() or None
        return cls(base_url=base_url, base_dir=base_dir, backend_name=backend_name)

    def fetch(self, key: str) -> bytes:
        """Fetch one object by its DA storage key; raises on failure.

        The object is audit reveal material — bounded by
        ``pott.MAX_AUDIT_RECORDS_PER_ROUND`` step records — so an honest
        backend never approaches DA_FETCH_MAX_BYTES. A malicious or
        misconfigured endpoint (or a symlink to something huge under
        ``_base_dir``) must not be able to OOM the verifier: read at most
        the cap plus one byte and fail closed past it.
        """
        safe_key = _validate_da_key(key)
        limit = DA_FETCH_MAX_BYTES + 1
        if self._base_dir is not None:
            base_resolved = self._base_dir.resolve(strict=False)
            target = (self._base_dir / safe_key).resolve(strict=False)
            if target == base_resolved or not target.is_relative_to(base_resolved):
                raise ValueError(f"DA object key {key!r} escapes base_dir")
            with open(target, "rb") as handle:
                data = handle.read(limit)
        else:
            import urllib.request

            target_url = _validate_da_url(f"{self._base_url}/{safe_key}")

            class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    _validate_da_url(newurl)
                    return super().redirect_request(req, fp, code, msg, headers, newurl)

            opener = urllib.request.OpenerDirector()
            for handler in (
                urllib.request.HTTPHandler(),
                urllib.request.HTTPSHandler(),
                _SafeRedirectHandler(),
                urllib.request.HTTPErrorProcessor(),
                urllib.request.HTTPDefaultErrorHandler(),
            ):
                opener.add_handler(handler)
            with opener.open(target_url, timeout=10) as response:
                data = response.read(limit)
        if len(data) > DA_FETCH_MAX_BYTES:
            raise ValueError(
                f"DA object {key!r} exceeds {DA_FETCH_MAX_BYTES} bytes"
            )
        return data

#: Upper bound on one DA fetch. Audit reveal material is bounded by
#: ``pott.MAX_AUDIT_RECORDS_PER_ROUND`` transcript records; 64 MiB is far
#: above any honest payload and far below anything that can exhaust the
#: verifier process.
DA_FETCH_MAX_BYTES = 64 * 1024 * 1024

#: Domain prefix of the canonical chain-side participant root (sha256 over
#: the frozen participant ACCOUNTS). Deliberately the same prefix the
#: aggregator uses over worker-id strings so a chain-aware aggregator can
#: emit a chain-verifiable participant_root without a new domain.
PARTICIPANT_SET_DOMAIN = b"flchain-v2-participant-set-v1"


def participant_root_from_accounts(accounts: list[str]) -> bytes:
    """Canonical participant root over the frozen on-chain participant set:
    ``sha256(domain ‖ (len(acc) u32 BE ‖ acc-utf8)...)`` in storage order."""
    hasher = hashlib.sha256()
    hasher.update(PARTICIPANT_SET_DOMAIN)
    for account in accounts:
        encoded = str(account).encode()
        hasher.update(len(encoded).to_bytes(4, "big"))
        hasher.update(encoded)
    return hasher.digest()


@dataclass(slots=True)
class VerifierVerdict:
    """Outcome of one round check. ``approve is None`` = abstain."""

    task_id: int
    round_id: int
    attempt: int
    proposal_hash: bytes
    approve: bool | None
    #: dimension -> "ok" | "mismatch" | "unverified"
    dimensions: dict[str, str] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(
            {
                "task_id": self.task_id,
                "round_id": self.round_id,
                "attempt": self.attempt,
                "proposal_hash": self.proposal_hash.hex(),
                "approve": self.approve,
                "dimensions": self.dimensions,
            },
            sort_keys=True,
        )


class RoundVerifier:
    """Checks one task's current Attesting round and votes on it.

    ``chain`` must provide ``get_round``, ``get_round_participants``,
    ``get_round_openings``, ``get_proposal_binding_hash`` and
    ``attest_round`` (both ``SubstrateRPCClient`` and
    ``InMemoryChainClient`` do)."""

    def __init__(
        self,
        chain: Any,
        task_id: int,
        da_fetcher: Any | None = None,
        ops_report: OpsReportWriter | None = None,
        loss_evaluator: Any | None = None,
        shard_index: int = 0,
        prevote_report_budget_seconds: float = 15.0,
        postvote_report_timeout_seconds: float | None = None,
        block_time_seconds: float = 3.0,
        vote_safety_blocks: int = 4,
    ) -> None:
        # Per-shard rounds phase 3: a non-zero shard scopes every round
        # call through ShardScopedChain; shard 0 stays the raw client so
        # the pre-phase-4 Substrate surface is untouched.
        if int(shard_index):
            from .chain_client import ShardScopedChain

            chain = ShardScopedChain(chain, int(shard_index))
        self._require_da = normalize_deployment_mode(
            os.getenv("FLCHAIN_DEPLOYMENT_MODE", "production")
        ) != "local"
        self._shard_index = int(shard_index)
        self._chain = chain
        # Lazily-read task shard count (spec-23 window check).
        self._num_shards: int | None = None
        self._task_id = int(task_id)
        # M6: independent DA store (VERIFIER_DA_URL / VERIFIER_DA_DIR).
        # When configured, an unverifiable DA layer forces an abstention.
        self._da_fetcher = da_fetcher if da_fetcher is not None else DAFetcher.from_env()
        self._ops_report = ops_report or OpsReportWriter.from_env("verifier")
        # Spec 14: checkpoint loss evaluation (VERIFIER_EVAL_MODEL). The
        # torch-optional evaluator is env-gated; unset keeps the pre-data-
        # plane behaviour (evaluate_loss_delta -> None, no loss report).
        if loss_evaluator is None:
            from .loss_eval import CheckpointLossEvaluator

            loss_evaluator = CheckpointLossEvaluator.from_env()
        self._loss_evaluator = loss_evaluator
        # (round_id, attempt) already voted on — idempotent across passes.
        self._voted: set[tuple[int, int]] = set()
        #: Round attempts whose committee loss report the chain accepted.
        self._loss_reported: set[tuple[int, int]] = set()
        # Pre-vote loss reporting is time-boxed so a slow DA fetch or model
        # evaluation can never hold the vote past the Attesting deadline:
        # at most ``prevote_report_budget_seconds``, and never closer than
        # ``vote_safety_blocks`` to the phase deadline (when known).
        self._prevote_budget = max(0.0, float(prevote_report_budget_seconds))
        self._postvote_timeout = (
            max(0.0, float(postvote_report_timeout_seconds))
            if postvote_report_timeout_seconds is not None
            else max(5.0, self._prevote_budget)
        )
        self._block_time = max(0.0, float(block_time_seconds))
        self._vote_safety_blocks = max(0, int(vote_safety_blocks))
        self._eval_executor: Any | None = None
        self._inflight_eval: Any | None = None

    def _check_da(
        self, round_id: int, attempt: int, proposal: dict[str, Any]
    ) -> tuple[str, str]:
        """M6 DA dimension: fetch the manifest from the INDEPENDENT store,
        recompute its blake2b-256 against the proposal's
        ``da_manifest_hash``, then verify the sha256 of every transcript/
        checkpoint payload it lists. Returns ``(da_status,
        transcript_root_status)``, each "ok"/"mismatch"/"unverified".

        The transcript_root dimension is verifiable when the
        (manifest-sha256-bound) transcript payload declares the
        ``flchain-transcript-root-v1`` binding: the proposal's
        ``transcript_root`` must then equal blake2b-256 of the payload's
        exact bytes. Legacy transcripts (no binding — the root was the
        aggregator's internal anchor hash) stay "unverified"."""
        from .da_manifest import DataAvailabilityManifest, entry_key, manifest_key

        transcript_status = "unverified"
        declared = _as_bytes32(proposal.get("da_manifest_hash"))
        if declared == b"\x00" * 32:
            # Pre-M6 proposals commit to no manifest; nothing to verify.
            return "unverified", transcript_status
        try:
            raw = self._da_fetcher.fetch(
                manifest_key(
                    self._task_id, round_id, attempt, shard_index=self._shard_index
                )
            )
        except Exception:
            self._record_da_availability(False)
            return "unverified", transcript_status
        actual = hashlib.blake2b(raw, digest_size=32).digest()
        if actual != declared:
            self._record_da_availability(True)
            return "mismatch", transcript_status
        try:
            manifest = DataAvailabilityManifest.from_json(raw)
        except Exception:
            self._record_da_availability(True)
            return "mismatch", transcript_status
        # The manifest must describe THIS round of THIS task on THIS shard.
        # Hash-matching alone proves only that the leader committed to some
        # manifest it possesses: replaying a previous round's manifest bytes
        # (and their still-valid objects) into the current round's proposal
        # passed every content check while binding the DA layer to an
        # aggregate nobody produced this round.
        if (
            int(getattr(manifest, "task_id", -1)) != int(self._task_id)
            or int(getattr(manifest, "round_id", -1)) != int(round_id)
            or int(getattr(manifest, "attempt", -1)) != int(attempt)
            or int(getattr(manifest, "shard_index", 0)) != self._shard_index
        ):
            self._record_da_availability(True)
            return "mismatch", transcript_status
        # A manifest that lists NOTHING is not a published round: an empty
        # entries list satisfied every per-entry check vacuously and scored
        # the da dimension "ok" with no data available at all.
        if manifest.entry("transcript") is None or manifest.entry("checkpoint") is None:
            self._record_da_availability(True)
            return "mismatch", transcript_status
        checkpoint_cid = proposal.get("checkpoint_cid", "")
        if isinstance(checkpoint_cid, bytes):
            checkpoint_cid = checkpoint_cid.decode("utf-8", errors="replace")
        if str(manifest.entry("checkpoint").cid) != str(checkpoint_cid):
            return "mismatch", transcript_status
        for entry in manifest.entries:
            if entry.kind != "transcript":
                continue
            try:
                payload = self._da_fetcher.fetch(
                    entry_key(
                        self._task_id,
                        round_id,
                        attempt,
                        "transcript",
                        "transcript.json",
                        shard_index=self._shard_index,
                    )
                )
            except Exception:
                self._record_da_availability(False)
                return "unverified", transcript_status
            if hashlib.sha256(payload).hexdigest() != entry.sha256:
                self._record_da_availability(True)
                return "mismatch", transcript_status
            if len(payload) != int(entry.size):
                self._record_da_availability(True)
                return "mismatch", transcript_status
            transcript_status = self._check_transcript_root(
                payload, proposal, round_id=round_id, attempt=attempt
            )
        # Checkpoint (single object OR chunked): every stored byte is
        # hash-verified — per-part sha256 for chunked payloads, then the
        # reassembled whole against the "checkpoint" entry.
        if manifest.entry("checkpoint") is not None:
            _payload, checkpoint_status = self._fetch_manifest_checkpoint(
                manifest, round_id, attempt
            )
            if checkpoint_status == "unavailable":
                self._record_da_availability(False)
                return "unverified", transcript_status
            if checkpoint_status == "mismatch":
                self._record_da_availability(True)
                return "mismatch", transcript_status
        self._record_da_availability(True)
        return "ok", transcript_status

    def _fetch_manifest_checkpoint(
        self, manifest: Any, round_id: int, attempt: int
    ) -> tuple[bytes | None, str]:
        return fetch_manifest_checkpoint(
            self._da_fetcher,
            manifest,
            task_id=self._task_id,
            round_id=round_id,
            attempt=attempt,
            shard_index=self._shard_index,
        )

    def _check_transcript_root(
        self,
        payload: bytes,
        proposal: dict[str, Any],
        *,
        round_id: int,
        attempt: int,
    ) -> str:
        """Transcript-root binding check over the VERIFIED payload bytes."""
        from .da_publisher import TRANSCRIPT_BINDING

        try:
            transcript = json.loads(payload.decode("utf-8"))
        except Exception:
            return "unverified"
        if not isinstance(transcript, dict):
            return "unverified"
        if transcript.get("binding") != TRANSCRIPT_BINDING:
            return "unverified"  # legacy transcript: root is not byte-bound
        declared_root = _as_bytes32(proposal.get("transcript_root"))
        actual_root = hashlib.blake2b(payload, digest_size=32).digest()
        if actual_root != declared_root:
            return "mismatch"
        # The payload SAYS which round it describes — check it, and check
        # the facts it restates against the on-chain proposal. A byte-bound
        # root proves only "the leader hashed this payload"; a replayed
        # earlier transcript hashes to itself just as well.
        if (
            int(transcript.get("task_id", -1)) != int(self._task_id)
            or int(transcript.get("round_id", -1)) != int(round_id)
            or int(transcript.get("attempt", -1)) != int(attempt)
            or int(transcript.get("shard_index", 0)) != self._shard_index
        ):
            return "mismatch"
        for transcript_field, proposal_key in (
            ("participant_root", "participant_root"),
            ("aggregate_sketch_hash", "aggregate_sketch_hash"),
        ):
            declared = transcript.get(transcript_field)
            if declared is None:
                continue
            try:
                if bytes.fromhex(str(declared)) != _as_bytes32(
                    proposal.get(proposal_key)
                ):
                    return "mismatch"
            except ValueError:
                return "mismatch"
        return "ok"

    def _record_da_availability(self, available: bool) -> None:
        backend = str(getattr(self._da_fetcher, "backend_name", "verifier-da"))
        self._ops_report.set_mapping_value(
            "object_store_available", f"verifier:da:{backend}", int(available)
        )

    def check_round(self) -> VerifierVerdict | None:
        """Recompute the checkable dimensions for the current round. Returns
        ``None`` when the round is not in ``Attesting`` (nothing to do)."""
        state = self._chain.get_round(self._task_id)
        if not state or state.get("phase") != "Attesting" or not state.get("proposal"):
            return None
        round_id = int(state["round_id"])
        attempt = int(state["attempt"])
        proposal = dict(state["proposal"])
        proposal_hash = bytes(self._chain.get_proposal_binding_hash(self._task_id))

        dimensions: dict[str, str] = {"transcript_root": "unverified"}

        participants = list(self._chain.get_round_participants(self._task_id))
        openings = dict(self._chain.get_round_openings(self._task_id))

        # --- sketch dimension (the strong, chain-recomputable one) --------
        if participants:
            total: list[int] | None = None
            for account in participants:
                record = openings.get(str(account))
                if record is None or (
                    int(record.get("round_id", round_id)) != round_id
                    or int(record.get("attempt", attempt)) != attempt
                ):
                    total = None
                    break
                sketch = [int(value) for value in record.get("sketch", [])]
                if not sketch:
                    total = None
                    break
                if total is None:
                    total = list(sketch)
                elif len(total) != len(sketch):
                    total = None
                    break
                else:
                    total = [wrap_i128(a + b) for a, b in zip(total, sketch)]
            if total:
                expected = aggregate_sketch_hash(total)
                declared = _as_bytes32(proposal.get("aggregate_sketch_hash"))
                dimensions["sketch"] = "ok" if expected == declared else "mismatch"
            else:
                dimensions["sketch"] = "unverified"
        else:
            # Legacy V2.0 rounds (or pre-close_openings proposals): no
            # frozen on-chain participant set, nothing to recompute.
            dimensions["sketch"] = "unverified"

        # --- participant_root dimension (advisory only) --------------------
        # LOW-16: a real mismatch is recorded as "mismatch" (distinct from
        # "unverified"), but it stays ADVISORY: legacy aggregators derive
        # participant_root from gRPC worker-id strings, so a mismatch is not
        # proof of misbehaviour and is excluded from the approve verdict below.
        if participants:
            canonical = participant_root_from_accounts(participants)
            declared = _as_bytes32(proposal.get("participant_root"))
            dimensions["participant_root"] = (
                "ok" if canonical == declared else "mismatch"
            )
        else:
            dimensions["participant_root"] = "unverified"

        # --- DA dimension (M6: dual-layer data availability) ----------------
        # The transcript_root dimension rides along: verifiable when the
        # manifest-bound transcript payload declares the byte-binding.
        if self._da_fetcher is not None:
            da_status, transcript_status = self._check_da(round_id, attempt, proposal)
            dimensions["da"] = da_status
            if transcript_status != "unverified":
                dimensions["transcript_root"] = transcript_status
        else:
            dimensions["da"] = "unverified"

        # The participant_root dimension is ADVISORY (spec 13): legacy
        # aggregators derive it from gRPC worker-id strings, so a mismatch is
        # not proof of misbehaviour and must never reject a round by itself.
        # It is reported as ok/mismatch for observability but excluded from
        # the binding verdict.
        verified = [
            value
            for dim, value in dimensions.items()
            if value != "unverified" and dim != "participant_root"
        ]
        if not verified:
            approve: bool | None = None  # abstain
        else:
            approve = all(value == "ok" for value in verified)
        # Production (the default) and any configured independent store:
        # must not attest to what it cannot fetch — abstain and log.
        if (
            (self._da_fetcher is not None or self._require_da)
            and dimensions["da"] == "unverified"
            and approve is True
        ):
            approve = None
            print(
                json.dumps(
                    {
                        "event": "verifier_da_unverifiable_abstain",
                        "task_id": self._task_id,
                        "round_id": round_id,
                        "attempt": attempt,
                    }
                ),
                flush=True,
            )
        return VerifierVerdict(
            task_id=self._task_id,
            round_id=round_id,
            attempt=attempt,
            proposal_hash=proposal_hash,
            approve=approve,
            dimensions=dimensions,
        )

    def evaluate_loss_delta(
        self, expect: tuple[int, int] | None = None
    ) -> tuple[int, bytes] | None:
        """Spec 14: evaluate the proposed checkpoint's validation-loss delta
        (milli-units, positive = loss went down) on the pinned validation
        set, returning ``(loss_delta_milli, validation_set_hash)``.

        Data plane: the v2 DA checkpoint (``da_checkpoint.RoundCheckpoint``)
        carries the accumulated + per-round delta vectors; the payload is
        fetched from the INDEPENDENT store and hash-verified against the
        proposal's ``da_manifest_hash`` chain before it is trusted. Returns
        ``None`` (no report) when no evaluator is configured
        (``VERIFIER_EVAL_MODEL`` unset), no DA store is configured, the
        checkpoint is v1 metadata-only, or anything fails to fetch/verify —
        the loss report is best-effort and never blocks the vote path."""
        target = self._loss_eval_target(expect)
        if target is None:
            return None
        return self._evaluate_target(target)

    def _loss_eval_target(
        self, expect: tuple[int, int] | None
    ) -> dict[str, Any] | None:
        """Chain-side half of the loss evaluation (caller's thread only).

        Reads and validates the round, and returns what the chain-free
        :meth:`_evaluate_target` needs, or ``None`` when there is nothing to
        report. All chain reads happen here: the RPC client is not safe to
        share with the background evaluation thread."""
        if self._loss_evaluator is None or self._da_fetcher is None:
            return None
        state = self._chain.get_round(self._task_id)
        # The report window is Attesting (pre-vote) or Finalized (a
        # post-vote fallback after this vote completed quorum); the
        # proposal is retained in both.
        if (
            not state
            or state.get("phase") not in ("Attesting", "Finalized")
            or not state.get("proposal")
        ):
            return None
        # The state is RE-READ after the vote, so the chain may already have
        # moved on (a rotated attempt, or the next round). Reporting the
        # checkpoint we just fetched against the caller's round_id would
        # attribute ANOTHER round's loss to this one — and the chain's
        # first-report-pins rule would make that the committee's answer.
        if expect is not None and (
            int(state.get("round_id", -1)) != int(expect[0])
            or int(state.get("attempt", -1)) != int(expect[1])
        ):
            return None
        proposal = dict(state["proposal"])
        declared = _as_bytes32(proposal.get("da_manifest_hash"))
        if declared == b"\x00" * 32:
            return None
        if self._shard_index:
            self._task_num_shards()  # prime the chain-read cache here
        raw_epoch = state.get("task_epoch")
        return {
            "round_id": int(state["round_id"]),
            "attempt": int(state["attempt"]),
            "declared": declared,
            "phase_deadline": state.get("phase_deadline"),
            "epoch": int(raw_epoch) if raw_epoch is not None else None,
        }

    def _evaluate_target(self, target: dict[str, Any]) -> tuple[int, bytes] | None:
        """DA fetch + model evaluation. Touches no chain client, so it may
        run on the background evaluation thread."""
        checkpoint = self._fetch_verified_checkpoint(
            target["round_id"],
            target["attempt"],
            target["declared"],
            epoch=target.get("epoch"),
        )
        if checkpoint is None:
            return None
        try:
            return self._loss_evaluator.evaluate(checkpoint)
        except Exception as exc:  # noqa: BLE001 - never block the vote path
            print(
                json.dumps(
                    {
                        "event": "verifier_loss_eval_error",
                        "task_id": self._task_id,
                        "round_id": target["round_id"],
                        "attempt": target["attempt"],
                        "error": str(exc),
                    }
                ),
                flush=True,
            )
            return None

    def _fetch_verified_checkpoint(
        self,
        round_id: int,
        attempt: int,
        declared_manifest_hash: bytes,
        *,
        epoch: int | None = None,
    ) -> Any | None:
        return fetch_verified_checkpoint(
            self._da_fetcher,
            task_id=self._task_id,
            round_id=round_id,
            attempt=attempt,
            shard_index=self._shard_index,
            manifest_hash=declared_manifest_hash,
            num_shards=self._task_num_shards() if self._shard_index else 0,
            epoch=epoch,
        )

    def _window_is_this_shards(self, checkpoint: Any) -> bool:
        return checkpoint_window_is_shards(
            checkpoint, self._shard_index, self._task_num_shards()
        )

    def _task_num_shards(self) -> int:
        """The task's shard count from chain state (0 when unavailable)."""
        if self._num_shards is None:
            self._num_shards = 0
            getter = getattr(self._chain, "get_task", None)
            if callable(getter):
                try:
                    task = getter(self._task_id) or {}
                    self._num_shards = int(task.get("num_shards", 0) or 0)
                except Exception:  # noqa: BLE001 - best effort, never blocks
                    self._num_shards = 0
        return self._num_shards

    def run_once(self) -> VerifierVerdict | None:
        """One idempotent pass: check the round and submit the vote (at most
        once per round attempt; abstentions submit nothing). When the
        loss-delta evaluation yields a value (checkpoint loss evaluation
        enabled and a v2 DA checkpoint is fetchable), an approving verifier
        also submits a ``report_round_loss`` — before its vote, while the
        round is still inside the chain's report window."""
        verdict = self.check_round()
        if verdict is None or verdict.approve is None:
            return verdict
        key = (verdict.round_id, verdict.attempt)
        if key in self._voted:
            return verdict
        # Report the loss BEFORE voting when it fits in a bounded budget.
        # The chain accepts a report only while the round is live-Attesting
        # or its outcome is still Finalized, and this vote may itself
        # complete quorum and finalize the round — after which the
        # permissionless operator settles it on its next pass and the window
        # closes. Evaluating after the vote therefore raced settlement: under
        # load the report was silently refused and never retried (nightly
        # shard-ranges smoke, 2026-09-22). The wait is time-boxed so a slow
        # evaluation can never hold the vote past the Attesting deadline; it
        # then falls back to reporting after the vote.
        retry_report, deferred = (
            self._prevote_loss_report(key) if verdict.approve else (False, None)
        )
        try:
            vote_result = self._chain.attest_round(
                self._task_id, verdict.proposal_hash, verdict.approve
            )
        except Exception as exc:  # noqa: BLE001
            # A DETERMINISTIC rejection (we already voted — e.g. after a
            # restart — or we are not on the committee) will fail identically
            # every pass. Record the attempt as voted so the daemon stops
            # resubmitting a doomed extrinsic each cycle, and let the
            # loss-report branch below run for an already-cast approval.
            message = str(exc).lower()
            if any(
                marker in message
                for marker in ("duplicateattestation", "notcommitteemember")
            ):
                self._voted.add(key)
            raise
        if verdict.dimensions.get("sketch") == "mismatch":
            self._ops_report.increment("sketch_mismatches")
        # The in-memory backend reports the exact transition. Production RPC
        # returns an extrinsic hash, so its authoritative challenge counter is
        # left to an event indexer rather than inferred from racy post-state.
        if not verdict.approve and vote_result == "challenged":
            self._ops_report.increment("round_challenges")
        if deferred is not None:
            # The evaluation outlived its pre-vote budget: wait up to a
            # bounded post-vote timeout so a wedged evaluator cannot hang the
            # verifier daemon indefinitely.
            from concurrent.futures import TimeoutError as FutureTimeout

            try:
                evaluation = deferred.result(timeout=self._postvote_timeout)
            except FutureTimeout:
                self._inflight_eval = deferred
                print(
                    json.dumps(
                        {
                            "event": "verifier_loss_report_timeout",
                            "task_id": self._task_id,
                            "round_id": key[0],
                            "attempt": key[1],
                            "timeout_seconds": round(self._postvote_timeout, 3),
                        }
                    ),
                    flush=True,
                )
            except Exception as exc:  # noqa: BLE001 - never crash after voting
                self._inflight_eval = None
                print(
                    json.dumps(
                        {
                            "event": "verifier_loss_eval_error",
                            "task_id": self._task_id,
                            "round_id": key[0],
                            "attempt": key[1],
                            "error": str(exc)[:200],
                        }
                    ),
                    flush=True,
                )
            else:
                self._inflight_eval = None
                if evaluation is not None:
                    self._submit_loss_report(key, evaluation)
        elif retry_report:
            # Fallback only: the pre-vote submission itself failed.
            self._report_round_loss(key)
        self._voted.add(key)
        # Bounded memory across long runs.
        if len(self._voted) > 1024:
            self._voted = set(sorted(self._voted)[-512:])
        if len(self._loss_reported) > 1024:
            self._loss_reported = set(sorted(self._loss_reported)[-512:])
        return verdict

    def _report_round_loss(self, key: tuple[int, int]) -> bool:
        """Best-effort committee loss report for one round attempt.

        Never raises: the report must not block the vote path. Returns
        ``True`` only when the SUBMISSION failed, i.e. a retry could still
        help; an absent evaluation (no evaluator, v1 checkpoint, DA failure)
        or an accepted/duplicate report returns ``False``."""
        if key in self._loss_reported or not hasattr(
            self._chain, "report_round_loss"
        ):
            return False
        evaluation = self.evaluate_loss_delta(expect=key)
        if evaluation is None:
            return False
        return self._submit_loss_report(key, evaluation)

    def _prevote_loss_report(self, key: tuple[int, int]) -> tuple[bool, Any | None]:
        """Evaluate and report within the pre-vote budget.

        Returns ``(retry_after_vote, deferred_future)``: a future when the
        evaluation is still running at the budget (the caller votes, then
        finishes the report), ``retry_after_vote`` when the submission
        failed transiently."""
        if key in self._loss_reported or not hasattr(
            self._chain, "report_round_loss"
        ):
            return False, None
        if type(self).evaluate_loss_delta is not RoundVerifier.evaluate_loss_delta:
            # A subclass replaced the evaluation hook: honour it as-is
            # (synchronously — its thread safety is unknown).
            return self._report_round_loss(key), None
        if self._inflight_eval is not None and not self._inflight_eval.done():
            # A previous post-vote evaluation is still wedged on the single
            # worker thread; skip enqueueing more work until it drains.
            return False, None
        self._inflight_eval = None
        target = self._loss_eval_target(key)
        if target is None:
            return False, None
        budget = self._prevote_budget_seconds(target.get("phase_deadline"))
        if self._eval_executor is None:
            from concurrent.futures import ThreadPoolExecutor

            self._eval_executor = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="verifier-loss-eval"
            )
        future = self._eval_executor.submit(self._evaluate_target, target)
        self._inflight_eval = future
        from concurrent.futures import TimeoutError as FutureTimeout

        try:
            evaluation = future.result(timeout=budget)
        except FutureTimeout:
            self._ops_report.increment("loss_reports_deferred")
            print(
                json.dumps(
                    {
                        "event": "verifier_loss_report_deferred",
                        "task_id": self._task_id,
                        "round_id": key[0],
                        "attempt": key[1],
                        "budget_seconds": round(budget, 3),
                    }
                ),
                flush=True,
            )
            return False, future
        self._inflight_eval = None
        if evaluation is None:
            return False, None
        return self._submit_loss_report(key, evaluation), None

    def _prevote_budget_seconds(self, phase_deadline: Any) -> float:
        """How long the vote may wait for the pre-vote loss report: the
        configured cap, further limited to the Attesting time left minus
        ``vote_safety_blocks`` (room for the report and vote inclusions)
        when the chain exposes its block height."""
        budget = self._prevote_budget
        height_reader = getattr(self._chain, "get_block_number", None)
        if isinstance(phase_deadline, int) and callable(height_reader):
            try:
                now = int(height_reader())
            except Exception:  # noqa: BLE001 - unknown height: keep the cap
                return budget
            spare = int(phase_deadline) - now - self._vote_safety_blocks
            budget = min(budget, max(0, spare) * self._block_time)
        return budget

    def _submit_loss_report(
        self, key: tuple[int, int], evaluation: tuple[int, bytes]
    ) -> bool:
        """Submit one evaluated report; ``True`` when a retry could help."""
        if key in self._loss_reported:
            return False
        loss_delta_milli, validation_set_hash = evaluation
        try:
            self._chain.report_round_loss(
                self._task_id,
                key[0],
                int(loss_delta_milli),
                validation_set_hash,
            )
        except Exception as exc:  # noqa: BLE001 - never block the vote path
            message = str(exc).lower()
            if "duplicatelossreport" in message:
                self._loss_reported.add(key)  # already on chain (restart)
                return False
            print(
                json.dumps(
                    {
                        "event": "verifier_loss_report_error",
                        "task_id": self._task_id,
                        "round_id": key[0],
                        "attempt": key[1],
                        "error": str(exc)[:200],
                    }
                ),
                flush=True,
            )
            return True
        self._loss_reported.add(key)
        self._ops_report.increment("loss_reports_submitted")
        return False


def fetch_manifest_checkpoint(
    fetcher: Any,
    manifest: Any,
    *,
    task_id: int,
    round_id: int,
    attempt: int,
    shard_index: int,
) -> tuple[bytes | None, str]:
    """Fetch + hash-verify a DA manifest's checkpoint payload.

    Returns ``(payload, "ok")``, ``(None, "unavailable")`` (fetch
    failure — the store may be syncing) or ``(None, "mismatch")``
    (bytes present but hashes disagree — a DA fault). Chunked payloads
    (kind ``"chunks"``, cids in lexicographic reassembly order) are
    verified part-by-part before the whole is checked against the
    ``"checkpoint"`` entry."""
    from .da_checkpoint import MAX_CHECKPOINT_BYTES
    from .da_manifest import entry_key

    entry = manifest.entry("checkpoint")
    if entry is None:
        return None, "unavailable"
    chunk_entries = sorted(
        (e for e in manifest.entries if e.kind == "chunks"),
        key=lambda e: e.cid,
    )
    # Leader-declared sizes are checked against the local resource bound
    # BEFORE fetching; an over-cap checkpoint is not evaluable here, so the
    # verifier abstains ("unavailable") rather than scoring a DA fault.
    if int(entry.size) > MAX_CHECKPOINT_BYTES or (
        sum(int(chunk.size) for chunk in chunk_entries) > MAX_CHECKPOINT_BYTES
    ):
        return None, "unavailable"
    if chunk_entries:
        parts: list[bytes] = []
        for chunk in chunk_entries:
            try:
                part = fetcher.fetch(
                    entry_key(
                        task_id,
                        round_id,
                        attempt,
                        "chunks",
                        chunk.cid,
                        shard_index=shard_index,
                    )
                )
            except Exception:
                return None, "unavailable"
            if hashlib.sha256(part).hexdigest() != chunk.sha256:
                return None, "mismatch"
            if len(part) != int(chunk.size):
                return None, "mismatch"
            parts.append(part)
        payload = b"".join(parts)
    else:
        try:
            payload = fetcher.fetch(
                entry_key(
                    task_id,
                    round_id,
                    attempt,
                    "checkpoint",
                    "checkpoint.json",
                    shard_index=shard_index,
                )
            )
        except Exception:
            return None, "unavailable"
    if hashlib.sha256(payload).hexdigest() != entry.sha256:
        return None, "mismatch"
    if len(payload) != int(entry.size):
        return None, "mismatch"
    return payload, "ok"


def checkpoint_window_is_shards(
    checkpoint: Any, shard_index: int, num_shards: int
) -> bool:
    """Does a shard round's checkpoint declare ITS OWN coordinate window?

    The slice width is derived from the checkpoint's own ``vector_length``
    and the task's shard count; the last shard's window may be shorter (the
    tail is clamped, not padded). ``num_shards <= 0`` means unknown: a
    declared, in-range window is then the strongest check available."""
    length = int(getattr(checkpoint, "window_length", 0) or 0)
    offset = int(getattr(checkpoint, "window_offset", 0) or 0)
    vector_length = int(getattr(checkpoint, "vector_length", 0) or 0)
    if length <= 0 or offset < 0 or (vector_length and offset + length > vector_length):
        return False
    if num_shards <= 0 or not vector_length:
        return True
    slice_width = -(-vector_length // num_shards)  # ceil
    expected_offset = int(shard_index) * slice_width
    expected_length = min(slice_width, max(0, vector_length - expected_offset))
    return offset == expected_offset and length == expected_length


def fetch_verified_checkpoint(
    fetcher: Any,
    *,
    task_id: int,
    round_id: int,
    attempt: int,
    shard_index: int,
    manifest_hash: bytes,
    num_shards: int = 0,
    epoch: int | None = None,
) -> Any | None:
    """Fetch one round's DA checkpoint through the chain-anchored hash chain.

    The manifest's blake2b must equal the proposal's ``da_manifest_hash``,
    and the payload's sha256/size must match the manifest entry. A non-zero
    shard's checkpoint must declare exactly its own coordinate window.
    Returns ``None`` on any failure: callers treat that as unavailable,
    never as evidence either way."""
    from .da_checkpoint import RoundCheckpoint
    from .da_manifest import DataAvailabilityManifest, manifest_key

    try:
        raw = fetcher.fetch(
            manifest_key(task_id, round_id, attempt, shard_index=shard_index)
        )
    except Exception:
        return None
    if hashlib.blake2b(raw, digest_size=32).digest() != bytes(manifest_hash):
        return None
    try:
        manifest = DataAvailabilityManifest.from_json(raw)
    except Exception:
        return None
    if (
        int(getattr(manifest, "task_id", -1)) != int(task_id)
        or int(getattr(manifest, "round_id", -1)) != int(round_id)
        or int(getattr(manifest, "attempt", -1)) != int(attempt)
        or int(getattr(manifest, "shard_index", 0)) != int(shard_index)
    ):
        return None
    if epoch is not None and int(getattr(manifest, "epoch", -1)) != int(epoch):
        return None
    payload, status = fetch_manifest_checkpoint(
        fetcher,
        manifest,
        task_id=task_id,
        round_id=round_id,
        attempt=attempt,
        shard_index=shard_index,
    )
    if status != "ok" or payload is None:
        return None
    try:
        checkpoint = RoundCheckpoint.from_json(payload)
    except Exception:
        return None
    # Per-shard rounds (phase 5): the (hash-chain-verified) checkpoint must
    # belong to THIS task, epoch, and shard's round; from_json already enforced
    # the window-confinement invariant on windowed payloads. Confinement is
    # only enforced on payloads that DECLARE a window, so a shard round could
    # publish an unwindowed (or foreign-range) checkpoint and move
    # coordinates belonging to other shards: require the window, and require
    # it to be THIS shard's slice.
    if (
        int(getattr(checkpoint, "task_id", -1)) != int(task_id)
        or int(getattr(checkpoint, "shard_index", 0)) != int(shard_index)
        or int(getattr(checkpoint, "epoch", -1)) != int(getattr(manifest, "epoch", -1))
    ):
        return None
    if epoch is not None and int(getattr(checkpoint, "epoch", -1)) != int(epoch):
        return None
    if int(shard_index) and not checkpoint_window_is_shards(
        checkpoint, int(shard_index), int(num_shards)
    ):
        return None
    return checkpoint


def _as_bytes32(value: Any) -> bytes:
    """Normalize a 32-byte hash from hex string / int list / bytes."""
    if value is None:
        return b"\x00" * 32
    if isinstance(value, str):
        return bytes.fromhex(value.removeprefix("0x"))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return bytes(bytearray(int(b) & 0xFF for b in value))
