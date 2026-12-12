"""End-to-end invariants for the FL protocol-v4 payload pipeline."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest

grpc = pytest.importorskip("grpc")

from flchain_fl.aggregator import (  # noqa: E402
    AggregatorGrpcServer,
    AggregatorWorkerService,
    WorkerDataPlaneV2Service,
)
from flchain_fl._encoding import vector_prepare_digest, worker_registration_digest  # noqa: E402
from flchain_fl.chain_client import InMemoryChainClient  # noqa: E402
from flchain_fl.payload_manifest import (  # noqa: E402
    PAYLOAD_PROTOCOL_VERSION,
    build_payload_manifest,
    verify_payload_chunk,
)
from flchain_fl.prepared_payload import PreparedPayloadStore  # noqa: E402
from flchain_fl.proto import flchain_pb2, worker_pb2  # noqa: E402
from flchain_fl.secure_agg import DHMaskingProtocol  # noqa: E402
from flchain_fl.sketch import chunk_vector  # noqa: E402
from flchain_fl.worker import (  # noqa: E402
    AggregatorClient,
    _build_v2_update_metadata,
)


try:
    from flchain_fl._substrate import Keypair as _Keypair
except ImportError:  # pragma: no cover - substrate extra not installed
    _Keypair = None

_KEYPAIRS: dict[bytes, object] = {}


def _chain_key(uri: str, fallback: bytes) -> bytes:
    if _Keypair is None:
        return fallback
    keypair = _Keypair.create_from_uri(uri)
    _KEYPAIRS[bytes(keypair.public_key)] = keypair
    return bytes(keypair.public_key)


def _registration_signer(chain_key: bytes):
    keypair = _KEYPAIRS.get(bytes(chain_key))
    if keypair is None:
        pytest.skip("signed worker registration requires substrateinterface")
    return keypair.sign


TASK_ID = 41
EPOCH = 7
SHARD = 0
WORKER_ID = "worker-v4"
CHAIN_KEY = _chain_key("//WorkerV4", b"\x91" * 32)
KEY_A = _chain_key("//WorkerA", b"\x61" * 32)
KEY_B = _chain_key("//WorkerB", b"\x62" * 32)
UPDATE_ROOT = b"\xA5" * 32
VALUES = [7, -11, 19, 23]


class RpcAbort(RuntimeError):
    def __init__(self, code, details):
        super().__init__(details)
        self.code = code
        self.details = details


class FakeContext:
    def __init__(self, metadata=()):
        self.metadata = metadata

    def abort(self, code, details):
        raise RpcAbort(code, details)

    def invocation_metadata(self):
        return self.metadata


class CountingSigner:
    public_key = b"\xC7" * 32

    def __init__(self) -> None:
        self.signed: list[bytes] = []

    def sign(self, digest: bytes) -> bytes:
        self.signed.append(bytes(digest))
        return hashlib.sha256(b"v4-test-signature" + digest).digest() * 2


def _register(
    service: AggregatorWorkerService,
    worker_id: str = WORKER_ID,
    *,
    epoch: int = EPOCH,
    chain_key: bytes = CHAIN_KEY,
    signer=None,
):
    request = worker_pb2.WorkerRegisterRequest(
        worker_id=worker_id,
        epoch=epoch,
        chain_pubkey=chain_key,
        chain_shard_index=SHARD,
        capability=flchain_pb2.WorkerCapability(
            worker_id=worker_id,
            max_concurrent_shards=1,
            active=True,
        ),
    )
    request.registration_signature = bytes(
        _registration_signer(chain_key)(worker_registration_digest(request))
    )
    return service.Register(request, FakeContext())


def _prepare_request(
    *,
    worker_id: str = WORKER_ID,
    dh_key: bytes = b"\x31" * 32,
    vector_length: int = len(VALUES),
    total_chunks: int = 2,
):
    return worker_pb2.VectorPrepareRequest(
        worker_id=worker_id,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        dh_public_key=dh_key,
        vector_length=vector_length,
        total_chunks=total_chunks,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
    )


def _prepare(service, request):
    record = service._workers_by_epoch[int(request.epoch)][request.worker_id]
    genesis = bytes(service._chain_reader.get_genesis_hash())
    signature = _registration_signer(record.chain_pubkey)(vector_prepare_digest(request, genesis))
    return service.PrepareVectorUpload(request, FakeContext([
        ("flchain-vector-prepare-genesis-bin", genesis),
        ("flchain-vector-prepare-signature-bin", bytes(signature)),
    ]))


def _new_chain(*chain_keys: bytes) -> InMemoryChainClient:
    chain = InMemoryChainClient()
    chain.create_task(TASK_ID, "0x" + "12" * 32)
    chain.task_assignments[TASK_ID] = [
        {"worker_id": key, "shard_index": SHARD} for key in chain_keys
    ]
    return chain


def _commit_payload(
    chain: InMemoryChainClient,
    *,
    manifest,
    chunks: tuple[bytes, ...],
    worker_id: str = WORKER_ID,
    chain_key: bytes = CHAIN_KEY,
    update_root: bytes = UPDATE_ROOT,
    masked_payload_hash: bytes | None = None,
) -> None:
    chain.submit_commitment(
        TASK_ID,
        {
            "worker_id": worker_id,
            "worker": chain_key,
            "epoch": EPOCH,
            "shard_index": SHARD,
            "update_root": update_root,
            "masked_payload_hash": masked_payload_hash
            or hashlib.sha256(b"".join(chunks)).digest(),
            "vector_meta": {
                "vector_len": len(VALUES),
                "chunk_count": len(chunks),
                "payload_root": manifest.root,
            },
        },
    )


def _strict_pipeline(*, masked_payload_hash: bytes | None = None):
    chunks = tuple(chunk_vector(VALUES, chunk_size=2))
    manifest = build_payload_manifest(
        chunks,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        vector_len=len(VALUES),
    )
    chain = _new_chain(CHAIN_KEY)
    signer = CountingSigner()
    service = AggregatorWorkerService(
        min_steps=1,
        secure_agg_protocol="dh",
        chain_reader=chain,
        require_payload_commitment=True,
        receipt_signer=signer,
    )
    service.set_receipt_context(
        TASK_ID, 1, 0, shard_index=SHARD, task_epoch=EPOCH
    )
    _register(service)
    prepared = _prepare(service, _prepare_request())
    assert prepared.ready
    _commit_payload(
        chain,
        manifest=manifest,
        chunks=chunks,
        masked_payload_hash=masked_payload_hash,
    )
    return service, signer, chunks, manifest


def _chunk_request(chunks, manifest, index: int):
    return worker_pb2.GradientChunkRequest(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        chunk_index=index,
        masked_chunk=chunks[index],
        payload_hash=hashlib.sha256(chunks[index]).digest(),
        commitment_ref=UPDATE_ROOT,
        total_chunks=len(chunks),
        vector_length=len(VALUES),
        payload_root=manifest.root,
        payload_proof=manifest.proof(index),
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
    )


def _stored_chunks(service: AggregatorWorkerService):
    return (
        service._chunks_by_round.get((TASK_ID, EPOCH), {})
        .get(WORKER_ID, {})
    )


def _prepared_payload(chunks: tuple[bytes, ...]):
    manifest = build_payload_manifest(
        chunks,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        vector_len=len(VALUES),
    )
    return {
        "protocol_version": PAYLOAD_PROTOCOL_VERSION,
        "cohort_hash": b"\xD4" * 32,
        "payload_root": manifest.root,
        "masked_payload_hash": hashlib.sha256(b"".join(chunks)).digest(),
        "chunks": chunks,
        "payload_hashes": tuple(manifest.chunk_hashes),
        "payload_proofs": tuple(
            tuple(manifest.proof(index)) for index in range(len(chunks))
        ),
        "stream_hashes": {},
        "vector_length": len(VALUES),
        "total_chunks": len(chunks),
    }


def test_prepare_payload_and_chain_metadata_bind_exact_masked_chunks(monkeypatch):
    monkeypatch.delenv("AGGREGATOR_AUTH_TOKEN", raising=False)
    mask_calls = []

    def _identity_mask(
        values,
        worker_id,
        private_key,
        own_public_key,
        peer_public_keys,
        round_id,
        **kwargs,
    ):
        # The general Python CI job intentionally does not install the Rust
        # privacy wheel.  Inject only the crypto boundary here so this test can
        # exercise the complete prepare -> chunk -> manifest -> commitment
        # binding path there; the privacy-wheel job exercises the real Rust
        # mask stream with multi-worker cohorts in test_v2_closed_loop.py.
        mask_calls.append(
            (
                list(values),
                worker_id,
                bytes(private_key),
                bytes(own_public_key),
                dict(peer_public_keys),
                round_id,
                dict(kwargs),
            )
        )
        assert peer_public_keys == {}
        return list(values)

    monkeypatch.setattr(
        DHMaskingProtocol,
        "mask_vector",
        staticmethod(_identity_mask),
    )
    server = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        secure_agg_protocol="dh",
        receipt_signer=CountingSigner(),
    )
    port = server.start()
    client = AggregatorClient(
        f"127.0.0.1:{port}",
        secure_agg_protocol="dh",
        max_retries=0,
    )
    try:
        client.wait_until_ready(timeout=5)
        client.register_worker(
            WORKER_ID,
            EPOCH,
            chain_pubkey=CHAIN_KEY,
            chain_shard_index=SHARD,
            registration_signer=_registration_signer(CHAIN_KEY),
        )
        prepared = client.prepare_v2_payload(
            worker_id=WORKER_ID,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD,
            quantized_values=VALUES,
            chunk_size=2,
            timeout=2,
            poll_interval=0.01,
        )
    finally:
        client.close()
        server.stop(0)

    # A real one-member DH cohort has no pairwise mask, but still runs the
    # production orchestration/chunking/manifest path rather than a metadata
    # fake.  The injected crypto boundary must have been invoked exactly once.
    assert len(mask_calls) == 1
    assert mask_calls[0][0] == VALUES
    assert mask_calls[0][1] == WORKER_ID
    assert mask_calls[0][4] == {}
    assert prepared["chunks"] == tuple(chunk_vector(VALUES, chunk_size=2))
    assert prepared["masked_payload_hash"] == hashlib.sha256(
        b"".join(prepared["chunks"])
    ).digest()
    assert prepared["payload_root"] != prepared["masked_payload_hash"]
    for index, chunk in enumerate(prepared["chunks"]):
        assert prepared["payload_hashes"][index] == hashlib.sha256(chunk).digest()
        assert verify_payload_chunk(
            root=prepared["payload_root"],
            chunk=chunk,
            proof=prepared["payload_proofs"][index],
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD,
            vector_len=len(VALUES),
            total_chunks=len(prepared["chunks"]),
            chunk_index=index,
        )

    metadata = _build_v2_update_metadata(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        quantized_values=VALUES,
        params_id=b"\xB2" * 32,
        salts=[bytes([index + 1]) * 16 for index in range(len(VALUES))],
        sketch_seed=b"\xE3" * 32,
        sketch_dim=2,
        chunk_size=2,
        prepared_payload=prepared,
    )
    commitment = metadata["commitment_metadata"]
    assert commitment["vector_meta"]["payload_root"] == prepared["payload_root"]
    assert commitment["vector_meta"]["chunk_count"] == len(prepared["chunks"])
    assert commitment["masked_payload_hash"] == prepared["masked_payload_hash"]


def test_strict_chain_binding_accepts_only_exact_root_hash_and_proof():
    service, signer, chunks, manifest = _strict_pipeline()

    first = service.SubmitGradientChunk(
        _chunk_request(chunks, manifest, 0), FakeContext()
    )
    second = service.SubmitGradientChunk(
        _chunk_request(chunks, manifest, 1), FakeContext()
    )

    assert first.accepted and second.accepted
    assert first.payload_root == manifest.root == second.payload_root
    assert first.protocol_version == PAYLOAD_PROTOCOL_VERSION
    assert sorted(_stored_chunks(service)) == [0, 1]
    assert len(signer.signed) == 2


@pytest.mark.parametrize(
    "mutation",
    [
        "root",
        "chunk_hash",
        "proof",
        "context",
        "index",
        "count",
        "update_root",
    ],
)
def test_strict_chain_binding_rejects_mutations_without_storage_or_receipt(mutation):
    service, signer, chunks, manifest = _strict_pipeline()
    request = _chunk_request(chunks, manifest, 0)

    if mutation == "root":
        changed_chunks = (b"changed-" + chunks[0], chunks[1])
        changed_manifest = build_payload_manifest(
            changed_chunks,
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD,
            vector_len=len(VALUES),
        )
        request.masked_chunk = changed_chunks[0]
        request.payload_hash = hashlib.sha256(changed_chunks[0]).digest()
        request.payload_root = changed_manifest.root
        del request.payload_proof[:]
        request.payload_proof.extend(changed_manifest.proof(0))
    elif mutation == "chunk_hash":
        request.masked_chunk = bytes(request.masked_chunk) + b"!"
    elif mutation == "proof":
        request.payload_proof[0] = bytes([request.payload_proof[0][0] ^ 1]) + bytes(
            request.payload_proof[0][1:]
        )
    elif mutation == "context":
        request.task_id += 1
    elif mutation == "index":
        request.chunk_index = 1
    elif mutation == "count":
        request.total_chunks += 1
    elif mutation == "update_root":
        request.commitment_ref = b"\xFF" * 32

    with pytest.raises(RpcAbort):
        service.SubmitGradientChunk(request, FakeContext())

    assert _stored_chunks(service) == {}
    assert signer.signed == []


def test_final_chunk_concat_hash_mismatch_is_not_stored_or_signed():
    service, signer, chunks, manifest = _strict_pipeline(
        masked_payload_hash=b"\xEE" * 32
    )
    service.SubmitGradientChunk(_chunk_request(chunks, manifest, 0), FakeContext())
    signed_before = list(signer.signed)

    with pytest.raises(RpcAbort) as excinfo:
        service.SubmitGradientChunk(
            _chunk_request(chunks, manifest, 1), FakeContext()
        )

    assert excinfo.value.code == grpc.StatusCode.FAILED_PRECONDITION
    assert sorted(_stored_chunks(service)) == [0]
    assert signer.signed == signed_before


def test_receipt_context_loss_after_chain_lookup_prevents_mutation():
    service, signer, chunks, manifest = _strict_pipeline()
    original = service._chain_reader.get_vector_commitment

    def invalidate_then_resolve(*args, **kwargs):
        service.invalidate_receipt_context(TASK_ID, shard_index=SHARD)
        return original(*args, **kwargs)

    service._chain_reader.get_vector_commitment = invalidate_then_resolve
    with pytest.raises(RpcAbort) as exc_info:
        service.SubmitGradientChunk(
            _chunk_request(chunks, manifest, 0), FakeContext()
        )
    assert exc_info.value.code == grpc.StatusCode.UNAVAILABLE
    assert _stored_chunks(service) == {}
    assert signer.signed == []


def test_receipt_signer_failure_prevents_mutation():
    service, signer, chunks, manifest = _strict_pipeline()

    def fail_sign(_digest):
        raise OSError("test signer unavailable")

    signer.sign = fail_sign
    with pytest.raises(RpcAbort) as exc_info:
        service.SubmitGradientChunk(
            _chunk_request(chunks, manifest, 0), FakeContext()
        )
    assert exc_info.value.code == grpc.StatusCode.UNAVAILABLE
    assert _stored_chunks(service) == {}


@pytest.mark.parametrize("tamper", ["chunk", "manifest"])
def test_prepared_payload_store_reopens_exactly_and_fails_closed(tmp_path, tamper):
    chunks = tuple(chunk_vector(VALUES, chunk_size=2))
    prepared = _prepared_payload(chunks)
    salts = [bytes([index + 1]) * 16 for index in range(len(VALUES))]
    directory = tmp_path / tamper
    store = PreparedPayloadStore(str(directory))
    path = Path(
        store.save(
            worker_id=WORKER_ID,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD,
            update_root=UPDATE_ROOT,
            quantized_values=VALUES,
            salts=salts,
            prepared_payload=prepared,
        )
    )
    loaded = store.load(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        payload_root=prepared["payload_root"],
    )
    reopened = PreparedPayloadStore(str(directory)).load(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        payload_root=prepared["payload_root"],
    )
    for candidate in (loaded, reopened):
        assert candidate["chunks"] == chunks
        assert candidate["payload_root"] == prepared["payload_root"]
        assert candidate["masked_payload_hash"] == prepared["masked_payload_hash"]
        assert candidate["payload_hashes"] == prepared["payload_hashes"]
        assert candidate["payload_proofs"] == prepared["payload_proofs"]
        assert candidate["quantized_values"] == VALUES
        assert candidate["salts"] == salts

    if tamper == "chunk":
        chunk_path = path / "chunks" / "00000000.bin"
        chunk_path.write_bytes(chunk_path.read_bytes() + b"tampered")
    else:
        manifest_path = path / "manifest.json"
        metadata = json.loads(manifest_path.read_text(encoding="utf-8"))
        metadata["masked_payload_hash"] = "00" * 32
        manifest_path.write_text(json.dumps(metadata), encoding="utf-8")

    with pytest.raises(ValueError, match="integrity validation"):
        PreparedPayloadStore(str(directory)).load_path(str(path))


@pytest.mark.parametrize(
    "mutation",
    [
        "payload_root_and_chunks",
        "update_root",
        "cohort_hash",
        "quantized_values",
        "salts",
        "stream_hashes",
    ],
)
def test_prepared_payload_store_rejects_second_payload_for_logical_round(
    tmp_path, mutation
):
    chunks = tuple(chunk_vector(VALUES, chunk_size=2))
    prepared = _prepared_payload(chunks)
    salts = [bytes([index + 1]) * 16 for index in range(len(VALUES))]
    directory = tmp_path / mutation
    first_store = PreparedPayloadStore(str(directory))
    first_path = Path(
        first_store.save(
            worker_id=WORKER_ID,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD,
            update_root=UPDATE_ROOT,
            quantized_values=VALUES,
            salts=salts,
            prepared_payload=prepared,
        )
    )

    # Simulate a process restart. An exact retry is idempotent and resolves to
    # the one logical-round directory rather than creating another payload.
    restarted = PreparedPayloadStore(str(directory))
    assert Path(
        restarted.save(
            worker_id=WORKER_ID,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD,
            update_root=UPDATE_ROOT,
            quantized_values=VALUES,
            salts=salts,
            prepared_payload=prepared,
        )
    ) == first_path

    retry_prepared = deepcopy(prepared)
    retry_update_root = UPDATE_ROOT
    retry_values = list(VALUES)
    retry_salts = list(salts)
    if mutation == "payload_root_and_chunks":
        changed_chunks = (b"changed-" + chunks[0], *chunks[1:])
        retry_prepared = _prepared_payload(changed_chunks)
    elif mutation == "update_root":
        retry_update_root = b"\xA6" * 32
    elif mutation == "cohort_hash":
        retry_prepared["cohort_hash"] = b"\xD5" * 32
    elif mutation == "quantized_values":
        retry_values[0] += 1
    elif mutation == "salts":
        retry_salts[0] = b"\xD6" * 16
    elif mutation == "stream_hashes":
        retry_prepared["stream_hashes"] = {"peer-b": b"\xD7" * 32}

    with pytest.raises(RuntimeError, match="differs from retry"):
        restarted.save(
            worker_id=WORKER_ID,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD,
            update_root=retry_update_root,
            quantized_values=retry_values,
            salts=retry_salts,
            prepared_payload=retry_prepared,
        )

    stored_directories = sorted(path for path in directory.iterdir() if path.is_dir())
    assert stored_directories == [first_path]
    assert restarted.load(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        payload_root=prepared["payload_root"],
    )["payload_root"] == prepared["payload_root"]
    if mutation == "payload_root_and_chunks":
        with pytest.raises(ValueError, match="requested context"):
            restarted.load(
                worker_id=WORKER_ID,
                task_id=TASK_ID,
                epoch=EPOCH,
                shard_index=SHARD,
                payload_root=retry_prepared["payload_root"],
            )


def test_prepare_waits_for_assigned_peers_then_freezes_keys_and_context():
    key_a, key_b = KEY_A, KEY_B
    chain = _new_chain(key_a, key_b)
    service = AggregatorWorkerService(
        min_steps=1,
        secure_agg_protocol="dh",
        chain_reader=chain,
        require_payload_commitment=True,
        receipt_signer=CountingSigner(),
    )
    service.set_receipt_context(
        TASK_ID, 1, 0, shard_index=SHARD, task_epoch=EPOCH
    )
    _register(service, "worker-a", chain_key=key_a, signer=_registration_signer(key_a))
    request_a = _prepare_request(worker_id="worker-a", dh_key=b"\x71" * 32)

    waiting_registration = _prepare(service, request_a)
    assert not waiting_registration.ready
    assert "register" in waiting_registration.message

    _register(service, "worker-b", chain_key=key_b, signer=_registration_signer(key_b))
    waiting_key = _prepare(service, request_a)
    assert not waiting_key.ready
    assert "DH key" in waiting_key.message

    request_b = _prepare_request(worker_id="worker-b", dh_key=b"\x72" * 32)
    ready_b = _prepare(service, request_b)
    ready_a = _prepare(service, request_a)
    assert ready_a.ready and ready_b.ready
    assert dict(ready_a.peer_public_keys) == {"worker-b": b"\x72" * 32}
    assert dict(ready_b.peer_public_keys) == {"worker-a": b"\x71" * 32}
    assert ready_a.cohort_hash == ready_b.cohort_hash

    rekeyed = deepcopy(request_a)
    rekeyed.dh_public_key = b"\x73" * 32
    with pytest.raises(RpcAbort) as excinfo:
        _prepare(service, rekeyed)
    assert excinfo.value.code == grpc.StatusCode.ALREADY_EXISTS

    with pytest.raises(RpcAbort) as excinfo:
        service.ShareKey(
            worker_pb2.KeyShareRequest(
                worker_id="worker-a",
                epoch=EPOCH,
                dh_public_key=b"\x73" * 32,
            ),
            FakeContext(),
        )
    assert excinfo.value.code == grpc.StatusCode.ALREADY_EXISTS

    changed_context = deepcopy(request_a)
    changed_context.vector_length += 1
    with pytest.raises(RpcAbort) as excinfo:
        _prepare(service, changed_context)
    assert excinfo.value.code == grpc.StatusCode.ALREADY_EXISTS


def test_stream_query_binds_root_version_and_reports_verified_bitmap():
    service, _signer, chunks, manifest = _strict_pipeline()
    dataplane = WorkerDataPlaneV2Service(service)
    token = "resume-v4"

    first_ack = dataplane.StreamGradientChunks(
        iter(
            [
                worker_pb2.ChunkFrame(
                    chunk=_chunk_request(chunks, manifest, 0),
                    sequence=0,
                    idempotency_token=token,
                )
            ]
        ),
        FakeContext(),
    )
    assert first_ack.payload_root == manifest.root
    assert first_ack.protocol_version == PAYLOAD_PROTOCOL_VERSION
    assert first_ack.verified_chunks_bitmap == b"\x01"

    query = worker_pb2.UploadQuery(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        idempotency_token=token,
        payload_root=manifest.root,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
    )
    partial = dataplane.QueryUpload(query, FakeContext())
    assert partial.known
    assert partial.last_sequence == 0
    assert partial.chunks_received == 1
    assert partial.payload_root == manifest.root
    assert partial.protocol_version == PAYLOAD_PROTOCOL_VERSION
    assert partial.verified_chunks_bitmap == b"\x01"

    second_ack = dataplane.StreamGradientChunks(
        iter(
            [
                worker_pb2.ChunkFrame(
                    chunk=_chunk_request(chunks, manifest, 1),
                    sequence=1,
                    idempotency_token=token,
                )
            ]
        ),
        FakeContext(),
    )
    assert second_ack.last_sequence == 1
    assert second_ack.verified_chunks_bitmap == b"\x03"
    complete = dataplane.QueryUpload(query, FakeContext())
    assert complete.last_sequence == 1
    assert complete.chunks_received == 2
    assert complete.verified_chunks_bitmap == b"\x03"

    wrong_root = deepcopy(query)
    wrong_root.payload_root = b"\x99" * 32
    with pytest.raises(RpcAbort) as excinfo:
        dataplane.QueryUpload(wrong_root, FakeContext())
    assert excinfo.value.code == grpc.StatusCode.ALREADY_EXISTS

    wrong_version = deepcopy(query)
    wrong_version.protocol_version = PAYLOAD_PROTOCOL_VERSION - 1
    with pytest.raises(RpcAbort) as excinfo:
        dataplane.QueryUpload(wrong_version, FakeContext())
    assert excinfo.value.code == grpc.StatusCode.FAILED_PRECONDITION
