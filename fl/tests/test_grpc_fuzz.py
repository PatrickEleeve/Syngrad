"""M8 gRPC surface fuzzing (deterministic, seeded).

Closes the "full protocol fuzzing of the gRPC surface is deferred" note in
``flchain_fl/aggregator.py`` / docs/THREAT_MODEL.md with a bounded,
reproducible fuzz pass:

* every unary RPC of ``WorkerService`` + ``WorkerDataPlaneV2.QueryUpload``
  is hit with descriptor-driven random requests (weird strings, boundary
  ints, NaN/inf floats, random bytes, random maps and nested messages);
* the streaming ``StreamGradientChunks`` RPC is hit with random frame
  bursts (bad tokens, shuffled sequences, mixed sessions);
* raw non-protobuf bytes are thrown at the wire directly.

The invariant under fuzz is NOT "the server accepts" — it is that every
response is either a valid reply or a DELIBERATE gRPC status
(``INVALID_ARGUMENT`` etc.), never ``UNKNOWN``/``INTERNAL`` (the sync
gRPC server maps unhandled handler exceptions to those), and that the
server keeps serving well-formed requests afterwards.
"""

from __future__ import annotations

import hashlib
import math
import random

import pytest

pytest.importorskip("grpc")

import grpc  # noqa: E402
from google.protobuf import descriptor as pb_descriptor  # noqa: E402

from flchain_fl._encoding import worker_registration_digest  # noqa: E402
from flchain_fl.aggregator import AggregatorGrpcServer  # noqa: E402
from flchain_fl.chain_client import InMemoryChainClient  # noqa: E402
from flchain_fl.payload_manifest import (  # noqa: E402
    PAYLOAD_PROTOCOL_VERSION,
    build_payload_manifest,
)
from flchain_fl.proto import flchain_pb2, worker_pb2, worker_pb2_grpc  # noqa: E402

SEED = 0xF1C4A17  # fixed: failures must reproduce byte-for-byte
RPCS_PER_METHOD = 50
STREAM_ITERATIONS = 80

# Unhandled handler exceptions surface as UNKNOWN (raised) or INTERNAL
# (serialization) on the sync server — a fuzz input producing one of these
# found a real input-validation gap.
CRASH_CODES = frozenset(
    {
        grpc.StatusCode.UNKNOWN,
        grpc.StatusCode.INTERNAL,
        grpc.StatusCode.DATA_LOSS,
        grpc.StatusCode.UNAVAILABLE,  # server process died mid-run
    }
)

_WEIRD_STRINGS = (
    "",
    "worker-ok",
    "a" * 300,
    "☃-snowman",
    "wid\twith\nwhitespace",
    "\x00null-byte",
    "../../etc/passwd",
    "0" * 129,  # just past the 128-char token/id limits
    "🤖" * 64,
)

_BOUNDARY_U32 = (0, 1, 7, 2**16, 2**31 - 1, 2**31, 2**32 - 1)
_BOUNDARY_U64 = (0, 1, 2**32, 2**63 - 1, 2**64 - 1)
_BOUNDARY_I64 = (0, 1, -1, 2**63 - 1, -(2**63))
_BOUNDARY_FLOATS = (0.0, 1.0, -1.0, 1e308, -1e308, math.inf, -math.inf, math.nan)


def _random_scalar(field, rng: random.Random):
    t = field.type
    if t in (
        pb_descriptor.FieldDescriptor.TYPE_UINT32,
        pb_descriptor.FieldDescriptor.TYPE_FIXED32,
    ):
        return rng.choice(_BOUNDARY_U32 + (rng.randrange(2**32),))
    if t in (
        pb_descriptor.FieldDescriptor.TYPE_UINT64,
        pb_descriptor.FieldDescriptor.TYPE_FIXED64,
    ):
        return rng.choice(_BOUNDARY_U64 + (rng.randrange(2**64),))
    if t in (
        pb_descriptor.FieldDescriptor.TYPE_INT32,
        pb_descriptor.FieldDescriptor.TYPE_SINT32,
        pb_descriptor.FieldDescriptor.TYPE_SFIXED32,
    ):
        return rng.choice((0, 1, -1, 2**31 - 1, -(2**31), rng.randrange(-(2**31), 2**31)))
    if t in (
        pb_descriptor.FieldDescriptor.TYPE_INT64,
        pb_descriptor.FieldDescriptor.TYPE_SINT64,
        pb_descriptor.FieldDescriptor.TYPE_SFIXED64,
    ):
        return rng.choice(_BOUNDARY_I64 + (rng.randrange(-(2**63), 2**63),))
    if t in (
        pb_descriptor.FieldDescriptor.TYPE_FLOAT,
        pb_descriptor.FieldDescriptor.TYPE_DOUBLE,
    ):
        return rng.choice(_BOUNDARY_FLOATS)
    if t == pb_descriptor.FieldDescriptor.TYPE_BOOL:
        return rng.random() < 0.5
    if t == pb_descriptor.FieldDescriptor.TYPE_STRING:
        return rng.choice(_WEIRD_STRINGS)
    if t == pb_descriptor.FieldDescriptor.TYPE_BYTES:
        length = rng.choice((0, 1, 31, 32, 33, 64, rng.randrange(0, 2048)))
        return rng.randbytes(length)
    if t == pb_descriptor.FieldDescriptor.TYPE_ENUM:
        return rng.choice([v.number for v in field.enum_type.values])
    raise NotImplementedError(f"unhandled scalar proto type {t}")


def _is_repeated(field) -> bool:
    """protobuf >= 6.31 (upb) exposes ``is_repeated``; older runtimes only
    have the legacy ``label`` attribute."""
    is_rep = getattr(field, "is_repeated", None)
    if is_rep is not None:
        return bool(is_rep() if callable(is_rep) else is_rep)
    return field.label == pb_descriptor.FieldDescriptor.LABEL_REPEATED


def _fill_random(message, rng: random.Random, depth: int = 0) -> None:
    """Descriptor-driven random fill of a protobuf message (in place)."""
    for field in message.DESCRIPTOR.fields:
        if rng.random() < 0.25:  # leave some fields at their defaults
            continue
        is_map = (
            field.type == pb_descriptor.FieldDescriptor.TYPE_MESSAGE
            and field.message_type.GetOptions().map_entry
        )
        if is_map:
            target = getattr(message, field.name)
            key_field = field.message_type.fields_by_name["key"]
            value_field = field.message_type.fields_by_name["value"]
            for _ in range(rng.randrange(0, 4)):
                key = _random_scalar(key_field, rng)
                if value_field.type == pb_descriptor.FieldDescriptor.TYPE_MESSAGE:
                    _fill_random(target[key], rng, depth + 1)
                else:
                    target[key] = _random_scalar(value_field, rng)
        elif field.type == pb_descriptor.FieldDescriptor.TYPE_MESSAGE:
            if depth >= 3:
                continue
            if _is_repeated(field):
                for _ in range(rng.randrange(0, 3)):
                    _fill_random(getattr(message, field.name).add(), rng, depth + 1)
            else:
                _fill_random(getattr(message, field.name), rng, depth + 1)
        elif _is_repeated(field):
            getattr(message, field.name).extend(
                _random_scalar(field, rng) for _ in range(rng.randrange(0, 4))
            )
        else:
            setattr(message, field.name, _random_scalar(field, rng))


@pytest.fixture(scope="module")
def fuzz_target():
    class _Signer:
        public_key = b"s" * 32

        @staticmethod
        def sign(digest):
            return hashlib.sha256(bytes(digest)).digest() * 2

    chain = InMemoryChainClient()
    server = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        secure_agg_protocol="dh",
        chain_reader=chain,
        require_payload_commitment=True,
        receipt_signer=_Signer(),
        # Small budgets so RESOURCE_EXHAUSTED paths are actually reachable.
        max_chunk_bytes=1024,
        max_chunks_per_worker=8,
    )
    for shard in range(4):
        server.service.set_receipt_context(
            999, 1, 0, shard_index=shard, task_epoch=2**32 - 1
        )
    bound_port = server.start()
    channel = grpc.insecure_channel(f"127.0.0.1:{bound_port}")
    worker_stub = worker_pb2_grpc.WorkerServiceStub(channel)
    dataplane_stub = worker_pb2_grpc.WorkerDataPlaneV2Stub(channel)
    grpc.channel_ready_future(channel).result(timeout=10)
    yield worker_stub, dataplane_stub, channel, chain
    channel.close()
    server.stop(0)


def _health_check(worker_stub, chain: InMemoryChainClient, tag: str) -> None:
    """The server must still serve a well-formed round trip after fuzzing.

    Uses the maximum epoch: fuzzed Register calls legitimately advance the
    server's retained session window, and MAX_EPOCH is inside the window no
    matter how far fuzzing pushed it."""
    max_epoch = 2**32 - 1
    worker_id = "healthy-canary"
    # The server requires payload commitments, so registration needs a
    # chain key that signs the registration digest.
    substrate = pytest.importorskip("flchain_fl._substrate")
    account = substrate.Keypair.create_from_uri("//HealthyCanary")
    chain_key = bytes(account.public_key)
    register_request = worker_pb2.WorkerRegisterRequest(
        worker_id=worker_id,
        epoch=max_epoch,
        chain_pubkey=chain_key,
        capability=flchain_pb2.WorkerCapability(
            worker_id=worker_id,
            gpu_memory_gb=8,
            bandwidth_mbps=100,
            reliability_bps=10_000,
            max_concurrent_shards=1,
            active=True,
        ),
    )
    register_request.registration_signature = bytes(
        account.sign(worker_registration_digest(register_request))
    )
    register = worker_stub.Register(register_request)
    assert register.accepted is True
    task_id = 999
    shard_index = int(register.assignment.shard_index)
    chunk = b"post-fuzz-canary"
    manifest = build_payload_manifest(
        [chunk],
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
        task_id=task_id,
        epoch=max_epoch,
        shard_index=shard_index,
        vector_len=1,
    )
    update_root = hashlib.sha256(b"post-fuzz-update-root").digest()

    chain.create_task(task_id, "0x" + "12" * 32)
    chain.task_assignments[task_id] = [
        {"worker_id": chain_key, "shard_index": shard_index}
    ]
    from flchain_fl._encoding import vector_prepare_digest
    request = worker_pb2.VectorPrepareRequest(
            worker_id=worker_id,
            task_id=task_id,
            epoch=max_epoch,
            shard_index=shard_index,
            dh_public_key=hashlib.sha256(b"post-fuzz-dh-key").digest(),
            vector_length=1,
            total_chunks=1,
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
        )
    genesis = bytes(chain.get_genesis_hash())
    prepared = worker_stub.PrepareVectorUpload(request, metadata=[
        ("flchain-vector-prepare-genesis-bin", genesis),
        ("flchain-vector-prepare-signature-bin", bytes(account.sign(vector_prepare_digest(request, genesis)))),
    ])
    assert prepared.ready is True, f"{tag}: {prepared.message}"
    if chain.get_vector_commitment(task_id, chain_key, max_epoch, shard_index) is None:
        chain.submit_commitment(
            task_id,
            {
                "worker_id": worker_id,
                "worker": chain_key,
                "epoch": max_epoch,
                "shard_index": shard_index,
                "update_root": update_root,
                "masked_payload_hash": hashlib.sha256(chunk).digest(),
                "vector_meta": {
                    "vector_len": 1,
                    "chunk_count": 1,
                    "payload_root": manifest.root,
                },
            },
        )
    response = worker_stub.SubmitGradientChunk(
        worker_pb2.GradientChunkRequest(
            worker_id=worker_id,
            task_id=task_id,
            epoch=max_epoch,
            shard_index=shard_index,
            chunk_index=0,
            masked_chunk=chunk,
            payload_hash=hashlib.sha256(chunk).digest(),
            commitment_ref=update_root,
            total_chunks=1,
            vector_length=1,
            payload_root=manifest.root,
            payload_proof=manifest.proof(0),
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
        )
    )
    assert response.accepted is True
    assert response.payload_root == manifest.root
    assert response.protocol_version == PAYLOAD_PROTOCOL_VERSION


# Unary surface: (stub attr, method name, request class). WorkerCapability
# etc. are filled transitively by the descriptor walk.
_UNARY_METHODS = (
    ("worker", "Register", worker_pb2.WorkerRegisterRequest),
    ("worker", "Heartbeat", worker_pb2.WorkerHeartbeat),
    ("worker", "SubmitMaskedGradient", worker_pb2.MaskedGradientRequest),
    ("worker", "SubmitGradientChunk", worker_pb2.GradientChunkRequest),
    ("worker", "SubmitSketchOpening", worker_pb2.SketchOpeningRequest),
    ("worker", "ShareKey", worker_pb2.KeyShareRequest),
    ("worker", "PrepareVectorUpload", worker_pb2.VectorPrepareRequest),
    ("worker", "RevealUnmaskShares", worker_pb2.UnmaskRequest),
    ("worker", "GetRoundSketchSeed", worker_pb2.SketchSeedRequest),
    ("worker", "GetGlobalModel", worker_pb2.GlobalModelRequest),
    ("worker", "RevealVectorUnmask", worker_pb2.VectorUnmaskRequest),
    ("worker", "GetRoundAnchor", worker_pb2.RoundAnchorRequest),
    ("dataplane", "QueryUpload", worker_pb2.UploadQuery),
)


def test_fuzz_unary_surface_never_crashes(fuzz_target):
    worker_stub, dataplane_stub, _channel, chain = fuzz_target
    stubs = {"worker": worker_stub, "dataplane": dataplane_stub}
    rng = random.Random(SEED)
    for stub_name, method_name, request_cls in _UNARY_METHODS:
        method = getattr(stubs[stub_name], method_name)
        for iteration in range(RPCS_PER_METHOD):
            request = request_cls()
            _fill_random(request, rng)
            try:
                method(request, timeout=10)
            except grpc.RpcError as exc:
                assert exc.code() not in CRASH_CODES, (
                    f"{method_name} iteration {iteration} (seed {SEED:#x}): "
                    f"unhandled server error {exc.code()}: {exc.details()}"
                )
    _health_check(worker_stub, chain, "unary")


def test_fuzz_streaming_surface_never_crashes(fuzz_target):
    worker_stub, dataplane_stub, _channel, chain = fuzz_target
    rng = random.Random(SEED ^ 0x5EED)
    for iteration in range(STREAM_ITERATIONS):
        frames = []
        for _ in range(rng.randrange(1, 6)):
            frame = worker_pb2.ChunkFrame()
            _fill_random(frame, rng)
            frames.append(frame)
        if rng.random() < 0.3 and frames:
            rng.shuffle(frames)
        try:
            dataplane_stub.StreamGradientChunks(iter(frames), timeout=10)
        except grpc.RpcError as exc:
            assert exc.code() not in CRASH_CODES, (
                f"stream iteration {iteration} (seed {SEED:#x}): "
                f"unhandled server error {exc.code()}: {exc.details()}"
            )
    _health_check(worker_stub, chain, "stream")


def test_fuzz_raw_garbage_bytes_on_the_wire(fuzz_target):
    """Non-protobuf bytes must not take the server down.

    The gRPC framework rejects these before our handlers run (so the exact
    status code is the framework's business — commonly INTERNAL from request
    deserialization); the invariant is that the process survives and keeps
    serving well-formed requests."""
    worker_stub, _dataplane_stub, channel, chain = fuzz_target
    rng = random.Random(SEED ^ 0xDEAD)
    raw = channel.unary_unary(
        "/flchain.v1.WorkerService/SubmitGradientChunk",
        request_serializer=lambda payload: payload,
        response_deserializer=lambda payload: payload,
    )
    for _ in range(20):
        garbage = rng.randbytes(rng.randrange(1, 512))
        with pytest.raises(grpc.RpcError) as excinfo:
            raw(garbage, timeout=10)
        # UNAVAILABLE would mean the server process died.
        assert excinfo.value.code() != grpc.StatusCode.UNAVAILABLE
    _health_check(worker_stub, chain, "raw")
