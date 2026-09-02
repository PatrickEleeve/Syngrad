import hashlib

import pytest

pytest.importorskip("grpc")

import grpc

from flchain_fl.aggregator import AggregatorGrpcServer
from flchain_fl.payload_manifest import PAYLOAD_PROTOCOL_VERSION, build_payload_manifest
from flchain_fl.secure_agg import PairwiseMaskingProtocol
from flchain_fl.proto import flchain_pb2, worker_pb2
from flchain_fl.vss_prover import ProofContext, PublicParams, VSSConfig, VSSProver
from flchain_fl.worker import AggregatorClient
from flchain_fl.aggregator import SecureAggregator
from flchain_fl.sketch import (
    coordinate_merkle_proof,
    coordinate_merkle_root,
    derive_signed_coordinates,
    encode_int_vector,
)


def _dp_seed(label: str) -> bytes:
    """Deterministic 32-byte DP noise seed stand-in for tests.

    HIGH-1: production requires the M7 chain-derived 32-byte seed; these
    tests only need a fixed-width seed that is distinct per worker/label.
    """
    return hashlib.sha256(label.encode()).digest()


@pytest.fixture(autouse=True)
def allow_local_insecure_modes(monkeypatch):
    monkeypatch.setenv("FLCHAIN_ALLOW_LEGACY_VSS", "1")
    monkeypatch.setenv("FLCHAIN_ALLOW_SIMPLE_AGG", "1")


class _TransientRpcError(grpc.RpcError):
    def __init__(self, code: grpc.StatusCode) -> None:
        super().__init__()
        self._code = code

    def code(self):
        return self._code


def _model_hash_bytes(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def _proof_context(
    worker_id: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    model_hash: str = "demo-model",
) -> ProofContext:
    return ProofContext(
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        worker=worker_id.encode(),
        model_hash=_model_hash_bytes(model_hash),
    )


_V4_UPDATE_ROOT = hashlib.sha256(b"grpc-test-update-root-v4").digest()


def _prepare_v4_chunks(
    client,
    *,
    worker_id: str,
    task_id: int,
    epoch: int,
    chunks,
    vector_length: int | None = None,
    prepare: bool = True,
):
    exact_chunks = tuple(bytes(chunk) for chunk in chunks)
    vector_length = len(exact_chunks) if vector_length is None else int(vector_length)
    manifest = build_payload_manifest(
        exact_chunks,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
        task_id=task_id,
        epoch=epoch,
        shard_index=0,
        vector_len=vector_length,
    )
    if prepare:
        _, public_key = client._ensure_dh_keypair(epoch)
        response = client._stub.PrepareVectorUpload(
            worker_pb2.VectorPrepareRequest(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=0,
                dh_public_key=public_key,
                vector_length=vector_length,
                total_chunks=len(exact_chunks),
                protocol_version=PAYLOAD_PROTOCOL_VERSION,
            )
        )
        assert response.ready is True, response.message
    return exact_chunks, vector_length, manifest


def _submit_v4_chunk(
    client,
    *,
    worker_id: str,
    task_id: int,
    epoch: int,
    chunks,
    vector_length: int,
    manifest,
    chunk_index: int,
    commitment_ref: bytes = _V4_UPDATE_ROOT,
):
    chunk = chunks[chunk_index]
    return client.submit_gradient_chunk(
        worker_id=worker_id,
        task_id=task_id,
        epoch=epoch,
        shard_index=0,
        chunk_index=chunk_index,
        masked_chunk=chunk,
        payload_hash=manifest.chunk_hashes[chunk_index],
        commitment_ref=commitment_ref,
        total_chunks=len(chunks),
        vector_length=vector_length,
        payload_root=manifest.root,
        payload_proof=manifest.proof(chunk_index),
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
    )


def test_aggregator_grpc_server_accepts_worker_flow():
    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration = client.register_worker("worker-a", 3)
        assert registration.accepted is True
        assert registration.assignment.worker_id == "worker-a"

        heartbeat = client.heartbeat("worker-a", 3, current_step=5)
        assert heartbeat.continue_training is True

        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle = prover.commit_and_prove(
            gradient_norm=1.75,
            shard_index=0,
            dp_noise_seed=_dp_seed("grpc-seed"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-a", 9, 3, 0),
        )

        response = client.submit_masked_gradient(
            worker_id="worker-a",
            task_id=9,
            epoch=3,
            peer_worker_ids=list(registration.peer_worker_ids),
            shard_index=0,
            bundle=bundle,
            num_samples=64,
            num_steps=10,
            model_hash="demo-model",
        )
        assert response.accepted is True
        assert response.total_received == 1

        stored = server.service.submissions_for(9, 3)
        assert len(stored) == 1
        assert stored[0]["worker_id"] == "worker-a"
        assert stored[0]["num_samples"] == 64
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_rejects_occupied_port():
    first = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    occupied_port = first.start()
    try:
        with pytest.raises(RuntimeError, match="aggregator could not bind"):
            AggregatorGrpcServer(
                port=occupied_port,
                min_steps=1,
                secure_agg_protocol="simple",
            )
    finally:
        first.stop(0)


def test_aggregator_grpc_server_accepts_v2_chunk_and_sketch_opening():
    vector_values = [11, -22, 33]
    salts = [bytes([index + 1]) * 16 for index in range(len(vector_values))]
    update_root = coordinate_merkle_root(vector_values, salts)

    server = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        secure_agg_protocol="dh",
        v2_vector_length=len(vector_values),
        v2_sketch_dim=3,
    )
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")

    try:
        client.wait_until_ready(timeout=5)
        registration = client.register_worker(
            "worker-v2",
            7,
            gpu_memory_gb=16,
            bandwidth_mbps=1000,
            reliability_bps=9500,
            max_concurrent_shards=1,
        )
        assert registration.accepted is True

        chunks, vector_length, manifest = _prepare_v4_chunks(
            client,
            worker_id="worker-v2",
            task_id=11,
            epoch=7,
            chunks=[encode_int_vector(vector_values)],
            vector_length=len(vector_values),
        )
        chunk_response = _submit_v4_chunk(
            client,
            worker_id="worker-v2",
            task_id=11,
            epoch=7,
            chunks=chunks,
            vector_length=vector_length,
            manifest=manifest,
            chunk_index=0,
            commitment_ref=update_root,
        )
        assert chunk_response.accepted is True
        assert chunk_response.chunks_received == 1
        assert chunk_response.payload_root == manifest.root
        assert chunk_response.protocol_version == PAYLOAD_PROTOCOL_VERSION

        sketch_seed = client.wait_for_round_sketch_seed(
            worker_id="worker-v2", task_id=11, epoch=7, timeout=5
        )
        coords = derive_signed_coordinates(sketch_seed, len(vector_values), 3)
        coordinate_openings = [
            flchain_pb2.SketchCoordinateOpening(
                coordinate_index=coord.index,
                quantized_value=vector_values[coord.index],
                chunk_index=coord.index,
                merkle_proof=coordinate_merkle_proof(vector_values, salts, coord.index),
                chunk_salt=salts[coord.index],
            )
            for coord in coords
        ]
        sketch_values = [coord.sign * vector_values[coord.index] for coord in coords]

        opening_response = client.submit_sketch_opening(
            worker_id="worker-v2",
            task_id=11,
            epoch=7,
            opening=flchain_pb2.SketchOpening(
                worker_id="worker-v2",
                task_id=11,
                epoch=7,
                shard_index=0,
                update_root=update_root,
                sketch_seed=sketch_seed,
                sketch_values=sketch_values,
                openings=coordinate_openings,
                vector_length=len(vector_values),
            ),
        )
        assert opening_response.accepted is True
        assert server.service.aggregate_sketch_for(11, 7) == sketch_values
        assert server.service.verify_round_aggregate_sketch(11, 7, sketch_values) is True
        round_result = server.service.v2_round_result(11, 7)
        assert round_result is not None
        assert round_result["aggregate_quantized"] == vector_values
        assert len(round_result["participant_set_hash"]) == 32
        assert len(round_result["transcript_hash"]) == 32
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_assigns_real_layer_ranges():
    server = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        model_layers=24,
        model_cid="ipfs://demo-model",
        secure_agg_protocol="simple",
    )
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration_a = client.register_worker("worker-a", 3)
        registration_b = client.register_worker("worker-b", 3)

        assert registration_a.assignment.start_layer == 0
        assert registration_a.assignment.end_layer == 6
        assert registration_a.assignment.model_cid == "ipfs://demo-model"

        assert registration_b.assignment.start_layer == 6
        assert registration_b.assignment.end_layer == 12
        assert registration_b.assignment.model_cid == "ipfs://demo-model"
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_accepts_rust_vss_commitment():
    pytest.importorskip("flchain_privacy")

    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration = client.register_worker("worker-rust", 4)
        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(
            params=params,
            config=VSSConfig(
                quantization_bits=8,
                crt_primes=(59, 61, 67, 71),
                use_rust_backend=True,
            ),
        )
        bundle = prover.commit_and_prove(
            gradient_norm=1.75,
            shard_index=0,
            dp_noise_seed=_dp_seed("grpc-rust-seed"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-rust", 10, 4, 0),
        )

        response = client.submit_masked_gradient(
            worker_id="worker-rust",
            task_id=10,
            epoch=4,
            peer_worker_ids=list(registration.peer_worker_ids),
            shard_index=0,
            bundle=bundle,
            num_samples=32,
            num_steps=8,
            model_hash="demo-model",
        )
        assert response.accepted is True
        assert response.total_received == 1

        stored = server.service.submissions_for(10, 4)
        assert len(stored) == 1
        assert stored[0]["commitment"].range_proof.WhichOneof("proof") == "boudot"
        assert len(stored[0]["commitment"].range_proof.boudot.lower) == 4
        assert len(stored[0]["commitment"].range_proof.boudot.upper) == 4
        assert stored[0]["commitment"].mod_proof.response_zk
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_accepts_negative_masked_norm():
    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration = client.register_worker("worker-a", 5)
        registration = client.register_worker("worker-z", 5)

        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        shard_index = int(registration.assignment.shard_index)
        bundle = prover.commit_and_prove(
            gradient_norm=0.0,
            shard_index=shard_index,
            dp_noise_seed=_dp_seed("grpc-negative-seed"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-z", 11, 5, shard_index),
        )

        num_samples = 16
        masked_norm = PairwiseMaskingProtocol.mask_value(
            "worker-z",
            list(registration.peer_worker_ids),
            5,
            bundle.quantized_norm * num_samples,
        )
        assert masked_norm < 0

        response = client.submit_masked_gradient(
            worker_id="worker-z",
            task_id=11,
            epoch=5,
            peer_worker_ids=list(registration.peer_worker_ids),
            shard_index=shard_index,
            bundle=bundle,
            num_samples=num_samples,
            num_steps=4,
            model_hash="demo-model",
        )
        assert response.accepted is True

        stored = server.service.submissions_for(11, 5)
        assert len(stored) == 1
        assert stored[0]["masked_norm"] == masked_norm
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_rejects_invalid_commitment():
    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration = client.register_worker("worker-bad", 6)
        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle = prover.commit_and_prove(
            gradient_norm=1.25,
            shard_index=0,
            dp_noise_seed=_dp_seed("grpc-bad-seed"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-bad", 12, 6, 0),
        )
        bundle.range_proof.response_z += 1

        with pytest.raises(grpc.RpcError) as exc_info:
            client.submit_masked_gradient(
                worker_id="worker-bad",
                task_id=12,
                epoch=6,
                peer_worker_ids=list(registration.peer_worker_ids),
                shard_index=0,
                bundle=bundle,
                num_samples=32,
                num_steps=10,
                model_hash="demo-model",
            )

        assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_rejects_context_replay():
    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration = client.register_worker("worker-replay", 10)
        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle = prover.commit_and_prove(
            gradient_norm=1.25,
            shard_index=0,
            dp_noise_seed=_dp_seed("grpc-replay-seed"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-replay", 15, 10, 0),
        )

        registration = client.register_worker("worker-replay", 11)

        with pytest.raises(grpc.RpcError) as exc_info:
            client.submit_masked_gradient(
                worker_id="worker-replay",
                task_id=15,
                epoch=11,
                peer_worker_ids=list(registration.peer_worker_ids),
                shard_index=0,
                bundle=bundle,
                num_samples=32,
                num_steps=10,
                model_hash="demo-model",
            )

        assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_rejects_proof_worker_mismatch():
    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration = client.register_worker("worker-proof", 10)
        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle = prover.commit_and_prove(
            gradient_norm=1.25,
            shard_index=0,
            dp_noise_seed=_dp_seed("grpc-proof-worker-seed"),
            dp_sigma=0.8,
            proof_context=_proof_context("different-worker", 15, 10, 0),
        )

        with pytest.raises(grpc.RpcError) as exc_info:
            client.submit_masked_gradient(
                worker_id="worker-proof",
                task_id=15,
                epoch=10,
                peer_worker_ids=list(registration.peer_worker_ids),
                shard_index=0,
                bundle=bundle,
                num_samples=32,
                num_steps=10,
                model_hash="demo-model",
            )

        assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_rejects_unassigned_shard():
    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration = client.register_worker("worker-shard", 10)
        assert registration.assignment.shard_index == 0
        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle = prover.commit_and_prove(
            gradient_norm=1.25,
            shard_index=1,
            dp_noise_seed=_dp_seed("grpc-shard-seed"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-shard", 16, 10, 1),
        )

        with pytest.raises(grpc.RpcError) as exc_info:
            client.submit_masked_gradient(
                worker_id="worker-shard",
                task_id=16,
                epoch=10,
                peer_worker_ids=list(registration.peer_worker_ids),
                shard_index=1,
                bundle=bundle,
                num_samples=32,
                num_steps=10,
                model_hash="demo-model",
            )

        assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_rejects_missing_dh_peer_key():
    server = AggregatorGrpcServer(port=0, min_steps=1)
    bound_port = server.start()
    client_a = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    client_b = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration_a = client_a.register_worker("worker-a", 10)
        client_b.register_worker("worker-b", 10)
        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle = prover.commit_and_prove(
            gradient_norm=1.25,
            shard_index=0,
            dp_noise_seed=_dp_seed("grpc-missing-key-seed"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-a", 17, 10, 0),
        )

        with pytest.raises(grpc.RpcError) as exc_info:
            client_a.submit_masked_gradient(
                worker_id="worker-a",
                task_id=17,
                epoch=10,
                peer_worker_ids=list(registration_a.peer_worker_ids),
                shard_index=0,
                bundle=bundle,
                num_samples=32,
                num_steps=10,
                model_hash="demo-model",
            )

        assert exc_info.value.code() == grpc.StatusCode.FAILED_PRECONDITION
    finally:
        client_a.close()
        client_b.close()
        server.stop(0)


def test_aggregator_grpc_server_dh_masked_submissions_aggregate_correctly():
    pytest.importorskip("cryptography")

    server = AggregatorGrpcServer(port=0, min_steps=1)
    bound_port = server.start()
    client_a = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    client_b = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")

    try:
        registration_a = client_a.register_worker("worker-a", 7)
        registration_b = client_b.register_worker("worker-b", 7)

        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle_a = prover.commit_and_prove(
            gradient_norm=1.25,
            shard_index=0,
            dp_noise_seed=_dp_seed("grpc-dh-a"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-a", 13, 7, 0),
        )
        shard_b = int(registration_b.assignment.shard_index)
        bundle_b = prover.commit_and_prove(
            gradient_norm=2.50,
            shard_index=shard_b,
            dp_noise_seed=_dp_seed("grpc-dh-b"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-b", 13, 7, shard_b),
        )

        client_a.submit_masked_gradient(
            worker_id="worker-a",
            task_id=13,
            epoch=7,
            peer_worker_ids=list(registration_a.peer_worker_ids),
            shard_index=0,
            bundle=bundle_a,
            num_samples=10,
            num_steps=10,
            model_hash="demo-model",
        )
        client_b.submit_masked_gradient(
            worker_id="worker-b",
            task_id=13,
            epoch=7,
            peer_worker_ids=list(registration_b.peer_worker_ids),
            shard_index=shard_b,
            bundle=bundle_b,
            num_samples=30,
            num_steps=10,
            model_hash="demo-model",
        )

        stored = server.service.submissions_for(13, 7)
        assert len(stored) == 2
        result = SecureAggregator().aggregate(task_id=13, submissions=stored)

        expected = (bundle_a.quantized_norm * 10 + bundle_b.quantized_norm * 30) / 40
        assert result.total_samples == 40
        assert result.num_workers == 2
        assert result.weighted_average_quantized_norm == pytest.approx(expected)
    finally:
        client_a.close()
        client_b.close()
        server.stop(0)


def test_aggregator_grpc_server_recovers_dh_dropout_with_unmask_shares():
    pytest.importorskip("cryptography")

    server = AggregatorGrpcServer(port=0, min_steps=1)
    bound_port = server.start()
    client_a = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    client_b = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    client_c = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")

    try:
        registration_a = client_a.register_worker("worker-a", 18)
        registration_b = client_b.register_worker("worker-b", 18)
        client_c.register_worker("worker-c", 18)

        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle_a = prover.commit_and_prove(
            gradient_norm=1.25,
            shard_index=0,
            dp_noise_seed=_dp_seed("grpc-dh-dropout-a"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-a", 18, 18, 0),
        )
        shard_b = int(registration_b.assignment.shard_index)
        bundle_b = prover.commit_and_prove(
            gradient_norm=2.50,
            shard_index=shard_b,
            dp_noise_seed=_dp_seed("grpc-dh-dropout-b"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-b", 18, 18, shard_b),
        )

        client_a.submit_masked_gradient(
            worker_id="worker-a",
            task_id=18,
            epoch=18,
            peer_worker_ids=list(registration_a.peer_worker_ids),
            shard_index=0,
            bundle=bundle_a,
            num_samples=10,
            num_steps=10,
            model_hash="demo-model",
        )
        client_b.submit_masked_gradient(
            worker_id="worker-b",
            task_id=18,
            epoch=18,
            peer_worker_ids=list(registration_b.peer_worker_ids),
            shard_index=shard_b,
            bundle=bundle_b,
            num_samples=30,
            num_steps=10,
            model_hash="demo-model",
        )

        with pytest.raises(RuntimeError, match="dropout unmask shares"):
            server.service.aggregate_round(18, 18)

        with pytest.raises(RuntimeError, match="precommitted dropout unmask opening"):
            client_a.reveal_unmask_shares(
                worker_id="worker-a",
                task_id=19,
                epoch=18,
                dropped_peer_ids=["worker-c"],
            )

        round_key = (18, 18)
        original_opening = client_a._unmask_openings_by_round[round_key]["worker-c"]
        tampered = bytearray(original_opening)
        tampered[-1] ^= 0x01
        client_a._unmask_openings_by_round[round_key]["worker-c"] = bytes(tampered)
        with pytest.raises(grpc.RpcError) as tampered_share:
            client_a.reveal_unmask_shares(
                worker_id="worker-a",
                task_id=18,
                epoch=18,
                dropped_peer_ids=["worker-c"],
            )
        assert tampered_share.value.code() == grpc.StatusCode.INVALID_ARGUMENT
        client_a._unmask_openings_by_round[round_key]["worker-c"] = original_opening

        response_a = client_a.reveal_unmask_shares(
            worker_id="worker-a",
            task_id=18,
            epoch=18,
            dropped_peer_ids=["worker-c"],
        )
        response_b = client_b.reveal_unmask_shares(
            worker_id="worker-b",
            task_id=18,
            epoch=18,
            dropped_peer_ids=["worker-c"],
        )
        assert response_a.accepted is True
        assert response_b.accepted is True

        result = server.service.aggregate_round(18, 18)

        expected = (bundle_a.quantized_norm * 10 + bundle_b.quantized_norm * 30) / 40
        assert result.total_samples == 40
        assert result.num_workers == 2
        assert result.weighted_average_quantized_norm == pytest.approx(expected)
    finally:
        client_a.close()
        client_b.close()
        client_c.close()
        server.stop(0)


def test_aggregator_client_retries_transient_register_failure():
    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    bound_port = server.start()
    client = AggregatorClient(
        f"127.0.0.1:{bound_port}",
        secure_agg_protocol="simple",
        max_retries=1,
        initial_backoff_seconds=0.0,
    )

    try:
        original = client._stub.Register
        attempts = {"count": 0}

        def flaky_register(request, timeout=None):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise _TransientRpcError(grpc.StatusCode.UNAVAILABLE)
            return original(request, timeout=timeout)

        client._stub.Register = flaky_register
        registration = client.register_worker("worker-retry", 8)
        assert registration.accepted is True
        assert attempts["count"] == 2
    finally:
        client.close()
        server.stop(0)


def test_retrying_submit_does_not_duplicate_submission():
    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="simple")
    bound_port = server.start()
    client = AggregatorClient(
        f"127.0.0.1:{bound_port}",
        secure_agg_protocol="simple",
        max_retries=1,
        initial_backoff_seconds=0.0,
    )

    try:
        registration = client.register_worker("worker-once", 9)
        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle = prover.commit_and_prove(
            gradient_norm=1.75,
            shard_index=0,
            dp_noise_seed=_dp_seed("grpc-retry-submit"),
            dp_sigma=0.8,
            proof_context=_proof_context("worker-once", 14, 9, 0),
        )

        original = client._stub.SubmitMaskedGradient
        attempts = {"count": 0}

        def flaky_submit(request, timeout=None):
            attempts["count"] += 1
            if attempts["count"] == 1:
                original(request, timeout=timeout)
                raise _TransientRpcError(grpc.StatusCode.UNAVAILABLE)
            return original(request, timeout=timeout)

        client._stub.SubmitMaskedGradient = flaky_submit
        response = client.submit_masked_gradient(
            worker_id="worker-once",
            task_id=14,
            epoch=9,
            peer_worker_ids=list(registration.peer_worker_ids),
            shard_index=0,
            bundle=bundle,
            num_samples=16,
            num_steps=4,
            model_hash="demo-model",
        )

        assert response.accepted is True
        assert attempts["count"] == 2
        stored = server.service.submissions_for(14, 9)
        assert len(stored) == 1
        assert stored[0]["worker_id"] == "worker-once"
    finally:
        client.close()
        server.stop(0)


def test_aggregator_service_prunes_stale_epoch_state():
    server = AggregatorGrpcServer(port=0, min_steps=1, session_retention_epochs=1)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")

    try:
        client.register_worker("worker-a", 1)
        client.register_worker("worker-a", 2)
        client.register_worker("worker-a", 3)

        assert 1 not in server.service._workers_by_epoch
        assert 2 not in server.service._workers_by_epoch
        assert list(server.service._workers_by_epoch) == [3]
    finally:
        client.close()
        server.stop(0)


def test_aggregator_service_rejects_epoch_outside_retention_window():
    server = AggregatorGrpcServer(port=0, min_steps=1, session_retention_epochs=1)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")

    try:
        client.register_worker("worker-a", 10)
        with pytest.raises(grpc.RpcError) as exc_info:
            client.register_worker("worker-b", 9)
        assert exc_info.value.code() == grpc.StatusCode.FAILED_PRECONDITION
    finally:
        client.close()
        server.stop(0)


def test_aggregator_grpc_server_requires_auth_token_when_configured():
    server = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        secure_agg_protocol="simple",
        auth_token="secret-token",
    )
    bound_port = server.start()
    unauthenticated = AggregatorClient(
        f"127.0.0.1:{bound_port}",
        secure_agg_protocol="simple",
    )
    authenticated = AggregatorClient(
        f"127.0.0.1:{bound_port}",
        secure_agg_protocol="simple",
        auth_token="secret-token",
    )

    try:
        with pytest.raises(grpc.RpcError) as exc_info:
            unauthenticated.register_worker("worker-auth", 1)
        assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED

        registration = authenticated.register_worker("worker-auth", 1)
        assert registration.accepted is True
    finally:
        unauthenticated.close()
        authenticated.close()
        server.stop(0)


# ---------------------------------------------------------------------------
# M4: gRPC hardening (bounded scope) + signed receipts
# ---------------------------------------------------------------------------


class _FakeReceiptSigner:
    """Deterministic signer stand-in: records the digests it signed."""

    public_key = b"\xEE" * 32

    def __init__(self) -> None:
        self.signed: list[bytes] = []

    def sign(self, digest: bytes) -> bytes:
        self.signed.append(bytes(digest))
        return hashlib.sha256(b"fake-sig" + digest).digest() * 2  # 64 bytes


def _hardening_server(**kwargs):
    return AggregatorGrpcServer(
        port=0,
        min_steps=1,
        secure_agg_protocol="dh",
        **kwargs,
    )


def test_aggregator_rejects_oversized_chunk_with_clear_error():
    server = _hardening_server(max_chunk_bytes=64)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    try:
        client.wait_until_ready(timeout=5)
        client.register_worker("worker-h", 1)
        chunks, vector_length, manifest = _prepare_v4_chunks(
            client,
            worker_id="worker-h",
            task_id=1,
            epoch=1,
            chunks=[b"x" * 65],
        )
        with pytest.raises(grpc.RpcError) as exc_info:
            _submit_v4_chunk(
                client,
                worker_id="worker-h",
                task_id=1,
                epoch=1,
                chunks=chunks,
                vector_length=vector_length,
                manifest=manifest,
                chunk_index=0,
            )
        assert exc_info.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
        assert "per-chunk limit" in exc_info.value.details()
    finally:
        client.close()
        server.stop(0)


def test_aggregator_rejects_out_of_order_sequence_numbers():
    server = _hardening_server(max_chunks_per_worker=8)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    try:
        client.wait_until_ready(timeout=5)
        client.register_worker("worker-h", 1)
        chunks, vector_length, manifest = _prepare_v4_chunks(
            client,
            worker_id="worker-h",
            task_id=1,
            epoch=1,
            chunks=[b"chunk-0", b"chunk-1", b"chunk-2"],
            vector_length=6,
        )
        # chunk_index beyond the declared total_chunks.
        with pytest.raises(grpc.RpcError) as exc_info:
            client.submit_gradient_chunk(
                worker_id="worker-h",
                task_id=1,
                epoch=1,
                shard_index=0,
                chunk_index=3,
                masked_chunk=b"chunk-out-of-range",
                payload_hash=hashlib.sha256(b"chunk-out-of-range").digest(),
                commitment_ref=_V4_UPDATE_ROOT,
                total_chunks=len(chunks),
                vector_length=vector_length,
                payload_root=manifest.root,
                payload_proof=manifest.proof(0),
                protocol_version=PAYLOAD_PROTOCOL_VERSION,
            )
        assert exc_info.value.code() == grpc.StatusCode.OUT_OF_RANGE
        assert "must be below" in exc_info.value.details()
        # Even a fully V4-bound request remains index-bounded.
        with pytest.raises(grpc.RpcError) as exc_info:
            client.submit_gradient_chunk(
                worker_id="worker-h",
                task_id=1,
                epoch=1,
                shard_index=0,
                chunk_index=99,
                masked_chunk=b"chunk-out-of-range",
                payload_hash=hashlib.sha256(b"chunk-out-of-range").digest(),
                commitment_ref=_V4_UPDATE_ROOT,
                total_chunks=len(chunks),
                vector_length=vector_length,
                payload_root=manifest.root,
                payload_proof=manifest.proof(0),
                protocol_version=PAYLOAD_PROTOCOL_VERSION,
            )
        assert exc_info.value.code() == grpc.StatusCode.OUT_OF_RANGE
        # Declared totals above the per-worker budget are rejected outright.
        oversized_chunks = tuple(f"chunk-{index}".encode() for index in range(9))
        oversized_manifest = build_payload_manifest(
            oversized_chunks,
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
            task_id=1,
            epoch=1,
            shard_index=0,
            vector_len=18,
        )
        with pytest.raises(grpc.RpcError) as exc_info:
            client.submit_gradient_chunk(
                worker_id="worker-h",
                task_id=1,
                epoch=1,
                shard_index=0,
                chunk_index=0,
                masked_chunk=oversized_chunks[0],
                payload_hash=oversized_manifest.chunk_hashes[0],
                commitment_ref=_V4_UPDATE_ROOT,
                total_chunks=9,
                vector_length=18,
                payload_root=oversized_manifest.root,
                payload_proof=oversized_manifest.proof(0),
                protocol_version=PAYLOAD_PROTOCOL_VERSION,
            )
        assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    finally:
        client.close()
        server.stop(0)


def test_aggregator_rejects_unknown_worker_chunks():
    server = _hardening_server()
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    try:
        client.wait_until_ready(timeout=5)
        chunks, vector_length, manifest = _prepare_v4_chunks(
            client,
            worker_id="never-registered",
            task_id=1,
            epoch=1,
            chunks=[b"chunk"],
            prepare=False,
        )
        with pytest.raises(grpc.RpcError) as exc_info:
            _submit_v4_chunk(
                client,
                worker_id="never-registered",
                task_id=1,
                epoch=1,
                chunks=chunks,
                vector_length=vector_length,
                manifest=manifest,
                chunk_index=0,
            )
        assert exc_info.value.code() == grpc.StatusCode.FAILED_PRECONDITION
    finally:
        client.close()
        server.stop(0)


def test_aggregator_enforces_per_worker_chunk_budget():
    server = _hardening_server(max_chunks_per_worker=2)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    try:
        client.wait_until_ready(timeout=5)
        client.register_worker("worker-h", 1)
        chunks, vector_length, manifest = _prepare_v4_chunks(
            client,
            worker_id="worker-h",
            task_id=1,
            epoch=1,
            chunks=[b"chunk-0", b"chunk-1"],
        )
        for index in range(len(chunks)):
            response = _submit_v4_chunk(
                client,
                worker_id="worker-h",
                task_id=1,
                epoch=1,
                chunks=chunks,
                vector_length=vector_length,
                manifest=manifest,
                chunk_index=index,
            )
            assert response.accepted is True
        # A third distinct sequence number is over the per-worker budget
        # (it is also over the sequence bound -> OUT_OF_RANGE).
        with pytest.raises(grpc.RpcError) as exc_info:
            client.submit_gradient_chunk(
                worker_id="worker-h",
                task_id=1,
                epoch=1,
                shard_index=0,
                chunk_index=5,
                masked_chunk=b"chunk-overflow",
                payload_hash=hashlib.sha256(b"chunk-overflow").digest(),
                commitment_ref=_V4_UPDATE_ROOT,
                total_chunks=len(chunks),
                vector_length=vector_length,
                payload_root=manifest.root,
                payload_proof=manifest.proof(0),
                protocol_version=PAYLOAD_PROTOCOL_VERSION,
            )
        assert exc_info.value.code() == grpc.StatusCode.OUT_OF_RANGE
        # Replacing an existing record necessarily changes the committed V4
        # root and is rejected before it can mutate the stored chunk.
        replacement_chunks = (chunks[0], b"different-chunk")
        replacement_manifest = build_payload_manifest(
            replacement_chunks,
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
            task_id=1,
            epoch=1,
            shard_index=0,
            vector_len=vector_length,
        )
        with pytest.raises(grpc.RpcError) as exc_info:
            client.submit_gradient_chunk(
                worker_id="worker-h",
                task_id=1,
                epoch=1,
                shard_index=0,
                chunk_index=1,
                masked_chunk=replacement_chunks[1],
                payload_hash=replacement_manifest.chunk_hashes[1],
                commitment_ref=_V4_UPDATE_ROOT,
                total_chunks=len(replacement_chunks),
                vector_length=vector_length,
                payload_root=replacement_manifest.root,
                payload_proof=replacement_manifest.proof(1),
                protocol_version=PAYLOAD_PROTOCOL_VERSION,
            )
        assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT
        stored = server.service._chunks_by_round[(1, 1)]["worker-h"]
        assert stored[1]["masked_chunk"] == chunks[1]
    finally:
        client.close()
        server.stop(0)


def test_aggregator_signs_receipts_and_worker_persists_them(tmp_path, monkeypatch):
    from flchain_fl.receipts import ReceiptStore, receipt_digest_v3

    signer = _FakeReceiptSigner()
    chain_pubkey = b"\x21" * 32
    server = _hardening_server(receipt_signer=signer)
    server.service.set_receipt_context(11, 4, 2, task_epoch=7)
    bound_port = server.start()
    monkeypatch.setenv("FLCHAIN_RECEIPT_DIR", str(tmp_path))
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    try:
        client.wait_until_ready(timeout=5)
        client.register_worker("worker-r", 7, chain_pubkey=chain_pubkey)
        chunks, vector_length, manifest = _prepare_v4_chunks(
            client,
            worker_id="worker-r",
            task_id=11,
            epoch=7,
            chunks=[b"chunk-0", b"chunk-1", b"chunk-2", b"chunk-bytes"],
        )
        response = _submit_v4_chunk(
            client,
            worker_id="worker-r",
            task_id=11,
            epoch=7,
            chunks=chunks,
            vector_length=vector_length,
            manifest=manifest,
            chunk_index=3,
        )
        payload_hash = manifest.chunk_hashes[3]
        assert response.accepted is True
        assert response.receipt_signer == signer.public_key
        assert response.receipt_round_id == 4
        assert response.receipt_attempt == 2
        assert response.payload_root == manifest.root
        assert response.protocol_version == PAYLOAD_PROTOCOL_VERSION
        expected_digest = receipt_digest_v3(
            PAYLOAD_PROTOCOL_VERSION,
            chain_pubkey,
            11,
            0,
            4,
            2,
            0,
            manifest.root,
            3,
            payload_hash,
        )
        assert signer.signed == [expected_digest]
        assert (
            response.receipt_signature
            == hashlib.sha256(b"fake-sig" + expected_digest).digest() * 2
        )

        # The worker persisted the receipt to its bounded local store.
        receipts = ReceiptStore(str(tmp_path)).load()
        assert len(receipts) == 1
        assert receipts[0].worker_id == "worker-r"
        assert receipts[0].round_id == 4
        assert receipts[0].attempt == 2
        assert receipts[0].scope == 0
        assert receipts[0].index == 3
        assert receipts[0].payload_hash == payload_hash.hex()
        assert receipts[0].payload_root == manifest.root.hex()
        assert receipts[0].protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert receipts[0].signature == response.receipt_signature.hex()
        assert receipts[0].signer == signer.public_key.hex()
    finally:
        client.close()
        server.stop(0)


def test_aggregator_omits_receipts_without_chain_pubkey():
    signer = _FakeReceiptSigner()
    server = _hardening_server(receipt_signer=signer)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    try:
        client.wait_until_ready(timeout=5)
        # No chain_pubkey at registration: receipts cannot bind a chain
        # identity, so none are issued.
        client.register_worker("worker-n", 1)
        chunks, vector_length, manifest = _prepare_v4_chunks(
            client,
            worker_id="worker-n",
            task_id=1,
            epoch=1,
            chunks=[b"chunk"],
        )
        response = _submit_v4_chunk(
            client,
            worker_id="worker-n",
            task_id=1,
            epoch=1,
            chunks=chunks,
            vector_length=vector_length,
            manifest=manifest,
            chunk_index=0,
        )
        assert response.accepted is True
        assert response.payload_root == manifest.root
        assert response.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert response.receipt_signature == b""
        assert signer.signed == []
    finally:
        client.close()
        server.stop(0)
