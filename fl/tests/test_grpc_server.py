import pytest

pytest.importorskip("grpc")

import grpc

from flchain_fl.aggregator import AggregatorGrpcServer
from flchain_fl.secure_agg import PairwiseMaskingProtocol
from flchain_fl.vss_prover import PublicParams, VSSConfig, VSSProver
from flchain_fl.worker import AggregatorClient
from flchain_fl.aggregator import SecureAggregator


class _TransientRpcError(grpc.RpcError):
    def __init__(self, code: grpc.StatusCode) -> None:
        super().__init__()
        self._code = code

    def code(self):
        return self._code


def test_aggregator_grpc_server_accepts_worker_flow():
    server = AggregatorGrpcServer(port=0, min_steps=1)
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
            dp_noise_seed=b"grpc-seed",
            dp_sigma=0.8,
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


def test_aggregator_grpc_server_assigns_real_layer_ranges():
    server = AggregatorGrpcServer(port=0, min_steps=1, model_layers=24, model_cid="ipfs://demo-model")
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

    server = AggregatorGrpcServer(port=0, min_steps=1)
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
            dp_noise_seed=b"grpc-rust-seed",
            dp_sigma=0.8,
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
    server = AggregatorGrpcServer(port=0, min_steps=1)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration = client.register_worker("worker-a", 5)
        registration = client.register_worker("worker-z", 5)

        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle = prover.commit_and_prove(
            gradient_norm=0.0,
            shard_index=0,
            dp_noise_seed=b"grpc-negative-seed",
            dp_sigma=0.8,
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
            shard_index=0,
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
    server = AggregatorGrpcServer(port=0, min_steps=1)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")

    try:
        registration = client.register_worker("worker-bad", 6)
        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        bundle = prover.commit_and_prove(
            gradient_norm=1.25,
            shard_index=0,
            dp_noise_seed=b"grpc-bad-seed",
            dp_sigma=0.8,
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
            dp_noise_seed=b"grpc-dh-a",
            dp_sigma=0.8,
        )
        bundle_b = prover.commit_and_prove(
            gradient_norm=2.50,
            shard_index=0,
            dp_noise_seed=b"grpc-dh-b",
            dp_sigma=0.8,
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
            shard_index=0,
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


def test_aggregator_client_retries_transient_register_failure():
    server = AggregatorGrpcServer(port=0, min_steps=1)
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
    server = AggregatorGrpcServer(port=0, min_steps=1)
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
            dp_noise_seed=b"grpc-retry-submit",
            dp_sigma=0.8,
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
