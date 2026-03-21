import pytest

pytest.importorskip("grpc")

from flchain_fl.aggregator import AggregatorGrpcServer
from flchain_fl.vss_prover import PublicParams, VSSConfig, VSSProver
from flchain_fl.worker import AggregatorClient


def test_aggregator_grpc_server_accepts_worker_flow():
    server = AggregatorGrpcServer(port=0)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}")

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


def test_aggregator_grpc_server_accepts_rust_vss_commitment():
    pytest.importorskip("flchain_privacy")

    server = AggregatorGrpcServer(port=0)
    bound_port = server.start()
    client = AggregatorClient(f"127.0.0.1:{bound_port}")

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
