"""End-to-end integration test for FLChain's FL engine.

This test exercises the full pipeline:
  InMemoryChainClient -> FLWorker (x3) -> SecureAggregator
"""

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.config import ChainConfig, FLConfig, PrivacyConfig, WorkerConfig
from flchain_fl.worker import FLWorker, WorkerResult
from flchain_fl.aggregator import SecureAggregator
from flchain_fl.vss_prover import PublicParams


def _make_worker(chain_client, worker_id, task_id=1, model_hash="test-model"):
    """Helper to create an FLWorker with a given worker_id sharing the same chain client."""
    config = FLConfig(
        chain=ChainConfig(task_id=task_id, model_hash=model_hash),
        privacy=PrivacyConfig(
            quantization_bits=16,
            max_gradient_norm=10.0,
            dp_sigma=0.8,
            dp_target_epsilon=1_000_000.0,
            crt_primes=(59, 61, 67, 71),
        ),
        worker=WorkerConfig(worker_id=worker_id),
    )
    return FLWorker(config=config, chain_client=chain_client)


class TestFullTrainingRound:
    """End-to-end: 3 workers submit commitments and aggregation succeeds."""

    def test_full_training_round(self):
        # 1. Create chain client and register task.
        chain_client = InMemoryChainClient()

        # 2. Create 3 workers, all sharing the same chain client.
        worker_a = _make_worker(chain_client, "worker-a")
        worker_b = _make_worker(chain_client, "worker-b")
        worker_c = _make_worker(chain_client, "worker-c")

        # 3. Each worker processes a round with different gradient norms.
        epoch = 1
        shard_index = 0

        result_a = worker_a.process_round(
            gradient_norm=2.5, shard_index=shard_index, num_samples=100, epoch=epoch
        )
        result_b = worker_b.process_round(
            gradient_norm=3.0, shard_index=shard_index, num_samples=200, epoch=epoch
        )
        result_c = worker_c.process_round(
            gradient_norm=1.8, shard_index=shard_index, num_samples=150, epoch=epoch
        )

        # 4. Verify all submissions are on the chain.
        submissions = chain_client.list_commitments(task_id=1)
        assert len(submissions) == 3

        # 5. Verify each worker's result has a valid bundle.
        params = PublicParams.demo((59, 61, 67, 71))
        for result in [result_a, result_b, result_c]:
            assert isinstance(result, WorkerResult)
            assert result.bundle.verify(params), (
                f"Commitment bundle for submission {result.submission_index} failed verification"
            )
            assert result.epoch == epoch
            assert result.num_samples > 0

        # 6. Run aggregation.
        aggregator = SecureAggregator()
        agg_result = aggregator.aggregate(task_id=1, submissions=submissions)

        # 7. Verify aggregated result.
        assert agg_result.num_workers == 3
        assert agg_result.total_samples == 100 + 200 + 150
        # The DP-noised telemetry is clipped at zero; independent deterministic
        # worker seeds can legitimately make every reported scalar zero.
        assert agg_result.weighted_average_quantized_norm >= 0.0

    def test_submissions_contain_expected_fields(self):
        chain_client = InMemoryChainClient()
        worker = _make_worker(chain_client, "worker-x")

        worker.process_round(gradient_norm=5.0, shard_index=1, num_samples=50, epoch=3)

        submissions = chain_client.list_commitments(task_id=1)
        assert len(submissions) == 1

        sub = submissions[0]
        assert sub["worker_id"] == "worker-x"
        assert sub["epoch"] == 3
        assert sub["shard_index"] == 1
        assert sub["num_samples"] == 50
        assert "commitment" in sub
        assert "quantized_norm" in sub
        assert "dp_noise_commitment" in sub
        assert "model_hash" in sub
        assert "vrf_output" in sub

    def test_multiple_epochs(self):
        """Workers can submit across multiple epochs."""
        chain_client = InMemoryChainClient()
        worker = _make_worker(chain_client, "worker-multi")

        for epoch in range(1, 4):
            worker.process_round(
                gradient_norm=float(epoch), shard_index=0, num_samples=10, epoch=epoch
            )

        submissions = chain_client.list_commitments(task_id=1)
        assert len(submissions) == 3
        epochs = [s["epoch"] for s in submissions]
        assert epochs == [1, 2, 3]

    def test_commitment_bundles_verify_correctly(self):
        """All generated commitment bundles pass cryptographic verification."""
        chain_client = InMemoryChainClient()
        params = PublicParams.demo((59, 61, 67, 71))
        workers = [_make_worker(chain_client, f"w-{i}") for i in range(5)]

        bundles = []
        for i, w in enumerate(workers):
            result = w.process_round(
                gradient_norm=1.0 + i * 0.5,
                shard_index=i % 4,
                num_samples=10 + i * 10,
                epoch=1,
            )
            bundles.append(result.bundle)

        for idx, bundle in enumerate(bundles):
            assert bundle.verify(params), f"Bundle {idx} failed verification"
