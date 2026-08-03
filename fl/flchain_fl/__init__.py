from __future__ import annotations

from importlib import import_module

__all__ = [
    "AggregatedResult",
    "AggregatorClient",
    "AggregatorGrpcServer",
    "ChainConfig",
    "CommitmentBundle",
    "DpPolicy",
    "DHMaskingProtocol",
    "DifferentialPrivacy",
    "FLConfig",
    "FLWorker",
    "FedAvgChainStrategy",
    "GradientQuantizer",
    "IPFSClient",
    "InMemoryChainClient",
    "LocalBatchLoader",
    "LocalFileStorage",
    "ModelShard",
    "build_ceremony_transcript",
    "build_demo_trainer",
    "bind_workers_to_shards",
    "LocalTrainer",
    "load_ceremony_transcript",
    "load_public_params",
    "PairwiseMaskingProtocol",
    "plan_model_shards",
    "PrivacyConfig",
    "PublicParams",
    "AuditDisclosureLedger",
    "RDPAccountant",
    "save_public_params",
    "SecureAggregator",
    "SimpleMaskingProtocol",
    "SubstrateRPCClient",
    "TorchDataLoader",
    "TrainResult",
    "TrainerConfig",
    "VSSConfig",
    "VSSProver",
    "WorkerConfig",
    "WorkerResult",
]

_EXPORTS = {
    "AggregatedResult": (".aggregator", "AggregatedResult"),
    "AggregatorClient": (".worker", "AggregatorClient"),
    "AggregatorGrpcServer": (".aggregator", "AggregatorGrpcServer"),
    "ChainConfig": (".config", "ChainConfig"),
    "CommitmentBundle": (".vss_prover", "CommitmentBundle"),
    "DpPolicy": (".vss_prover", "DpPolicy"),
    "DHMaskingProtocol": (".secure_agg", "DHMaskingProtocol"),
    "DifferentialPrivacy": (".dp", "DifferentialPrivacy"),
    "FLConfig": (".config", "FLConfig"),
    "FLWorker": (".worker", "FLWorker"),
    "FedAvgChainStrategy": (".strategy", "FedAvgChainStrategy"),
    "GradientQuantizer": (".gradient_quantizer", "GradientQuantizer"),
    "IPFSClient": (".ipfs_client", "IPFSClient"),
    "InMemoryChainClient": (".chain_client", "InMemoryChainClient"),
    "LocalBatchLoader": (".data_loader", "LocalBatchLoader"),
    "LocalFileStorage": (".ipfs_client", "LocalFileStorage"),
    "ModelShard": (".model_sharding", "ModelShard"),
    "build_ceremony_transcript": (".ceremony", "build_ceremony_transcript"),
    "build_demo_trainer": (".worker", "build_demo_trainer"),
    "bind_workers_to_shards": (".model_sharding", "bind_workers_to_shards"),
    "LocalTrainer": (".trainer", "LocalTrainer"),
    "load_ceremony_transcript": (".ceremony", "load_ceremony_transcript"),
    "load_public_params": (".vss_prover", "load_public_params"),
    "PairwiseMaskingProtocol": (".secure_agg", "PairwiseMaskingProtocol"),
    "plan_model_shards": (".model_sharding", "plan_model_shards"),
    "PrivacyConfig": (".config", "PrivacyConfig"),
    "PublicParams": (".vss_prover", "PublicParams"),
    "AuditDisclosureLedger": (".dp", "AuditDisclosureLedger"),
    "RDPAccountant": (".dp", "RDPAccountant"),
    "save_public_params": (".vss_prover", "save_public_params"),
    "SecureAggregator": (".aggregator", "SecureAggregator"),
    "SimpleMaskingProtocol": (".secure_agg", "SimpleMaskingProtocol"),
    "SubstrateRPCClient": (".chain_client", "SubstrateRPCClient"),
    "TorchDataLoader": (".data_loader", "TorchDataLoader"),
    "TrainResult": (".trainer", "TrainResult"),
    "TrainerConfig": (".trainer", "TrainerConfig"),
    "VSSConfig": (".vss_prover", "VSSConfig"),
    "VSSProver": (".vss_prover", "VSSProver"),
    "WorkerConfig": (".config", "WorkerConfig"),
    "WorkerResult": (".worker", "WorkerResult"),
}


def __getattr__(name: str):
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    module_name, attr_name = _EXPORTS[name]
    value = getattr(import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value
