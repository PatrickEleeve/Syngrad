from __future__ import annotations

from importlib import import_module

__all__ = [
    "AggregatedResult",
    "AggregatorClient",
    "AggregatorGrpcServer",
    "AuditDisclosureLedger",
    "ChainConfig",
    "CommitmentBundle",
    "DHMaskingProtocol",
    "DifferentialPrivacy",
    "DpPolicy",
    "FLConfig",
    "FLWorker",
    "FedAvgChain",
    "FedAvgChainStrategy",
    "FlowerContractError",
    "GradientQuantizer",
    "IPFSClient",
    "InMemoryChainClient",
    "LocalBatchLoader",
    "LocalFileStorage",
    "LocalTrainer",
    "ModelShard",
    "PairwiseMaskingProtocol",
    "PrivacyConfig",
    "RDPAccountant",
    "SecureAggregator",
    "SimpleMaskingProtocol",
    "SubstrateRPCClient",
    "TorchDataLoader",
    "TrainResult",
    "TrainerConfig",
    "WorkerConfig",
    "WorkerResult",
    "bind_workers_to_shards",
    "build_demo_trainer",
    "compute_model_version_root",
    "plan_model_shards",
]

_EXPORTS = {
    "AggregatedResult": (".aggregator", "AggregatedResult"),
    "AggregatorClient": (".worker", "AggregatorClient"),
    "AggregatorGrpcServer": (".aggregator", "AggregatorGrpcServer"),
    "ChainConfig": (".config", "ChainConfig"),
    "CommitmentBundle": (".round_commitment", "CommitmentBundle"),
    "DpPolicy": (".dp", "DpPolicy"),
    "DHMaskingProtocol": (".secure_agg", "DHMaskingProtocol"),
    "DifferentialPrivacy": (".dp", "DifferentialPrivacy"),
    "FLConfig": (".config", "FLConfig"),
    "FLWorker": (".worker", "FLWorker"),
    "FedAvgChain": (".strategy", "FedAvgChain"),
    "FedAvgChainStrategy": (".strategy", "FedAvgChainStrategy"),
    "FlowerContractError": (".strategy", "FlowerContractError"),
    "GradientQuantizer": (".gradient_quantizer", "GradientQuantizer"),
    "IPFSClient": (".ipfs_client", "IPFSClient"),
    "InMemoryChainClient": (".chain_client", "InMemoryChainClient"),
    "LocalBatchLoader": (".data_loader", "LocalBatchLoader"),
    "LocalFileStorage": (".ipfs_client", "LocalFileStorage"),
    "ModelShard": (".model_sharding", "ModelShard"),
    "build_demo_trainer": (".worker", "build_demo_trainer"),
    "bind_workers_to_shards": (".model_sharding", "bind_workers_to_shards"),
    "LocalTrainer": (".trainer", "LocalTrainer"),
    "PairwiseMaskingProtocol": (".secure_agg", "PairwiseMaskingProtocol"),
    "plan_model_shards": (".model_sharding", "plan_model_shards"),
    "PrivacyConfig": (".config", "PrivacyConfig"),
    "AuditDisclosureLedger": (".dp", "AuditDisclosureLedger"),
    "RDPAccountant": (".dp", "RDPAccountant"),
    "SecureAggregator": (".aggregator", "SecureAggregator"),
    "SimpleMaskingProtocol": (".secure_agg", "SimpleMaskingProtocol"),
    "SubstrateRPCClient": (".chain_client", "SubstrateRPCClient"),
    "TorchDataLoader": (".data_loader", "TorchDataLoader"),
    "TrainResult": (".trainer", "TrainResult"),
    "TrainerConfig": (".trainer", "TrainerConfig"),
    "WorkerConfig": (".config", "WorkerConfig"),
    "WorkerResult": (".worker", "WorkerResult"),
    "compute_model_version_root": (".strategy", "compute_model_version_root"),
}


def __getattr__(name: str):
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    module_name, attr_name = _EXPORTS[name]
    value = getattr(import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value
