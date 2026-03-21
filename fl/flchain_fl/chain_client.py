from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import time
from typing import Any

from .vss_prover import CommitmentBundle, PublicParams


@dataclass(slots=True)
class TaskRecord:
    task_id: int
    model_hash: str
    submissions: list[dict[str, Any]] = field(default_factory=list)


class InMemoryChainClient:
    def __init__(self) -> None:
        self.tasks: dict[int, TaskRecord] = {}

    def create_task(self, task_id: int, model_hash: str, **_: Any) -> None:
        self.tasks.setdefault(task_id, TaskRecord(task_id=task_id, model_hash=model_hash))

    def bootstrap_demo_state(
        self,
        *,
        task_id: int,
        model_hash: str,
        **_: Any,
    ) -> None:
        self.create_task(task_id, model_hash)

    def register_worker(self, worker_id: str, **_: Any) -> None:
        return None

    def submit_commitment(self, task_id: int, payload: dict[str, Any]) -> int:
        if task_id not in self.tasks:
            raise KeyError(f"task {task_id} is not registered")
        self.tasks[task_id].submissions.append(payload)
        return len(self.tasks[task_id].submissions) - 1

    def list_commitments(self, task_id: int) -> list[dict[str, Any]]:
        if task_id not in self.tasks:
            return []
        return list(self.tasks[task_id].submissions)

    def wait_until_ready(self, timeout: float = 0.0, interval: float = 0.0) -> bool:
        del timeout, interval
        return True


class SubstrateRPCClient:
    """Client for interacting with a Substrate-based FLChain node via JSON-RPC."""

    def __init__(
        self,
        rpc_url: str = "ws://127.0.0.1:9944",
        *,
        signer_uri: str = "//Alice",
        sudo_uri: str | None = None,
        auto_seal: bool = True,
    ) -> None:
        try:
            from substrateinterface import Keypair, SubstrateInterface  # type: ignore[import-untyped]
        except ImportError as exc:
            raise ImportError(
                "The 'substrate-interface' package is required for SubstrateRPCClient. "
                "Install it with: pip install substrate-interface"
            ) from exc

        self._rpc_url = rpc_url
        self._auto_seal = auto_seal
        self._task_parameter_count = 7_000_000_000
        self._default_worker_stats = {
            "avg_norm_quantized": 0,
            "std_norm_quantized": 1_000_000_000,
        }

        try:
            self._substrate = SubstrateInterface(url=rpc_url)
            self._signer = Keypair.create_from_uri(signer_uri)
            self._sudo_signer = Keypair.create_from_uri(sudo_uri or signer_uri)
        except Exception as exc:
            raise ConnectionError(
                f"Failed to connect to Substrate node at {rpc_url}: {exc}"
            ) from exc

    @property
    def account_id(self) -> str:
        return self._signer.ss58_address

    def is_connected(self) -> bool:
        try:
            self._substrate.get_chain_head()
            return True
        except Exception:
            return False

    def wait_until_ready(self, timeout: float = 60.0, interval: float = 1.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.is_connected():
                return True
            time.sleep(interval)
        raise TimeoutError(f"Timed out waiting for Substrate RPC at {self._rpc_url}")

    def seal_block(self, *, create_empty: bool = False, finalize: bool = True) -> dict[str, Any]:
        try:
            response = self._substrate.rpc_request(
                "engine_createBlock",
                [create_empty, finalize, None],
            )
            if "result" not in response:
                raise ValueError(response.get("error"))
            return response["result"]
        except Exception as exc:
            raise ConnectionError(f"engine_createBlock RPC failed: {exc}") from exc

    def create_task(
        self,
        task_id: int,
        model_hash: str,
        *,
        model_name: str | None = None,
        crt_primes: tuple[int, ...] | list[int] | None = None,
        threshold: int | None = None,
        min_train_steps: int = 50,
        epoch: int = 1,
        parameter_count: int | None = None,
    ) -> str:
        existing = self._query_value("TaskRegistry", "Tasks", [task_id])
        if existing is not None:
            return "exists"

        next_task_id = self._query_value("TaskRegistry", "NextTaskId")
        if next_task_id != task_id:
            raise ConnectionError(
                f"TaskRegistry next task id is {next_task_id}, but worker is configured for task {task_id}"
            )

        crt_primes = tuple(crt_primes or (59, 61, 67, 71))
        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="create_task",
            call_params={
                "params": {
                    "epoch": epoch,
                    "model_name": _bounded_vec(list((model_name or model_hash).encode())),
                    "parameter_count": parameter_count or self._task_parameter_count,
                    "num_shards": len(crt_primes),
                    "model_hash": _normalize_hash32(model_hash),
                    "min_train_steps": min_train_steps,
                    "crt_primes": _bounded_vec(list(crt_primes)),
                }
            },
        )
        return self._submit_call(call, keypair=self._sudo_signer, sudo=True)

    def set_public_params(
        self,
        task_id: int,
        params: PublicParams,
        *,
        randomness_bound_l: int = 1_000_000,
    ) -> str:
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="set_public_params",
            call_params={
                "task_id": task_id,
                "params": {
                    "rsa_modulus": _blob(params.rsa_modulus),
                    "generator_g": _blob(params.generator_g),
                    "generator_h": _blob(params.generator_h),
                    "threshold": params.threshold,
                    "randomness_bound_l": randomness_bound_l,
                },
            },
        )
        return self._submit_call(call, keypair=self._sudo_signer, sudo=True)

    def update_worker_record(
        self,
        *,
        worker_account: str | None = None,
        avg_norm_quantized: int = 0,
        std_norm_quantized: int = 1_000_000_000,
    ) -> str:
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="update_worker_record",
            call_params={
                "worker": worker_account or self.account_id,
                "avg_norm_quantized": avg_norm_quantized,
                "std_norm_quantized": std_norm_quantized,
            },
        )
        return self._submit_call(call, keypair=self._sudo_signer, sudo=True)

    def bootstrap_demo_state(
        self,
        *,
        task_id: int,
        model_hash: str,
        crt_primes: tuple[int, ...] | list[int],
        threshold: int,
        min_train_steps: int = 50,
        worker_id: str | None = None,
    ) -> None:
        self.register_worker(worker_id or self.account_id)

        params = PublicParams.demo(tuple(crt_primes), threshold=threshold)
        self.create_task(
            task_id,
            model_hash,
            crt_primes=tuple(crt_primes),
            threshold=threshold,
            min_train_steps=min_train_steps,
        )

        task_public_params = self._query_value("FlPow", "TaskPublicParams", [task_id])
        if task_public_params is None:
            self.set_public_params(task_id, params)

        worker_record = self._query_value("FlPow", "WorkerRecords", [self.account_id])
        if worker_record is None:
            self.update_worker_record(
                worker_account=self.account_id,
                avg_norm_quantized=self._default_worker_stats["avg_norm_quantized"],
                std_norm_quantized=self._default_worker_stats["std_norm_quantized"],
            )

    def register_worker(
        self,
        worker_id: str,
        *,
        gpu_memory_gb: int = 16,
        bandwidth_mbps: int = 1_000,
        reliability_bps: int = 9_500,
        max_concurrent_shards: int = 1,
    ) -> str:
        del worker_id
        existing = self._query_value("TaskRegistry", "WorkerCapabilities", [self.account_id])
        if existing is not None:
            return "exists"

        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="register_worker",
            call_params={
                "gpu_memory_gb": gpu_memory_gb,
                "bandwidth_mbps": bandwidth_mbps,
                "reliability_bps": reliability_bps,
                "max_concurrent_shards": max_concurrent_shards,
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def submit_commitment(self, task_id: int, payload: dict[str, Any]) -> str:
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="submit_commitment",
            call_params={
                "commitment": self._commitment_payload(task_id, payload),
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def list_commitments(self, task_id: int) -> list[dict[str, Any]]:
        result = self._query_value("FlPow", "VerifiedCommitments", [task_id])
        return list(result or [])

    def get_worker_record(self, worker_id: str) -> dict[str, Any] | None:
        result = self._query_value(
            "FlPow",
            "WorkerRecords",
            [self._resolve_account_id(worker_id)],
        )
        return dict(result) if result is not None else None

    def get_reward_balance(self, worker_id: str) -> int:
        result = self._query_value(
            "Rewards",
            "RewardBalances",
            [self._resolve_account_id(worker_id)],
        )
        return int(result or 0)

    def get_reputation(self, worker_id: str) -> int:
        result = self._query_value(
            "Rewards",
            "ReputationScores",
            [self._resolve_account_id(worker_id)],
        )
        return int(result or 0)

    def get_delegates(self) -> dict[str, Any]:
        delegate_ids = list(self._query_value("Dpos", "ActiveDelegates") or [])
        delegates = []
        for delegate_id in delegate_ids:
            candidate = self._query_value("Dpos", "Candidates", [delegate_id]) or {}
            delegates.append(
                {
                    "delegate_id": delegate_id,
                    "stake": int(candidate.get("stake", 0)),
                    "reputation": int(candidate.get("reputation", 0)),
                }
            )
        return {
            "delegates": delegates,
            "election_round": int(self._query_value("Dpos", "ElectionRound") or 0),
        }

    def _commitment_payload(self, task_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        bundle = payload.get("bundle")
        if not isinstance(bundle, CommitmentBundle):
            raise TypeError("Substrate submission requires payload['bundle'] to be a CommitmentBundle")
        if bundle.vss_bundle is None:
            raise TypeError(
                "Substrate submission requires the Rust VSS backend because the on-chain pallet "
                "expects the Boudot-style range proof payload"
            )

        return {
            "worker": self.account_id,
            "task_id": task_id,
            "shard_index": int(payload["shard_index"]),
            "epoch": int(payload["epoch"]),
            "gradient_commitment": {
                "value": _blob(bundle.commitment),
            },
            "range_proof": _runtime_range_proof(bundle.range_proof, bundle.quantized_norm),
            "mod_proof": _runtime_mod_proof(bundle.mod_proof, bundle.quantized_norm),
            "gradient_norm_quantized": int(bundle.quantized_norm),
            "num_samples": int(payload["num_samples"]),
            "num_steps": int(payload["num_steps"]),
            "dp_noise_commitment": _hex_or_hash32(payload["dp_noise_commitment"]),
            "vrf_output": _hex_or_hash32(payload["vrf_output"]),
            "submitted_at": int(payload.get("submitted_at", 0)),
            "model_hash": _normalize_hash32(payload["model_hash"]),
        }

    def _submit_call(self, call: Any, *, keypair: Any, sudo: bool = False) -> str:
        try:
            extrinsic_call = call
            signing_keypair = keypair
            if sudo:
                extrinsic_call = self._substrate.compose_call(
                    call_module="Sudo",
                    call_function="sudo",
                    call_params={"call": call.value},
                )
                signing_keypair = self._sudo_signer

            extrinsic = self._substrate.create_signed_extrinsic(
                call=extrinsic_call,
                keypair=signing_keypair,
                nonce=self._substrate.get_account_nonce(signing_keypair.ss58_address),
            )
            receipt = self._substrate.submit_extrinsic(
                extrinsic,
                wait_for_inclusion=False,
            )
            if self._auto_seal:
                self.seal_block()
                self._assert_latest_block_success(str(receipt.extrinsic_hash))
            return str(receipt.extrinsic_hash)
        except Exception as exc:
            raise ConnectionError(f"Extrinsic submission failed: {exc}") from exc

    def _assert_latest_block_success(self, extrinsic_hash: str) -> None:
        block_hash = self._substrate.get_chain_head()
        events = [event.value for event in self._substrate.get_events(block_hash)]
        apply_events = [
            event
            for event in events
            if event.get("phase") == "ApplyExtrinsic"
        ]
        if not apply_events:
            raise ConnectionError(
                f"Extrinsic {extrinsic_hash} sealed into block {block_hash}, but no apply events were found"
            )

        extrinsic_idx = max(int(event.get("extrinsic_idx", -1)) for event in apply_events)
        block_events = [
            event for event in apply_events if int(event.get("extrinsic_idx", -1)) == extrinsic_idx
        ]

        for event in block_events:
            if event.get("module_id") == "System" and event.get("event_id") == "ExtrinsicFailed":
                raise ConnectionError(
                    f"Extrinsic {extrinsic_hash} failed in block {block_hash}: "
                    f"{event.get('attributes', {}).get('dispatch_error')}"
                )

            if event.get("module_id") == "Sudo" and event.get("event_id") in {"Sudid", "SudoAsDone"}:
                sudo_result = event.get("attributes", {}).get("sudo_result")
                if isinstance(sudo_result, dict) and "Err" in sudo_result:
                    raise ConnectionError(
                        f"Sudo call for extrinsic {extrinsic_hash} failed in block {block_hash}: "
                        f"{sudo_result['Err']}"
                    )

    def _query_value(
        self,
        module: str,
        storage_function: str,
        params: list[Any] | None = None,
    ) -> Any:
        try:
            result = self._substrate.query(
                module=module,
                storage_function=storage_function,
                params=params or [],
            )
            return getattr(result, "value", result)
        except Exception as exc:
            raise ConnectionError(
                f"Storage query failed for {module}.{storage_function}: {exc}"
            ) from exc

    def _resolve_account_id(self, worker_id: str | None) -> str:
        if worker_id is None:
            return self.account_id
        if worker_id.startswith("0x") or len(worker_id) >= 32:
            return worker_id
        return self.account_id


def _mapping_get(value: Any, key: str) -> Any:
    if isinstance(value, dict):
        return value[key]
    return getattr(value, key)


def _int_to_bytes(value: int) -> bytes:
    width = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(width, "big")


def _u8_list(value: Any) -> list[int]:
    if isinstance(value, int):
        raw = _int_to_bytes(value)
    elif isinstance(value, str) and value.startswith("0x"):
        raw = bytes.fromhex(value[2:])
    elif isinstance(value, str):
        raw = value.encode()
    else:
        raw = bytes(value)
    return list(raw)


def _int_value(value: Any) -> int:
    if isinstance(value, int):
        return value
    return int.from_bytes(bytes(value), "big")


def _bounded_vec(value: Any) -> list[Any]:
    if isinstance(value, list):
        inner = value
    else:
        inner = list(value)
    return [inner]


def _blob(value: Any) -> list[list[int]]:
    return _bounded_vec(_u8_list(value))


def _normalize_hash32(value: str | bytes | bytearray | memoryview) -> list[int]:
    if isinstance(value, str):
        if value.startswith("0x"):
            raw = bytes.fromhex(value[2:])
        else:
            raw = hashlib.sha256(value.encode()).digest()
    else:
        raw = bytes(value)
    if len(raw) != 32:
        raw = hashlib.sha256(raw).digest()
    return list(raw)


def _hex_or_hash32(value: str | bytes | bytearray | memoryview) -> list[int]:
    if isinstance(value, str) and all(c in "0123456789abcdef" for c in value.lower()) and len(value) == 64:
        return list(bytes.fromhex(value))
    return _normalize_hash32(value)


def _runtime_square_proof(square_proof: Any) -> dict[str, Any]:
    return {
        "root_commitment": _blob(_mapping_get(square_proof, "root_commitment")),
        "t_root": _blob(_mapping_get(square_proof, "t_root")),
        "t_consistency": _blob(_mapping_get(square_proof, "t_consistency")),
        "z_w": _blob(_mapping_get(square_proof, "z_w")),
        "z_r": _blob(_mapping_get(square_proof, "z_r")),
    }


def _runtime_auxiliary_commitment(auxiliary_commitment: Any) -> dict[str, Any]:
    return {
        "value": _blob(_mapping_get(auxiliary_commitment, "value")),
        "square_proof": _runtime_square_proof(
            _mapping_get(auxiliary_commitment, "square_proof")
        ),
    }


def _runtime_range_proof(range_proof: Any, quantized_norm: int) -> dict[str, Any]:
    if hasattr(range_proof, "commitment_t"):
        raise TypeError(
            "The pure-Python VSS prover is not compatible with the on-chain FL-PoW pallet"
        )

    claimed_value = _int_value(_mapping_get(range_proof, "claimed_value"))
    if claimed_value != quantized_norm:
        raise ValueError("range proof claimed_value does not match quantized norm")

    lower = [
        _runtime_auxiliary_commitment(entry)
        for entry in _mapping_get(range_proof, "lower")
    ]
    upper = [
        _runtime_auxiliary_commitment(entry)
        for entry in _mapping_get(range_proof, "upper")
    ]
    if len(lower) != 4 or len(upper) != 4:
        raise ValueError("on-chain range proof requires exactly 4 lower and 4 upper commitments")

    return {
        "claimed_value": claimed_value,
        "lower": lower,
        "upper": upper,
    }


def _runtime_mod_proof(mod_proof: Any, quantized_norm: int) -> dict[str, Any]:
    claimed_value = _int_value(_mapping_get(mod_proof, "claimed_value"))
    if claimed_value != quantized_norm:
        raise ValueError("mod proof claimed_value does not match quantized norm")

    return {
        "claimed_value": claimed_value,
        "shard_prime": int(_mapping_get(mod_proof, "shard_prime")),
        "shard_residue": int(_mapping_get(mod_proof, "shard_residue")),
        "commitment_t": _blob(_mapping_get(mod_proof, "commitment_t")),
        "response_zk": _blob(_mapping_get(mod_proof, "response_zk")),
        "response_zr": _blob(_mapping_get(mod_proof, "response_zr")),
    }
