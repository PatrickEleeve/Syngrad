#!/usr/bin/env python3
"""Real configured PostgreSQL/mTLS/OCI service on a loopback Development chain.

Requires existing PostgreSQL, digest-pinned image and prebuilt Linux node.
No GPU provisioning, Sudo calls, fabricated authorization or signature fixtures.
"""

import argparse
from dataclasses import asdict
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import sys
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))
from compute_cluster_smoke import FinalizingTransport, h, ZERO


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-dev-keys", action="store_true")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--url", default="ws://127.0.0.1:29947")
    parser.add_argument("--model", choices=["gpt2", "llama"], default="gpt2")
    parser.add_argument("--max-seconds", type=int, default=1200)
    parser.add_argument("--lease-seconds", type=int, default=1200)
    parser.add_argument("--submit-blocks", type=int, default=300)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--remote-port", type=int, default=31447)
    parser.add_argument("--artifact-port", type=int, default=31448)
    parser.add_argument("--gpu-island", type=Path, help="installed measured two-host GPU deployment plan")
    args = parser.parse_args()
    gpu_plan = json.loads(args.gpu_island.read_text()) if args.gpu_island else None
    if not args.allow_dev_keys or not args.url.startswith("ws://127.0.0.1:"):
        parser.error("explicit development keys and loopback chain required")
    if (
        args.max_seconds <= 0
        or args.lease_seconds <= 0
        or args.submit_blocks <= 0
        or not all(
            1 <= port <= 65535 for port in (args.remote_port, args.artifact_port)
        )
        or args.remote_port == args.artifact_port
    ):
        parser.error("positive wall-clock budget and distinct valid ports required")

    def timeout(*_):
        raise TimeoutError("service acceptance wall-clock deadline")

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(args.max_seconds)
    import numpy as np
    import torch
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
    import substrateinterface
    from substrateinterface import Keypair
    from transformers import GPT2Config, GPT2LMHeadModel, LlamaConfig, LlamaForCausalLM
    from flchain_fl.compute import JobSpec, LogicalTask, ResourceProfile, NodeProfile
    from flchain_fl.compute.service import WorkerLoop
    from flchain_fl.compute_chain import ComputeSettlementClient, AuthorizationBinding
    from flchain_fl.compute_protocol import (
        provider_registration_payload,
        canonical_quote_hash,
    )
    from flchain_fl.compute_artifacts import LocalArtifactStore
    from flchain_fl.compute_cluster_pki import create_cluster_pki
    from flchain_fl.compute_remote import RemoteClient, RemoteTransportError
    from flchain_fl.compute_remote_worker import configured_worker
    from flchain_fl.compute_service_remote import configured_remote_port
    from flchain_fl.compute_workloads import (
        builtin_registry,
        WorkloadManifest,
        canonical_digest,
    )
    from flchain_fl.compute_general_model import POLICY_ID, MAX_BYTES
    if gpu_plan:
        from flchain_fl.compute_general_gpu import POLICY_ID
        from flchain_fl.compute_distributed import IslandTrainingPolicy
        from general_gpu_service_deploy import configure_gpu_service
        gpu_policy = IslandTrainingPolicy.parse(gpu_plan["policy"])
    from flchain_fl.general_lm import bundle_manifest, sha256

    os.umask(0o077)
    root = args.root.resolve()
    root.mkdir(parents=True, exist_ok=args.resume)
    private = root / "private"
    private.mkdir(exist_ok=args.resume)
    report = {
        "status": "RUNNING",
        "run": uuid.uuid4().hex,
        "model": args.model,
        "scope": "single Linux host, actual configured service and finalized Development chain; not mainnet or multi-host acceptance",
        "transactions": [],
        "checks": {},
    }

    if gpu_plan:
        report["scope"] = "two physical Linux GPU hosts, one CUDA DDP rank per host, isolated reference replay, Development-chain settlement"
    if args.resume:
        report = json.loads((root / "result.json").read_text())
        report.setdefault("resumes", []).append(
            {
                "previous_status": report["status"],
                "previous_error": report.pop("error", None),
            }
        )
        report["status"] = "RUNNING"
    for port_number in (args.remote_port, args.artifact_port):
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", port_number))

    def save():
        temporary = root / "result.tmp"
        temporary.write_text(json.dumps(report, indent=2, default=str))
        temporary.replace(root / "result.json")

    save()
    real = substrateinterface.SubstrateInterface

    def connect(*a, **kw):
        from flchain_fl.compute_rpc import enable_read_reconnect

        rpc = enable_read_reconnect(real(*a, **kw))
        original = rpc.rpc_request

        def normalized(method, params, *a, **kw):
            response = original(method, params, *a, **kw)
            if method == "chain_getBlock" and response.get("result"):
                block = response["result"]["block"]
                block["extrinsics"] = [
                    "0x" + bytes(x).hex() if isinstance(x, list) else x
                    for x in block["extrinsics"]
                ]
            return response

        rpc.rpc_request = normalized
        return FinalizingTransport(rpc, report["transactions"], save)

    substrateinterface.SubstrateInterface = connect
    servers = []
    control = port = None
    stop = threading.Event()
    thread = None
    try:
        rpc = connect(url=args.url)
        rpc.init_runtime()
        assert rpc.rpc_request("system_chainType", [])["result"] == "Development"
        genesis = rpc.get_block_hash(0)
        runtime = rpc.rpc_request("state_getRuntimeVersion", [])["result"][
            "specVersion"
        ]
        report["genesis"] = genesis
        report["runtime"] = runtime

        def key(n):
            return Keypair.create_from_uri("//" + n, ss58_format=rpc.ss58_format)

        alice, bob, worker, dave, eve, ferdie = map(
            key, ["Alice", "Bob", "Bob//compute", "Dave", "Eve", "Ferdie"]
        )
        customer, provider, verifier, arbitrator, relayer = [
            ComputeSettlementClient(rpc, k) for k in [alice, bob, dave, eve, ferdie]
        ]

        def query(name, params=()):
            return rpc.query(
                "ComputeSettlement",
                name,
                params=list(params),
                block_hash=rpc.get_chain_finalised_head(),
            ).value

        if not args.resume:
            price = 10**12
            assert query("Enabled") is True
            for account, client, role in [(dave, verifier, 2), (eve, arbitrator, 3)]:
                if query("Roles", [account.ss58_address]) == 0:
                    client.register_role(role)
                if int(query("Bonds", [account.ss58_address])) < 10 * price:
                    client.bond(10 * price)
            island = gpu_plan["island_hash"] if gpu_plan else h("general-service-island")
            operator = h("general-service-operator")
            if query("Providers", [bob.ss58_address]) is None:
                payload = provider_registration_payload(
                    genesis, bob.public_key, bob.public_key, operator, island
                )
                provider.register_provider(
                    "0x" + worker.public_key.hex(),
                    bob.ss58_address,
                    operator,
                    island,
                    worker.sign(payload),
                )
            if int(query("Bonds", [bob.ss58_address])) < 10 * price:
                provider.bond(10 * price)
            torch.manual_seed(11)
            model = (
                GPT2LMHeadModel(
                    GPT2Config(
                        vocab_size=32, n_positions=16, n_embd=16, n_layer=1, n_head=2
                    )
                )
                if args.model == "gpt2"
                else LlamaForCausalLM(
                    LlamaConfig(
                        vocab_size=32,
                        hidden_size=16,
                        intermediate_size=32,
                        num_hidden_layers=1,
                        num_attention_heads=2,
                        num_key_value_heads=2,
                    )
                )
            )
            model.save_pretrained(root / "model", safe_serialization=True)
            np.save(root / "tokens.npy", np.arange(321, dtype=np.int64) % 32)
            training = dict(
                model_files=bundle_manifest(root / "model"),
                tokens_sha256=sha256(root / "tokens.npy"),
                context=4,
                steps=50,
                batch_size=2,
                learning_rate=0.001,
                max_grad_norm=1.0,
                seed=7,
                device="cuda" if gpu_plan else "cpu",
                parallelism="ddp",
                world_size=2,
            )
            profile = dict(
                id="general-lm-tiny-" + args.model + ("-gpu-v1" if gpu_plan else "-v1"),
                spec=training,
                cpus=2,
                memory_mib=4096,
                seconds=180,
                max_bytes=MAX_BYTES,
            )
            registry = builtin_registry(
                args.image, architecture="amd64", device="cuda" if gpu_plan else "cpu",
                general_profiles=[] if gpu_plan else [profile],
                general_gpu_profiles=[profile] if gpu_plan else [],
                distributed_policy=gpu_policy if gpu_plan else None
            )
            descriptor = registry.resolve(profile["id"])
            image_hash = args.image.split("@")[1]
            cutoff = int(time.time()) + args.lease_seconds
            artifacts = LocalArtifactStore(root / "artifacts")
            common = dict(
                tenant="general-service",
                readers=("worker-a", "verifier"),
                obligations=("service-" + report["run"],),
                retain_until=cutoff + 3600,
                safety_period=7,
                environment_digest=image_hash,
            )
            files = {}
            for name in [
                *("model/" + n for n in training["model_files"]),
                "tokens.npy",
            ]:
                item = artifacts.publish((root / name).read_bytes(), **common)
                files[name] = {
                    "manifest_hash": item.manifest_hash,
                    "sha256": item.content_sha256,
                }
            submitted = {"workload": profile["id"], "profile": canonical_digest(profile)}
            if gpu_plan:
                from flchain_fl.compute_general_gpu import parameters
                submitted = parameters(profile)
            manifest = WorkloadManifest(
                {
                    "id": profile["id"],
                    "version": 1,
                    "digest": descriptor.digest,
                    "params": submitted,
                },
                files,
                delivery={
                    "version": 2,
                    "max_total_bytes": MAX_BYTES,
                    "shard_bytes": 1048576,
                },
            )
            primary = artifacts.publish(
                manifest.canonical_bytes(),
                format="application/vnd.flchain.workload+json",
                **common,
            )
            job_id = h(report["run"] + "job")
            unit = h(report["run"] + "unit")
            job = JobSpec(
                job_id,
                "general-service",
                (LogicalTask("train"),),
                POLICY_ID,
                image_hash,
                ("sha256:" + primary.manifest_hash,),
                "builtin-result-v1",
                ResourceProfile(2, 4096, 1, 20000) if gpu_plan else ResourceProfile(2, 4096),
                (gpu_policy.island_id,) if gpu_plan else ("local",),
                "identified",
                3 * price,
                "drain",
                "bounded",
            )
            report.update(
                job_id=job_id,
                chain_unit_id=unit,
                profile=profile,
                image=args.image,
                descriptor_digest=descriptor.digest,
            )
            save()
            customer.create_job(job_id, "0x" + job.spec_hash[7:], job.budget_raw)
            height = rpc.get_block_number(rpc.get_chain_finalised_head())
            terms = dict(
                service="Compute",
                maturity="SuccessOnly",
                provider=bob.ss58_address,
                signing_key="0x" + worker.public_key.hex(),
                beneficiary=bob.ss58_address,
                verifier=dave.ss58_address,
                arbitrator=eve.ss58_address,
                quote_hash=ZERO,
                image_digest="0x" + image_hash[7:],
                input_manifest_hash="0x" + primary.manifest_hash,
                parent_unit=None,
                audit_scope=ZERO,
                parent_receipt=ZERO,
                required_audits=0,
                generation=1,
                price=price,
                liability=price,
                submit_by=height + args.submit_blocks,
                verify_by=height + args.submit_blocks + 40,
                challenge_period=2,
                arbitrate_by=height + args.submit_blocks + 80,
                challenge_deposit=1000,
            )
            terms["quote_hash"] = canonical_quote_hash(genesis, job_id, unit, terms)
            customer.reserve(job_id, unit, terms)
            offered = query("Units", [job_id, unit])
            verifier.approve_role_contract(
                job_id, unit, 2, terms["quote_hash"], offered["verifier_liability"]
            )
            arbitrator.approve_role_contract(
                job_id, unit, 3, terms["quote_hash"], offered["arbitrator_liability"]
            )
            provider.accept(job_id, unit)
            binding = AuthorizationBinding(
                job,
                "train",
                unit,
                1,
                terms["quote_hash"],
                terms["input_manifest_hash"],
                gpu_policy.island_id if gpu_plan else "local",
                island,
                cutoff,
            )
            contracts = {
                "job": json.loads(job.storage_json()),
                "bindings": [{k: v for k, v in asdict(binding).items() if k != "spec"}],
            }
            (private / "contracts.json").write_text(json.dumps(contracts))
            schema = "general_service_" + report["run"]
            base_dsn = os.environ["GENERAL_SERVICE_DSN"]
            with psycopg.connect(base_dsn, autocommit=True) as db:
                db.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            os.environ["GENERAL_SERVICE_CASE_DSN"] = make_conninfo(
                base_dsn, options="-c search_path=" + schema
            )
            pki = private / "pki"
            identities = create_cluster_pki(
                pki,
                server_hosts=["localhost", "127.0.0.1"],
                workers=["worker-a", "intruder"],
            )
            (private / "grant-secret.bin").write_bytes(os.urandom(32))
            node = NodeProfile(
                "worker-a",
                "local",
                bob.ss58_address,
                "amd64",
                2,
                4096,
                0,
                "",
                0,
                "local",
                1,
                (POLICY_ID,),
                ("general-service",),
                (image_hash,),
                int(time.time()),
                1800,
            )
            config = dict(
                version=1,
                deployment="local-dev",
                allow_dev_keys=True,
                rpc_url=args.url,
                genesis_hash=genesis,
                expected_spec_version=runtime,
                dsn_env="GENERAL_SERVICE_CASE_DSN",
                contracts_file=str(private / "contracts.json"),
                registry_image=args.image,
                device="cpu",
                general_profiles=[profile],
                general_reference_workspace=str(root / "reference"),
                workspace_root=str(root),
                artifact_root=str(root / "artifacts"),
                queue_db=str(root / "queue.sqlite"),
                signer_journal_root=str(root / "signatures"),
                grant_secret_file=str(private / "grant-secret.bin"),
                artifact_url=f"https://localhost:{args.artifact_port}",
                remote_bind=["127.0.0.1", args.remote_port],
                artifact_bind=["127.0.0.1", args.artifact_port],
                tls={
                    "cert_file": str(pki / "coordinator/cert.pem"),
                    "key_file": str(pki / "coordinator/key.pem"),
                    "ca_file": str(pki / "coordinator/ca.pem"),
                },
                provider_keys={"train": {"dev_uri": "//Bob//compute"}},
                beneficiary_keys={"train": {"dev_uri": "//Bob"}},
                relayer_key={"dev_uri": "//Ferdie"},
                verifier_key={"dev_uri": "//Dave"},
                service_capacity=[
                    {
                        "account": k.ss58_address,
                        "role": role,
                        "slots": 1,
                        "minimum_bond_raw": price,
                        "audit_evidence_hash": "sha256:"
                        + hashlib.sha256(b"local-designated-acceptance").hexdigest(),
                        "valid_until": cutoff,
                    }
                    for k, role in [(dave, "verifier"), (eve, "arbitrator")]
                ],
                unit_workers={"train": "worker-a"},
                workers={
                    "worker-a": {
                        "tls_sha256": identities["workers"][0]["certificate_sha256"],
                        "profile": asdict(node),
                        "gpu_devices": [],
                        "gpu_model": "",
                    }
                },
                coordinator_ttl=600,
                attempt_ttl=600,
                resource_lease_seconds=600,
                client_request_id=report["run"],
            )
            (private / "coordinator.json").write_text(json.dumps(config))
        else:
            price = 10**12
            config = json.loads((private / "coordinator.json").read_text())
            assert config["registry_image"] == args.image
            assert (
                config["genesis_hash"] == genesis
                and config["expected_spec_version"] == runtime
            )
            contracts = json.loads((private / "contracts.json").read_text())
            job_id, unit, profile = (
                report["job_id"],
                report["chain_unit_id"],
                report["profile"],
            )
            cutoff = contracts["bindings"][0]["submit_until"]
            pki = private / "pki"
            identities = json.loads((pki / "identities.json").read_text())
            schema = "general_service_" + report["run"]
            os.environ["GENERAL_SERVICE_CASE_DSN"] = make_conninfo(
                os.environ["GENERAL_SERVICE_DSN"], options="-c search_path=" + schema
            )
            config.update(
                remote_bind=["127.0.0.1", args.remote_port],
                artifact_bind=["127.0.0.1", args.artifact_port],
                artifact_url=f"https://localhost:{args.artifact_port}",
            )
            (private / "coordinator.json").write_text(json.dumps(config))
        if gpu_plan:
            config = configure_gpu_service(config, gpu_plan, root, profile, contracts, bob.ss58_address)
            (private / "coordinator.json").write_text(json.dumps(config))
            (root / "agents-ready-request.json").write_text(json.dumps({"root": str(root), "cutoff": cutoff}))
            while not (root / "agents-ready.json").exists():
                if time.time() >= cutoff - 450:
                    raise TimeoutError("GPU agents not ready with full replay lease remaining")
                time.sleep(1)
        control, port = configured_remote_port(config)
        for server in (port.remote_server, port.artifact_server):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
        intruder = RemoteClient(
            f"https://localhost:{args.remote_port}",
            cert_file=str(pki / "workers/intruder/cert.pem"),
            key_file=str(pki / "workers/intruder/key.pem"),
            ca_file=str(pki / "ca.pem"),
        )
        try:
            intruder.lease(uuid.uuid4().hex)
        except RemoteTransportError as exc:
            assert exc.status == 401
            report["checks"]["unpinned_client_rejected"] = True
        else:
            raise AssertionError("unpinned certificate admitted")
        context = ssl.create_default_context(cafile=str(pki / "ca.pem"))
        conn = http.client.HTTPSConnection(
            "localhost", args.remote_port, context=context, timeout=5
        )
        try:
            conn.request("POST", "/lease", body=b"{}")
            conn.getresponse().read()
        except (ssl.SSLError, ConnectionError):
            report["checks"]["missing_client_certificate_rejected"] = True
        else:
            raise AssertionError("client without certificate admitted")
        finally:
            conn.close()
        wc = dict(
            version=1,
            rpc_url=args.url,
            genesis_hash=genesis,
            expected_spec_version=runtime,
            contracts_file=str(private / "contracts.json"),
            registry_image=args.image,
            device="cpu",
            architecture="amd64",
            general_profiles=[profile],
            workspace_root=str(root / "worker"),
            provider_account=bob.ss58_address,
            principal="worker-a",
            worker_id="worker-a",
            coordinator_url=f"https://localhost:{args.remote_port}",
            artifact_origins=[f"https://localhost:{args.artifact_port}"],
            cert_file=str(pki / "workers/worker-a/cert.pem"),
            key_file=str(pki / "workers/worker-a/key.pem"),
            ca_file=str(pki / "ca.pem"),
            max_checkpoint_bytes=MAX_BYTES,
        )
        (private / "worker.json").write_text(json.dumps(wc))

        def work():
            remote = None
            try:
                remote = configured_worker(wc)
                while not stop.is_set():
                    remote.run_once()
                    stop.wait(0.2)
            except Exception as exc:
                report["worker_error"] = repr(exc)
                save()
            finally:
                if remote is not None:
                    remote.close()

        if not gpu_plan:
            thread = threading.Thread(target=work)
            thread.start()
        owner_file = private / "controller-owner.txt"
        owner = owner_file.read_text().strip() if args.resume and owner_file.exists() else None
        loop = WorkerLoop(control, port, owner=owner, coordinator_ttl=600, attempt_ttl=600)
        owner_file.write_text(loop.owner)
        previous = control.db.execute(
            "SELECT errors FROM workflow_queue WHERE job_id=?", (job_id,)
        ).fetchone()
        previous_errors = previous[0] if previous else 0
        while time.time() < cutoff:
            loop.run_once()
            row = control.db.execute(
                "SELECT phase,last_error,errors FROM workflow_queue WHERE job_id=?", (job_id,)
            ).fetchone()
            report["workflow"] = dict(row) if row else None
            save()
            print(json.dumps(report["workflow"]), flush=True)
            if row and row["last_error"] and row["errors"] > previous_errors:
                raise AssertionError("service stage failed: " + row["last_error"])
            state = query("Units", [job_id, unit])["state"]
            if state == "Paid" and row and row["phase"] == "settled":
                break
            if row and row["phase"] in ("inconclusive", "verification_failed"):
                raise AssertionError("fresh replay did not accept")
            if report.get("worker_error"):
                raise AssertionError(report["worker_error"])
            time.sleep(1)
        else:
            raise TimeoutError("service did not settle")
        before = query("Jobs", [job_id])
        try:
            provider.claim(job_id, unit)
        except RuntimeError as exc:
            if "InvalidState" not in str(exc):
                raise
            report["checks"]["duplicate_claim_rejected"] = True
        else:
            raise AssertionError("duplicate payment accepted")
        assert query("Jobs", [job_id]) == before
        customer.refund(job_id)
        ledger = query("Jobs", [job_id])
        report["ledger"] = ledger
        assert (
            int(ledger["withdrawn"]) == price and int(ledger["refunded"]) == 2 * price
        )
        assert int(ledger["deposited"]) == sum(
            int(ledger[k])
            for k in [
                "available",
                "locked",
                "pending",
                "claimable",
                "withdrawn",
                "refunded",
            ]
        )
        report["checks"].update(service_paid=True, refund_conserved=True)
        report["status"] = "PASS"
        save()
    except BaseException as exc:
        report.update(status="INCONCLUSIVE", error=repr(exc))
        save()
        raise
    finally:
        stop.set()
        if thread is not None:
            thread.join(timeout=30)
        for server in servers:
            server.shutdown()
            server.server_close()
        if port is not None:
            port.close()
        if control is not None:
            control.close()
        substrateinterface.SubstrateInterface = real
        signal.alarm(0)


if __name__ == "__main__":
    main()
