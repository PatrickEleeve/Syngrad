#!/usr/bin/env python3
"""Explicitly opted-in dev-only chain + PostgreSQL + OCI acceptance driver.

Two logical islands run on one Docker host. This is simulated topology, not
multi-host/hardware acceptance. V0 designated verifier/arbitrator capacity and
inventory measurements are trusted local services; chain authorization and all
financial balances are read at actual GRANDPA-finalized heads. No sudo calls.

Example (node and PostgreSQL already running, pinned Alpine already pulled):
  python scripts/compute_cluster_smoke.py --allow-dev-keys
Dependencies: flchain-fl[substrate], psycopg[binary], Docker socket access.
The JSON report contains public dev account addresses and commitments, no seeds.
"""

from __future__ import annotations
import argparse
from dataclasses import asdict, replace
import hashlib
import json
import signal
from pathlib import Path
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))

IMAGE = "alpine@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f"
ZERO = "0x" + "00" * 32


def h(value):
    return "0x" + hashlib.sha256(value.encode()).hexdigest()


class FinalizingTransport:
    """Use existing client API, independently require successful finalization."""

    def __init__(self, rpc, events, save):
        self.rpc, self.events, self.save = rpc, events, save

    def __getattr__(self, name):
        return getattr(self.rpc, name)

    def submit_extrinsic(self, extrinsic, **_):
        result = self.rpc.submit_extrinsic(
            extrinsic, wait_for_inclusion=True, wait_for_finalization=True
        )
        event = {
            "extrinsic_hash": str(result.extrinsic_hash),
            "block_hash": str(result.block_hash),
            "success": result.is_success,
            "error": None if result.is_success else str(result.error_message),
        }
        self.events.append(event)
        self.save()
        # Preserve the known transaction outcome even if its evidence read fails.
        # Old state may be pruned before a long fault campaign ends.
        try:
            event["finalized_header"] = self.rpc.rpc_request(
                "chain_getHeader", [result.block_hash]
            )["result"]
            event["finalized_events"] = self.rpc.query(
                "System", "Events", block_hash=result.block_hash
            ).value
        except Exception as exc:
            event["archive_error"] = type(exc).__name__
            self.save()
            raise
        self.save()
        if not result.is_success:
            raise RuntimeError(
                "finalized dispatch failure: " + str(result.error_message)
            )
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-dev-keys", action="store_true")
    parser.add_argument("--url", default="ws://127.0.0.1:9944")
    parser.add_argument(
        "--dsn", default="postgresql://postgres@127.0.0.1:55432/flchain_compute"
    )
    parser.add_argument("--max-seconds", type=int, default=900)
    parser.add_argument("--root", type=Path, default=Path("/workspace/compute-smoke"))
    args = parser.parse_args()
    if not args.allow_dev_keys:
        parser.error(
            "--allow-dev-keys is required; this driver only supports a Development chain"
        )
    if not args.url.startswith(("ws://127.0.0.1:", "ws://localhost:")):
        parser.error("only local development RPC endpoints are allowed")
    if args.max_seconds <= 0:
        parser.error("--max-seconds must be positive")

    def timeout(*_):
        raise TimeoutError("smoke wall-clock deadline reached")

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(args.max_seconds)
    from flchain_fl._substrate import SubstrateInterface, Keypair
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
    from flchain_fl.compute import (
        JobSpec,
        LogicalTask,
        ResourceProfile,
        PostgreSQLControlPlane,
        DurableInventory,
    )
    from flchain_fl.compute_chain import (
        ComputeSettlementClient,
        AuthorizationBinding,
        FinalizedAuthorizationReader,
    )
    from flchain_fl.compute_protocol import (
        ComputeReceipt,
        provider_registration_payload,
        canonical_quote_hash,
    )
    from flchain_fl.compute_artifacts import LocalArtifactStore
    from flchain_fl.compute_executor import DockerCapabilities, DockerOCIBackend

    run_id = uuid.uuid4().hex
    root = args.root.resolve() / run_id
    root.mkdir(parents=True)
    report = {
        "run_id": run_id,
        "topology": "two logical islands on one local Docker host",
        "trust_model": "identified dev providers; designated V0 verifier and arbitrator; operator-reported inventory",
        "transactions": [],
        "snapshots": [],
        "status": "RUNNING",
    }
    report_path = root / "result.json"

    def save():
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True, default=str) + "\n"
        )

    save()
    print("report=" + str(report_path), flush=True)
    startup_deadline = time.monotonic() + 120
    while True:
        try:
            rpc = SubstrateInterface(url=args.url)
            break
        except (ConnectionError, OSError) as exc:
            if time.monotonic() >= startup_deadline:
                report.update(
                    status="INCONCLUSIVE",
                    error="local dev RPC unavailable: " + type(exc).__name__,
                )
                save()
                raise
            time.sleep(1)
    # This development node exposes opaque extrinsics as JSON byte arrays;
    # substrate-interface currently expects hex strings when locating events.
    # Normalize this transport representation without changing signed bytes.
    original_rpc_request = rpc.rpc_request

    def normalized_rpc_request(method, params, *positional, **keywords):
        response = original_rpc_request(method, params, *positional, **keywords)
        if method == "chain_getBlock" and response.get("result"):
            block = response["result"]["block"]
            block["extrinsics"] = [
                "0x" + bytes(x).hex() if isinstance(x, list) else x
                for x in block["extrinsics"]
            ]
        return response

    rpc.rpc_request = normalized_rpc_request
    chain_name = rpc.rpc_request("system_chain", [])["result"]
    chain_type = rpc.rpc_request("system_chainType", [])["result"]
    if chain_type != "Development" or "dev" not in chain_name.lower():
        raise RuntimeError(
            "refusing dev keys on non-Development chain: " + str(chain_type)
        )
    report["chain"] = {
        "name": chain_name,
        "type": chain_type,
        "genesis_hash": rpc.get_block_hash(0),
    }
    report["chain"]["runtime"] = rpc.rpc_request("state_getRuntimeVersion", [])[
        "result"
    ]
    report["oci_image"] = IMAGE
    genesis = report["chain"]["genesis_hash"]
    transport = FinalizingTransport(rpc, report["transactions"], save)
    rpc.init_runtime()

    def key(name):
        return Keypair.create_from_uri("//" + name, ss58_format=rpc.ss58_format)

    customer, providers, verifier, arbitrator, relayer = (
        key("Alice"),
        [key("Bob"), key("Charlie")],
        key("Dave"),
        key("Eve"),
        key("Ferdie"),
    )
    workers = [key("Bob//compute"), key("Charlie//compute")]
    clients = [
        ComputeSettlementClient(transport, signer)
        for signer in (customer, *providers, verifier, arbitrator, relayer)
    ]
    customer_client, provider_clients, verify_client, arbitrate_client, relay_client = (
        clients[0],
        clients[1:3],
        clients[3],
        clients[4],
        clients[5],
    )
    report["accounts"] = {
        "customer": customer.ss58_address,
        "providers": [p.ss58_address for p in providers],
        "verifier": verifier.ss58_address,
        "arbitrator": arbitrator.ss58_address,
        "relayer": relayer.ss58_address,
    }

    def query(storage, params=(), block=None):
        return rpc.query(
            "ComputeSettlement",
            storage,
            params=list(params),
            block_hash=block or rpc.get_chain_finalised_head(),
        ).value

    def balance(address, block):
        return int(
            rpc.query("System", "Account", params=[address], block_hash=block).value[
                "data"
            ]["free"]
        )

    if query("Enabled") is not True:
        raise RuntimeError("dev ComputeSettlement admission is disabled")
    price = 10**12
    try:
        for signer, client, role in (
            (verifier, verify_client, 2),
            (arbitrator, arbitrate_client, 3),
        ):
            if query("Roles", [signer.ss58_address]) == 0:
                client.register_role(role)
            assert query("Roles", [signer.ss58_address]) == role
            if int(query("Bonds", [signer.ss58_address])) < 10 * price:
                client.bond(10 * price)
        for i, (provider, worker, client) in enumerate(
            zip(providers, workers, provider_clients)
        ):
            operator, island = (
                h("smoke-operator-" + str(i)),
                h("smoke-island-" + str(i)),
            )
            profile = query("Providers", [provider.ss58_address])
            if profile is None:
                payload = provider_registration_payload(
                    genesis, provider.public_key, provider.public_key, operator, island
                )
                client.register_provider(
                    "0x" + worker.public_key.hex(),
                    provider.ss58_address,
                    operator,
                    island,
                    worker.sign(payload),
                )
            else:
                assert profile[0] in (
                    list(worker.public_key),
                    "0x" + worker.public_key.hex(),
                ), profile
                assert profile[3] == island
            if int(query("Bonds", [provider.ss58_address])) < 10 * price:
                client.bond(10 * price)

        image_hash = "sha256:" + IMAGE.split("sha256:")[1]
        artifacts = LocalArtifactStore(root / "artifacts")
        now = int(time.time())
        source = b"1 2 3\n"
        input_manifest = artifacts.publish(
            source,
            tenant="smoke",
            readers=("worker", "verifier"),
            obligations=(),
            retain_until=now + 600,
            safety_period=7,
            environment_digest=image_hash,
        )
        job_id = h("job-" + run_id)
        job = JobSpec(
            job_id,
            "smoke",
            (LogicalTask("unit-a"), LogicalTask("unit-b")),
            "sum-v0-v1",
            image_hash,
            ("sha256:" + input_manifest.manifest_hash,),
            "integer",
            ResourceProfile(1, 64),
            ("island-a", "island-b"),
            "identified",
            3 * price,
            "drain",
            "bounded",
        )
        customer_client.create_job(job_id, "0x" + job.spec_hash[7:], job.budget_raw)
        terms_by_unit, bindings, units = {}, {}, {}
        height = rpc.get_block_number(rpc.get_chain_finalised_head())
        for i, provider in enumerate(providers):
            local_unit = ("unit-a", "unit-b")[i]
            unit = h(run_id + local_unit)
            terms = dict(
                service="Compute",
                maturity="SuccessOnly",
                provider=provider.ss58_address,
                signing_key="0x" + workers[i].public_key.hex(),
                beneficiary=provider.ss58_address,
                verifier=verifier.ss58_address,
                arbitrator=arbitrator.ss58_address,
                quote_hash=ZERO,
                image_digest="0x" + image_hash[7:],
                input_manifest_hash="0x" + input_manifest.manifest_hash,
                parent_unit=None,
                audit_scope=ZERO,
                parent_receipt=ZERO,
                required_audits=0,
                generation=1,
                price=price,
                liability=price,
                submit_by=height + 200,
                verify_by=height + 240,
                challenge_period=2,
                arbitrate_by=height + 280,
                challenge_deposit=1000,
            )
            terms["quote_hash"] = canonical_quote_hash(genesis, job_id, unit, terms)
            customer_client.reserve(job_id, unit, terms)
            offered = query("Units", [job_id, unit])
            verify_client.approve_role_contract(
                job_id, unit, 2, terms["quote_hash"], offered["verifier_liability"]
            )
            arbitrate_client.approve_role_contract(
                job_id, unit, 3, terms["quote_hash"], offered["arbitrator_liability"]
            )
            provider_clients[i].accept(job_id, unit)
            binding = AuthorizationBinding(
                job,
                local_unit,
                unit,
                1,
                terms["quote_hash"],
                terms["input_manifest_hash"],
                ("island-a", "island-b")[i],
                h("smoke-island-" + str(i)),
                now + 600,
            )
            (
                bindings[binding.reservation_id],
                terms_by_unit[local_unit],
                units[local_unit],
            ) = binding, terms, unit
        report["job_id"], report["units"] = job_id, units
        # Persist immutable contract mapping before the process-restart boundary.
        (root / "contracts.json").write_text(
            json.dumps(
                {
                    "job": json.loads(job.storage_json()),
                    "bindings": [
                        {k: v for k, v in asdict(b).items() if k != "spec"}
                        for b in bindings.values()
                    ],
                },
                indent=2,
            )
        )
        schema = "compute_smoke_" + run_id
        with psycopg.connect(args.dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        dsn = make_conninfo(args.dsn, options="-c search_path=" + schema)
        report["postgres_schema"] = schema
        observations = {}

        def reader():
            return FinalizedAuthorizationReader(
                rpc,
                binding_reader=lambda r: bindings[r],
                clock=lambda: int(time.time()),
            )

        chain_reader = reader()

        def plane():
            return PostgreSQLControlPlane(
                dsn,
                clock=lambda: int(time.time()),
                authorization_reader=chain_reader,
                verification_reader=lambda j, u: observations[(j, u)],
                max_finality_age=60,
            )

        control = plane()
        control.submit_job(job, "request-" + run_id)
        epoch = control.acquire_coordinator("coordinator", 600)
        from flchain_fl.compute.admission import (
            FinalizedAdmissionCache,
            ServiceCapacity,
        )

        admission = FinalizedAdmissionCache(
            control,
            rpc,
            binding_reader=lambda r: bindings[r],
            clock=lambda: int(time.time()),
            max_age=60,
        )
        # Controlled V0 pilot service reservation record. This is an operator
        # capacity commitment, not independent performance calibration/audit.
        capacity_record = {
            "mode": "designated-v0-local-services",
            "slots": 2,
            "policy": job.verification_policy_id,
            "verifier": verifier.ss58_address,
            "arbitrator": arbitrator.ss58_address,
            "valid_until": now + 600,
            "evidence_scope": "operator configured source-reviewed V0 test services; no hardware/throughput audit claim",
        }
        (root / "service-capacity.json").write_text(
            json.dumps(capacity_record, sort_keys=True, indent=2)
        )
        capacity_evidence = (
            "sha256:"
            + hashlib.sha256(
                json.dumps(
                    capacity_record, sort_keys=True, separators=(",", ":")
                ).encode()
            ).hexdigest()
        )
        for account, role in (
            (verifier.ss58_address, "verifier"),
            (arbitrator.ss58_address, "arbitrator"),
        ):
            admission.register_service(
                "coordinator",
                epoch,
                ServiceCapacity(account, role, 2, price, capacity_evidence, now + 600),
            )
        for reservation in bindings:
            admission.refresh(reservation)
        inventory = DurableInventory(control, admission_reader=admission)
        from flchain_fl.compute.inventory_probe import probe_local_node

        report["inventory"] = []
        for i, provider in enumerate(providers):
            island = ("island-a", "island-b")[i]
            profile, measurement = probe_local_node(
                node_id="node-" + str(i),
                island_id=island,
                provider_id=provider.ss58_address,
                region="local",
                trust_level=1,
                verification_policies=(job.verification_policy_id,),
                data_scopes=("smoke",),
                image_digests=(image_hash,),
                ttl=600,
            )
            if profile.cpus < 2 or profile.ram_mib < 128:
                raise RuntimeError(
                    "two simulated island shares require at least two measured CPUs and 128MiB"
                )
            # Admit disjoint bounded shares of one measured host. Island names
            # are operator metadata, never evidence of distinct hardware.
            profile = replace(profile, cpus=1, ram_mib=64)
            report["inventory"].append(
                {
                    "profile": asdict(profile),
                    "measurement": measurement,
                    "allocation": "one of two disjoint CPU/RAM shares on the same host",
                }
            )
        capabilities = DockerCapabilities.probe(admitted_provider=True)
        backend = DockerOCIBackend(capabilities, workspace_root=root)
        report["docker_capabilities"] = asdict(capabilities)
        outputs = []

        def snapshot(stage):
            snap = customer_client.snapshot(job_id, list(units.values()))
            ledger = snap["ledger"]
            assert int(ledger["deposited"]) == sum(
                int(ledger[k])
                for k in (
                    "available",
                    "locked",
                    "pending",
                    "claimable",
                    "withdrawn",
                    "refunded",
                )
            )
            escrow = "0x" + (b"modlcmp/escr" + bytes(20)).hex()
            obligation = int(query("EscrowObligation", block=snap["block_hash"]))
            escrow_balance = balance(escrow, snap["block_hash"])
            assert escrow_balance >= obligation
            report["snapshots"].append(
                dict(
                    stage=stage,
                    block_hash=snap["block_hash"],
                    ledger=ledger,
                    escrow_balance=escrow_balance,
                    escrow_obligation=obligation,
                )
            )
            save()
            return snap

        snapshot("accepted")
        from flchain_fl.compute.service import WorkerLoop
        from flchain_fl.compute_service_oci import ConfiguredOCIPort

        def service_port():
            return ConfiguredOCIPort(
                control,
                substrate=transport,
                artifacts=artifacts,
                backend=backend,
                bindings=bindings,
                inventory=inventory,
                admission=admission,
                provider_signers={
                    u: workers[i] for i, u in enumerate(("unit-a", "unit-b"))
                },
                beneficiary_signers={
                    u: providers[i] for i, u in enumerate(("unit-a", "unit-b"))
                },
                relayer=relayer,
                verifier=verifier,
            )

        loop = WorkerLoop(
            control,
            service_port(),
            owner="coordinator",
            coordinator_ttl=600,
            attempt_ttl=120,
        )
        balances_before = {
            p.ss58_address: balance(p.ss58_address, rpc.get_chain_finalised_head())
            for p in providers
        }
        result = loop.run_once()
        queue_before = [
            dict(row)
            for row in control.db.execute(
                "SELECT * FROM workflow_queue ORDER BY unit_id"
            )
        ]
        if any(row["receipt"] is None for row in queue_before):
            raise AssertionError(
                "workflow failed before persisted receipt intents: "
                + str([(r["phase"], r["last_error"]) for r in queue_before])
            )
        report["worker_first_iteration"] = asdict(result)
        snapshot("worker-receipts-and-verification")
        # Crash/restart boundary: reopen PostgreSQL and reconstruct every chain
        # binding and port; exact signed receipt bytes remain in durable queue.
        durable_events = control.pending_events()
        control.close()
        durable = json.loads((root / "contracts.json").read_text())
        restored_job = JobSpec.from_dict(durable["job"])
        bindings = {}
        for item in durable["bindings"]:
            binding = AuthorizationBinding(restored_job, **item)
            bindings[binding.reservation_id] = binding
        chain_reader = reader()
        control = plane()
        admission = FinalizedAdmissionCache(
            control,
            rpc,
            binding_reader=lambda r: bindings[r],
            clock=lambda: int(time.time()),
            max_age=60,
        )
        inventory = DurableInventory(control, admission_reader=admission)
        assert control.pending_events() == durable_events
        assert control.submit_job(restored_job, "request-" + run_id) == job_id
        restored_queue = [
            dict(row)
            for row in control.db.execute(
                "SELECT * FROM workflow_queue ORDER BY unit_id"
            )
        ]
        assert [row["receipt"] for row in restored_queue] == [
            row["receipt"] for row in queue_before
        ]
        loop = WorkerLoop(
            control,
            service_port(),
            owner="coordinator",
            coordinator_ttl=600,
            attempt_ttl=120,
        )
        while True:
            loop.run_once()
            queue = [
                dict(row)
                for row in control.db.execute(
                    "SELECT * FROM workflow_queue ORDER BY unit_id"
                )
            ]
            if all(row["phase"] == "settled" for row in queue):
                break
            if any(row["errors"] for row in queue):
                raise AssertionError(
                    "workflow phase failed: "
                    + str([(r["phase"], r["last_error"]) for r in queue])
                )
            time.sleep(0.5)
        paid = snapshot("worker-settled-after-restart")
        for i, item in enumerate(queue):
            local_unit = item["unit_id"]
            intent = json.loads(item["receipt"])
            receipt = ComputeReceipt.from_dict(intent["receipt"])
            signature = bytes.fromhex(intent["signature"][2:])
            relay_client.submit_receipt(receipt, signature)
            assert (
                snapshot("paid-receipt-replay-" + local_unit)["ledger"]
                == paid["ledger"]
            )
            try:
                provider_clients[i].claim(job_id, units[local_unit])
            except RuntimeError as exc:
                assert "InvalidState" in str(exc), exc
                report["transactions"][-1]["expected_failure"] = (
                    "duplicate claim rejected"
                )
            else:
                raise AssertionError("duplicate claim unexpectedly succeeded")
            assert (
                snapshot("duplicate-claim-rejected-" + local_unit)["ledger"]
                == paid["ledger"]
            )
            after_balance = balance(
                providers[i].ss58_address, rpc.get_chain_finalised_head()
            )
            assert after_balance > balances_before[providers[i].ss58_address]
            outputs.append(
                dict(
                    unit=local_unit,
                    manifest_hash=receipt.output_manifest_hash.hex(),
                    receipt_id=receipt.receipt_id,
                    provider_balance_gain_after_claim_fees=after_balance
                    - balances_before[providers[i].ss58_address],
                    persisted_receipt_id=item["receipt_id"],
                    worker_phase=item["phase"],
                )
            )
        report["inventory"] = [
            json.loads(row[0])
            for row in control.db.execute(
                "SELECT profile FROM compute_inventory ORDER BY node_id"
            )
        ]
        report["worker_queue"] = [
            {k: v for k, v in row.items() if k != "receipt"} for row in queue
        ]
        runtime = rpc.rpc_request("state_getRuntimeVersion", [])["result"]
        config = {
            "version": 1,
            "deployment": "local-dev",
            "allow_dev_keys": True,
            "url": args.url,
            "expected_genesis_hash": genesis,
            "expected_spec_version": runtime["specVersion"],
            "dsn_env": "COMPUTE_SERVICE_DSN",
            "workspace_root": str(root),
            "artifact_root": str(root / "artifacts"),
            "job": json.loads(job.storage_json()),
            "bindings": durable["bindings"],
            "client_request_id": "request-" + run_id,
            "provider_keys": {
                "unit-a": {"dev_uri": "//Bob//compute"},
                "unit-b": {"dev_uri": "//Charlie//compute"},
            },
            "beneficiary_keys": {
                "unit-a": {"dev_uri": "//Bob"},
                "unit-b": {"dev_uri": "//Charlie"},
            },
            "relayer_key": {"dev_uri": "//Ferdie"},
            "verifier_key": {"dev_uri": "//Dave"},
            "service_capacity": [
                {
                    "account": account,
                    "role": role,
                    "slots": 2,
                    "minimum_bond_raw": price,
                    "audit_evidence_hash": capacity_evidence,
                    "valid_until": now + 600,
                }
                for account, role in (
                    (verifier.ss58_address, "verifier"),
                    (arbitrator.ss58_address, "arbitrator"),
                )
            ],
        }
        (root / "worker-config.json").write_text(
            json.dumps(config, sort_keys=True, indent=2)
        )
        report["worker_config"] = str(root / "worker-config.json")
        report["service_dsn_environment"] = (
            "COMPUTE_SERVICE_DSN (isolated schema " + schema + ")"
        )
        customer_client.cancel(job_id)
        customer_client.refund(job_id)
        final = snapshot("refunded")
        assert (
            final["ledger"]["withdrawn"] == 2 * price
            and final["ledger"]["refunded"] == price
        )
        assert all(
            final["ledger"][k] == 0
            for k in ("available", "locked", "pending", "claimable")
        )
        before = final["ledger"]
        customer_client.refund(job_id)
        assert snapshot("refund-replay")["ledger"] == before
        control.cancel_job(job_id)
        assert all(
            u["spent_raw"] == str(price) for u in control.get_job(job_id)["units"]
        )
        assert control.get_job(job_id)["state"] == "closed"
        assert (
            control.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 0
        )
        report.update(
            status="PASS",
            outputs=outputs,
            final_ledger=final["ledger"],
            limitations=[
                "single host; simulated islands",
                "dev identities only",
                "V0 designated acceptance plus deterministic fixture recompute",
                "capacity and inventory are trusted local coordinator observations",
            ],
        )
        control.close()
    except Exception as exc:
        report.update(status="FAIL", error=type(exc).__name__ + ": " + str(exc))
        raise
    finally:
        save()
        rpc.close()
    print(
        json.dumps(
            {
                "status": report["status"],
                "report": str(report_path),
                "job_id": report["job_id"],
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
