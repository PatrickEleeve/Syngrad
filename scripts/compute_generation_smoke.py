#!/usr/bin/env python3
"""Local dev-chain regression: expired generation -> replacement -> unique pay.

Uses the actual API handler, PostgreSQL, finalized chain state and Docker CPU
execution. Two providers share one physical host; no remote/GPU qualification
is claimed. Only artifact deletion advances a simulated retention clock, after
actual finalized payment has closed all obligations. Never uses Sudo.
Optional --crash-after-drain interrupts after the durable drain transaction and
reconstructs the service from PostgreSQL/journal state under a new owner after
actual lease expiry. This is explicit in-process reconstruction, not an OS kill.
"""

from dataclasses import asdict, replace
import argparse
import hashlib
import json
from pathlib import Path
import signal
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))
from compute_cluster_smoke import FinalizingTransport, IMAGE, ZERO, h


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-dev-keys", action="store_true")
    parser.add_argument(
        "--crash-after-drain",
        action="store_true",
        help="reconstruct the service after committed terminal drain, before resource release",
    )
    parser.add_argument("--url", default="ws://127.0.0.1:9944")
    parser.add_argument("--dsn", required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--max-seconds", type=int, default=900)
    args = parser.parse_args()
    if not args.allow_dev_keys or not args.url.startswith("ws://127.0.0.1:"):
        parser.error("explicit dev-key opt-in and loopback development RPC required")
    if args.max_seconds <= 0:
        parser.error("positive wall-clock deadline required")

    def timeout(*_):
        raise TimeoutError("generation smoke deadline reached")

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(args.max_seconds)
    from flchain_fl._substrate import Keypair, SubstrateInterface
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
    from flchain_fl.compute.admission import FinalizedAdmissionCache, ServiceCapacity
    from flchain_fl.compute.service import WorkerLoop
    from flchain_fl.compute_api import (
        ComputeAPI,
        IdempotencyJournal,
        Principal,
        Quote,
        namespaced_id,
        chain_unit_id,
    )
    from flchain_fl.compute_chain import (
        ComputeSettlementClient,
        AuthorizationBinding,
        FinalizedAuthorizationReader,
    )
    from flchain_fl.compute_protocol import (
        canonical_quote_hash,
        provider_registration_payload,
    )
    from flchain_fl.compute_artifacts import LocalArtifactStore
    from flchain_fl.compute_executor import DockerCapabilities, DockerOCIBackend
    from flchain_fl.compute_service_oci import ConfiguredOCIPort

    run = uuid.uuid4().hex
    root = args.root.resolve() / run
    root.mkdir(parents=True)
    report = {"status": "RUNNING", "run": run, "transactions": [], "snapshots": []}
    report_path = root / "result.json"

    def save():
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    save()
    print("report=" + str(report_path), flush=True)
    rpc = SubstrateInterface(url=args.url)
    original = rpc.rpc_request

    def normalized(method, params, *a, **kw):
        response = original(method, params, *a, **kw)
        if method == "chain_getBlock" and response.get("result"):
            block = response["result"]["block"]
            block["extrinsics"] = [
                "0x" + bytes(item).hex() if isinstance(item, list) else item
                for item in block["extrinsics"]
            ]
        return response

    rpc.rpc_request = normalized
    if rpc.rpc_request("system_chainType", [])["result"] != "Development":
        raise RuntimeError("dev keys forbidden on non-Development chain")
    rpc.init_runtime()
    genesis = rpc.get_block_hash(0)
    report["genesis"] = genesis
    report["runtime"] = rpc.rpc_request("state_getRuntimeVersion", [])["result"]
    code = rpc.rpc_request("state_getStorage", ["0x3a636f6465", genesis])["result"]
    report["runtime_wasm_sha256"] = hashlib.sha256(bytes.fromhex(code[2:])).hexdigest()
    report["source_sha256"] = {
        name: hashlib.sha256(
            (
                Path(__file__).resolve().parents[1] / "fl" / "flchain_fl" / name
            ).read_bytes()
        ).hexdigest()
        for name in (
            "compute_api.py",
            "compute_chain.py",
            "compute_service_oci.py",
            "compute_executor.py",
            "compute/service.py",
            "compute/control.py",
            "compute/postgres_schema.sql",
            "compute/inventory.py",
            "compute/admission.py",
        )
    }
    report["harness_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    transport = FinalizingTransport(rpc, report["transactions"], save)

    def key(name):
        return Keypair.create_from_uri("//" + name, ss58_format=rpc.ss58_format)

    customer, providers, workers = (
        key("Alice"),
        [key("Bob"), key("Charlie")],
        [key("Bob//compute"), key("Charlie//compute")],
    )
    verifier, arbitrator, relayer = key("Dave"), key("Eve"), key("Ferdie")
    customer_client = ComputeSettlementClient(transport, customer)
    provider_clients = [ComputeSettlementClient(transport, k) for k in providers]
    verify_client = ComputeSettlementClient(transport, verifier)
    arbitrate_client = ComputeSettlementClient(transport, arbitrator)
    price = 10**12

    def query(name, params=()):
        return rpc.query(
            "ComputeSettlement",
            name,
            params=list(params),
            block_hash=rpc.get_chain_finalised_head(),
        ).value

    def height():
        return rpc.get_block_number(rpc.get_chain_finalised_head())

    control = journal = port = None
    try:
        assert query("Enabled") is True
        for client, signer, role in (
            (verify_client, verifier, 2),
            (arbitrate_client, arbitrator, 3),
        ):
            if query("Roles", [signer.ss58_address]) == 0:
                client.register_role(role)
            if int(query("Bonds", [signer.ss58_address])) < 10 * price:
                client.bond(10 * price)
        for index, (provider, worker, client) in enumerate(
            zip(providers, workers, provider_clients)
        ):
            operator, island = (
                h("smoke-operator-" + str(index)),
                h("smoke-island-" + str(index)),
            )
            if query("Providers", [provider.ss58_address]) is None:
                client.register_provider(
                    "0x" + worker.public_key.hex(),
                    provider.ss58_address,
                    operator,
                    island,
                    worker.sign(
                        provider_registration_payload(
                            genesis,
                            provider.public_key,
                            provider.public_key,
                            operator,
                            island,
                        )
                    ),
                )
            if int(query("Bonds", [provider.ss58_address])) < 10 * price:
                client.bond(10 * price)

        tenant, logical = "generation-smoke", "unit"
        public_job = "replacement-" + run
        job_id = namespaced_id(tenant, "job", public_job)
        image_hash = "sha256:" + IMAGE.split("sha256:")[1]
        artifacts = LocalArtifactStore(root / "artifacts")
        source = artifacts.publish(
            b"1 2 3\n",
            tenant=tenant,
            readers=("worker", "verifier"),
            obligations=(),
            retain_until=int(time.time()) + 600,
            safety_period=7,
            environment_digest=image_hash,
        )
        public_spec = JobSpec(
            public_job,
            tenant,
            (LogicalTask(logical),),
            "integer-sum-v1",
            image_hash,
            ("sha256:" + source.manifest_hash,),
            "integer",
            ResourceProfile(1, 64),
            ("island-a", "island-b"),
            "identified",
            price,
            "drain",
            "bounded",
        )
        spec = replace(public_spec, job_id=job_id)
        bindings, quotes = {}, {}
        reader = FinalizedAuthorizationReader(
            rpc, binding_reader=bindings.__getitem__, clock=lambda: int(time.time())
        )
        schema = "generation_smoke_" + run
        with psycopg.connect(args.dsn, autocommit=True) as db:
            db.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        control_dsn = make_conninfo(args.dsn, options=f"-c search_path={schema}")
        control = PostgreSQLControlPlane(
            control_dsn,
            authorization_reader=reader,
            clock=lambda: int(time.time()),
        )
        journal = IdempotencyJournal(root / "api.sqlite")
        principal = Principal(
            tenant, "local-dev-customer", frozenset({"compute:read", "compute:write"})
        )

        def api():
            return ComputeAPI(
                control=control,
                authenticate=lambda _: principal,
                settlement_for=lambda _: customer_client,
                quote_reader=lambda t, q: quotes[q] if t == tenant else None,
                journal=journal,
            )

        def request(method, path, body=None):
            status, result = api().handle(method, path, {}, body)
            if status not in (200, 202):
                raise RuntimeError(f"API {method} {path}: {status} {result}")
            return result

        request(
            "POST",
            "/v1/jobs",
            {
                "spec": json.loads(public_spec.storage_json()),
                "client_request_id": "create-" + run,
            },
        )
        owner = "generation-smoke"

        def snapshot(label, units):
            snap = customer_client.snapshot(job_id, units)
            ledger = snap["ledger"]
            assert ledger["deposited"] == sum(
                ledger[k]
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
            backing = rpc.query(
                "System", "Account", params=[escrow], block_hash=snap["block_hash"]
            ).value["data"]["free"]
            obligation = rpc.query(
                "ComputeSettlement", "EscrowObligation", block_hash=snap["block_hash"]
            ).value
            assert backing >= obligation
            snap.update(escrow_balance=backing, escrow_obligation=obligation)
            report["snapshots"].append({"stage": label, **snap})
            save()
            return snap

        def offer(generation, index, submit_blocks):
            unit = chain_unit_id(tenant, public_job, logical, generation)
            at = height()
            terms = dict(
                service="Compute",
                maturity="SuccessOnly",
                provider=providers[index].ss58_address,
                signing_key="0x" + workers[index].public_key.hex(),
                beneficiary=providers[index].ss58_address,
                verifier=verifier.ss58_address,
                arbitrator=arbitrator.ss58_address,
                quote_hash=ZERO,
                image_digest="0x" + image_hash[7:],
                input_manifest_hash="0x" + source.manifest_hash,
                parent_unit=None,
                audit_scope=ZERO,
                parent_receipt=ZERO,
                required_audits=0,
                generation=generation,
                price=price,
                liability=price,
                submit_by=at + submit_blocks,
                verify_by=at + submit_blocks + 40,
                challenge_period=2,
                arbitrate_by=at + submit_blocks + 80,
                challenge_deposit=1000,
            )
            terms["quote_hash"] = canonical_quote_hash(genesis, job_id, unit, terms)
            quote_id = "quote-" + str(generation)
            execution = {
                "island_id": ("island-a", "island-b")[index],
                "island_hash": h("smoke-island-" + str(index)),
                "submit_until": int(time.time()) + 600,
            }
            quotes[quote_id] = Quote(tenant, public_job, logical, terms, execution)
            request(
                "POST",
                "/v1/quotes/accept",
                {
                    "job_id": public_job,
                    "quote_id": quote_id,
                    "client_request_id": quote_id,
                },
            )
            state = query("Units", [job_id, unit])
            verify_client.approve_role_contract(
                job_id, unit, 2, terms["quote_hash"], state["verifier_liability"]
            )
            arbitrate_client.approve_role_contract(
                job_id, unit, 3, terms["quote_hash"], state["arbitrator_liability"]
            )
            provider_clients[index].accept(job_id, unit)
            binding = AuthorizationBinding(
                spec,
                logical,
                unit,
                generation,
                terms["quote_hash"],
                terms["input_manifest_hash"],
                execution["island_id"],
                execution["island_hash"],
                execution["submit_until"],
            )
            # Deliberately do not update the port's registry. The resident
            # worker must discover this binding through the durable API event.
            return binding, terms

        first, first_terms = offer(1, 0, 18)
        admission = FinalizedAdmissionCache(
            control,
            rpc,
            binding_reader=bindings.__getitem__,
            clock=lambda: int(time.time()),
            max_age=60,
        )
        inventory = DurableInventory(control, admission_reader=admission)
        capacities = tuple(
            ServiceCapacity(
                account.ss58_address,
                role,
                2,
                price,
                "sha256:" + h("local-service-capacity")[2:],
                int(time.time()) + 600,
            )
            for account, role in ((verifier, "verifier"), (arbitrator, "arbitrator"))
        )
        backend = DockerOCIBackend(
            DockerCapabilities.probe(admitted_provider=True), workspace_root=root
        )

        class NoOutputFirstGeneration(ConfiguredOCIPort):
            def execute(self, job_id, unit_id, attempt, lease_until):
                if self._binding(job_id, unit_id).generation == 1:
                    # Explicit infrastructure fault injection, never a worker
                    # verification failure or a fabricated chain outcome.
                    raise ConnectionError("smoke first provider unavailable")
                return super().execute(job_id, unit_id, attempt, lease_until)

        def make_port():
            return NoOutputFirstGeneration(
                control,
                substrate=transport,
                artifacts=artifacts,
                backend=backend,
                bindings=bindings,
                inventory=inventory,
                admission=admission,
                provider_signers={
                    chain_unit_id(tenant, public_job, logical, i + 1): workers[i]
                    for i in range(2)
                },
                beneficiary_signers={
                    chain_unit_id(tenant, public_job, logical, i + 1): providers[i]
                    for i in range(2)
                },
                relayer=relayer,
                verifier=verifier,
                service_capacity=capacities,
                api_journal_db=root / "api.sqlite",
            )

        port = make_port()
        loop = WorkerLoop(
            control,
            port,
            owner=owner,
            coordinator_ttl=60 if args.crash_after_drain else 900,
            attempt_ttl=5,
        )

        class CommittedDrainInterruption(BaseException):
            pass

        if args.crash_after_drain:
            original_drain = control.drain_unit

            def interrupt_after_drain(*args_, **kwargs):
                original_drain(*args_, **kwargs)
                assert control._unit(job_id, logical)["auth"] is None
                released = control.db.execute(
                    "SELECT released FROM resource_leases WHERE reservation_id=?",
                    (first.reservation_id,),
                ).fetchone()[0]
                slots = control.db.execute(
                    "SELECT COUNT(*) FROM service_slots WHERE reservation_id=?",
                    (first.reservation_id,),
                ).fetchone()[0]
                assert released == 0 and slots > 0
                report["cleanup_interruption"] = {
                    "boundary": "after committed drain, before inventory/service/artifact release",
                    "auth_cleared": True,
                    "resource_released_before_restart": released,
                    "service_slots_before_restart": slots,
                    "restart_kind": "in-process service reconstruction with persistent PostgreSQL/journal, not OS process kill",
                }
                save()
                raise CommittedDrainInterruption()

            control.drain_unit = interrupt_after_drain
        # Without fault injection this exact loop spans both generations. With
        # injection, reconstruct the service and let durable cleanup recover first.
        while True:
            try:
                loop.run_once()
            except CommittedDrainInterruption:
                lease_until = control.db.execute(
                    "SELECT expires FROM coordinator WHERE id=1"
                ).fetchone()[0]
                port.close()
                control.close()
                journal.close()
                bindings.clear()
                control = PostgreSQLControlPlane(
                    control_dsn,
                    authorization_reader=reader,
                    clock=lambda: int(time.time()),
                )
                journal = IdempotencyJournal(root / "api.sqlite")
                admission = FinalizedAdmissionCache(
                    control,
                    rpc,
                    binding_reader=bindings.__getitem__,
                    clock=lambda: int(time.time()),
                    max_age=60,
                )
                inventory = DurableInventory(control, admission_reader=admission)
                owner = "generation-smoke-restarted"
                port = make_port()
                loop = WorkerLoop(
                    control, port, owner=owner, coordinator_ttl=900, attempt_ttl=5
                )
                # A new process identity cannot bypass the previous real lease.
                while int(time.time()) <= lease_until:
                    time.sleep(0.5)
                report["cleanup_interruption"][
                    "new_owner_after_actual_lease_expiry"
                ] = True
                continue
            queue = control.db.execute(
                "SELECT * FROM workflow_queue WHERE job_id=? AND unit_id=?",
                (job_id, logical),
            ).fetchone()
            if queue and queue["phase"] == "settled":
                assert queue["generation"] == 1
                assert queue["receipt"] is None
                assert control._unit(job_id, logical)["output"] is None
                break
            time.sleep(0.5)
        expired = snapshot("first-generation-refunded", [first.chain_unit_id])
        assert expired["units"][first.chain_unit_id]["state"] == "Refunded"
        assert expired["ledger"]["available"] == price
        assert control._unit(job_id, logical)["auth"] is None
        if args.crash_after_drain:
            assert "cleanup_interruption" in report
            released = control.db.execute(
                "SELECT released FROM resource_leases WHERE reservation_id=?",
                (first.reservation_id,),
            ).fetchone()[0]
            slots = control.db.execute(
                "SELECT COUNT(*) FROM service_slots WHERE reservation_id=?",
                (first.reservation_id,),
            ).fetchone()[0]
            assert released == 1 and slots == 0
            report["cleanup_interruption"].update(
                resource_released_after_restart=released,
                service_slots_after_restart=slots,
                queue_after_restart="settled",
            )
        report["resident_worker"] = {
            "same_loop_and_port": not args.crash_after_drain,
            "same_recovered_loop_for_rebooking": bool(args.crash_after_drain),
            "manual_prepare_or_authorize": False,
            "first_fault": "injected provider infrastructure unavailability before output",
            "first_queue_phase": queue["phase"],
            "first_generation": queue["generation"],
            "first_errors": queue["errors"],
        }
        save()
        second, _ = offer(2, 1, 120)
        assert first.chain_unit_id != second.chain_unit_id
        assert second.reservation_id not in bindings
        while True:
            loop.run_once()
            queue = control.db.execute(
                "SELECT * FROM workflow_queue WHERE job_id=? AND unit_id=?",
                (job_id, logical),
            ).fetchone()
            if queue and queue["generation"] == 2 and queue["errors"]:
                raise RuntimeError("replacement workflow: " + str(queue["last_error"]))
            if queue and queue["generation"] == 2 and queue["phase"] == "settled":
                report["resident_worker"]["second_generation"] = queue["generation"]
                report["resident_worker"]["second_queue_phase"] = queue["phase"]
                break
            time.sleep(0.5)
        history = list(
            control.db.execute(
                "SELECT generation,reservation_id,snapshot,snapshot_hash FROM workflow_queue_history WHERE job_id=? AND unit_id=?",
                (job_id, logical),
            )
        )
        assert len(history) == 1
        assert history[0]["generation"] == 1
        assert history[0]["reservation_id"] == first.reservation_id
        archived = json.loads(history[0]["snapshot"])
        assert archived["phase"] == "settled" and archived["receipt"] is None
        assert archived["errors"] == report["resident_worker"]["first_errors"]
        report["resident_worker"]["archived_first_scope_hash"] = history[0][
            "snapshot_hash"
        ]
        settled = snapshot(
            "replacement-paid", [first.chain_unit_id, second.chain_unit_id]
        )
        assert settled["units"][second.chain_unit_id]["state"] == "Paid"
        assert settled["ledger"]["withdrawn"] == price
        assert (
            settled["ledger"]["locked"]
            == settled["ledger"]["pending"]
            == settled["ledger"]["claimable"]
            == 0
        )
        intent = json.loads(queue["receipt"])
        # Exercise API receipt ownership through the persisted generation map.
        request(
            "POST",
            "/v1/receipts",
            {
                "job_id": public_job,
                "receipt": intent["receipt"],
                "provider_signature": intent["signature"],
            },
        )
        try:
            provider_clients[1].claim(job_id, second.chain_unit_id)
        except RuntimeError as exc:
            assert "InvalidState" in str(exc), exc
            report["transactions"][-1]["expected_failure"] = "duplicate claim rejected"
        else:
            raise AssertionError("duplicate payment accepted")
        assert (
            snapshot(
                "duplicate-payment-rejected",
                [first.chain_unit_id, second.chain_unit_id],
            )["ledger"]
            == settled["ledger"]
        )

        journal.close()
        journal = IdempotencyJournal(root / "api.sqlite")
        queried = request("GET", "/v1/jobs/" + public_job)
        assert set(queried["settlement"]["units"]) == {
            first.chain_unit_id,
            second.chain_unit_id,
        }
        report["remaining_liabilities"] = {
            who.ss58_address: query("Liabilities", [who.ss58_address])
            for who in (*providers, verifier, arbitrator)
        }
        assert not any(report["remaining_liabilities"].values())
        port.maintenance()
        records = list(
            control.db.execute("SELECT manifest_hash,closed FROM service_artifacts")
        )
        assert records and all(row["closed"] == 1 for row in records)
        closed_at = int(time.time())
        for row in records:
            identifier = row["manifest_hash"]
            assert (
                artifacts.db.execute(
                    "SELECT COUNT(*) FROM obligations WHERE artifact=?", (identifier,)
                ).fetchone()[0]
                == 0
            )
            manifest = artifacts.manifest(identifier)
            assert artifacts.cleanup(identifier, now=closed_at) is False
            assert artifacts.cleanup(
                identifier,
                now=max(manifest.retain_until, closed_at + manifest.safety_period) + 1,
            )
        report.update(
            status="PASS",
            job_id=job_id,
            generations=[
                asdict(first) | {"spec": None},
                asdict(second) | {"spec": None},
            ],
            artifact_count=len(records),
            artifact_deletion_clock="simulated retention expiry after actual finalized obligation closure",
            first_refund="contract returned to available escrow; funds reused, not withdrawn to customer",
            topology="two identified development providers sharing one Docker host",
            boundaries=[
                "API handler in process, not HTTPS",
                "designated local V0 verifier",
                "no GPU or physical multi-host acceptance",
                "no production issuance or policy adoption",
            ],
        )
    except BaseException as exc:
        report.update(status="FAIL", error=type(exc).__name__ + ": " + str(exc))
        raise
    finally:
        save()
        if port is not None:
            port.close()
        if journal is not None:
            journal.close()
        if control is not None:
            control.close()
        rpc.close()
    print(
        json.dumps({"status": report["status"], "report": str(report_path)}), flush=True
    )


if __name__ == "__main__":
    main()
