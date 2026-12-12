#!/usr/bin/env python3
"""CPU general-model replay to actual finalized dev-chain settlement, no Sudo.

Requires an existing loopback Development node. Uses public development keys,
SQLite fencing and real sr25519; no mocked chain, Docker/GPU or production claim.
"""

import argparse
from dataclasses import asdict, replace
import hashlib
import http.client
import json
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))
from compute_cluster_smoke import FinalizingTransport, h, ZERO


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-dev-keys", action="store_true")
    parser.add_argument("--url", default="ws://127.0.0.1:29946")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--max-seconds", type=int, default=1200)
    parser.add_argument(
        "--suite",
        choices=("baseline", "faults", "wan", "wan-outage"),
        default="baseline",
    )
    parser.add_argument(
        "--wan-plan",
        type=Path,
        help="installed private checkpoint relay plan; required for wan suite",
    )
    args = parser.parse_args()
    if not args.allow_dev_keys or not args.url.startswith("ws://127.0.0.1:"):
        parser.error("explicit dev-key opt-in and loopback RPC required")
    if args.max_seconds <= 0:
        parser.error("positive wall-clock budget required")
    if args.suite.startswith("wan") != (args.wan_plan is not None):
        parser.error("wan suite and installed --wan-plan must be used together")
    wan_plan = json.loads(args.wan_plan.read_text()) if args.wan_plan else None

    def timed_out(*_):
        raise TimeoutError("live settlement campaign deadline reached")

    signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(args.max_seconds)
    import numpy as np
    import torch
    from flchain_fl._substrate import Keypair, SubstrateInterface
    from transformers import GPT2Config, GPT2LMHeadModel, LlamaConfig, LlamaForCausalLM
    from flchain_fl.general_lm import bundle_manifest, sha256
    from flchain_fl.general_lm_launch import launch
    from flchain_fl.general_lm_checkpoint import atomic_json, runtime_identity
    from flchain_fl.general_lm_verifier import verify
    from flchain_fl.general_lm_settlement import (
        POLICY,
        digest,
        canonical,
        publish_output,
        GeneralModelReceiptAdapter,
        FinalizedGeneralModelAuthorization,
    )
    from flchain_fl.compute import (
        JobSpec,
        LogicalTask,
        ResourceProfile,
        SQLiteControlPlane,
        VerificationObservation,
    )
    from flchain_fl.compute_artifacts import LocalArtifactStore
    from flchain_fl.compute_checkpoint_store import close_checkpoint_obligation
    from flchain_fl.compute_chain import (
        ComputeSettlementClient,
        AuthorizationBinding,
        FinalizedAuthorizationReader,
    )
    from flchain_fl.compute_protocol import (
        ComputeReceipt,
        provider_registration_payload,
        canonical_quote_hash,
        verify_sr25519,
    )
    from flchain_fl.compute_service_oci import ConfiguredOCIPort
    from flchain_fl.compute_receipt_signer import ReceiptConflictError

    root = args.root.resolve()
    root.mkdir(parents=True, exist_ok=False)
    report = {
        "status": "RUNNING",
        "run": uuid.uuid4().hex,
        "transactions": [],
        "cases": [],
        "scope": "native CPU, two local Gloo ranks, real finalized Development chain; no GPU/production qualification",
    }
    if wan_plan:
        report["scope"] = (
            "native CPU training and fresh replay on WSL; actual checkpoint bytes cross Mac relay over household WAN with TCP cuts; finalized Development-chain payment, not WAN DDP or production OCI acceptance"
        )

    def save():
        atomic_json(root / "result.json", report)

    save()
    from flchain_fl.compute_rpc import enable_read_reconnect

    rpc = enable_read_reconnect(SubstrateInterface(url=args.url))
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
    if rpc.rpc_request("system_chainType", [])["result"] != "Development":
        raise RuntimeError("development keys forbidden on non-Development chain")
    rpc.init_runtime()
    genesis = rpc.get_block_hash(0)
    report["genesis"] = genesis
    # A reused development node may have pruned genesis state. Bind runtime
    # provenance to one current finalized block, while retaining genesis identity.
    runtime_block = rpc.get_chain_finalised_head()
    report["runtime_block"] = runtime_block
    report["runtime"] = rpc.rpc_request("state_getRuntimeVersion", [runtime_block])[
        "result"
    ]
    code = rpc.rpc_request("state_getStorage", ["0x3a636f6465", runtime_block])[
        "result"
    ]
    report["runtime_wasm_sha256"] = hashlib.sha256(bytes.fromhex(code[2:])).hexdigest()
    report["source"] = {
        p.name: sha256(p)
        for p in (
            Path(__file__),
            Path(__file__).with_name("general_lm_sign_once.py"),
            *Path(__file__)
            .resolve()
            .parents[1]
            .joinpath("fl/flchain_fl")
            .glob("general_lm*.py"),
        )
    }
    transport = FinalizingTransport(rpc, report["transactions"], save)

    def key(name):
        return Keypair.create_from_uri("//" + name, ss58_format=rpc.ss58_format)

    alice, bob, worker, dave, eve, ferdie = [
        key(x) for x in ("Alice", "Bob", "Bob//compute", "Dave", "Eve", "Ferdie")
    ]
    customer, provider, validator, arbitrator, relayer = [
        ComputeSettlementClient(transport, k) for k in (alice, bob, dave, eve, ferdie)
    ]
    price = 10**12

    def query(name, params=(), block=None):
        return rpc.query(
            "ComputeSettlement",
            name,
            params=list(params),
            block_hash=block or rpc.get_chain_finalised_head(),
        ).value

    def height():
        return rpc.get_block_number(rpc.get_chain_finalised_head())

    def wait_after(block):
        while height() <= block:
            time.sleep(0.5)

    def snapshot(case, label, job, unit):
        snap = customer.snapshot(job, [unit])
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
        case["snapshots"].append({"label": label, **snap})
        save()
        return snap

    def expect_dispatch_error(action, label, expected="InvalidState"):
        try:
            action()
        except RuntimeError as exc:
            assert "finalized dispatch failure:" in str(exc) and expected in str(exc), (
                exc
            )
            report["transactions"][-1]["expected_failure"] = label
            save()
        else:
            raise AssertionError(label + " unexpectedly succeeded")

    try:
        assert query("Enabled") is True
        for client, signer, role in ((validator, dave, 2), (arbitrator, eve, 3)):
            if query("Roles", [signer.ss58_address]) == 0:
                client.register_role(role)
            if int(query("Bonds", [signer.ss58_address])) < 10 * price:
                client.bond(10 * price)
        operator, island = (
            h("general-model-dev-operator"),
            h("general-model-dev-island"),
        )
        if query("Providers", [bob.ss58_address]) is None:
            provider.register_provider(
                "0x" + worker.public_key.hex(),
                bob.ss58_address,
                operator,
                island,
                worker.sign(
                    provider_registration_payload(
                        genesis, bob.public_key, bob.public_key, operator, island
                    )
                ),
            )
        if int(query("Bonds", [bob.ss58_address])) < 10 * price:
            provider.bond(10 * price)

        cases = (
            (("gpt2", "Pass", "wan-recover"), ("gpt2", "Inconclusive", "wan-outage"))
            if args.suite == "wan"
            else (
                ("gpt2", "Pass", "baseline"),
                ("llama", "Pass", "baseline"),
                ("gpt2", "Inconclusive", "baseline"),
            )
            if args.suite == "baseline"
            else (
                ("gpt2", "Pass", "signer-sigkill"),
                ("llama", "Pass", "cancel-pending"),
                ("gpt2", "Inconclusive", "dispute"),
                ("gpt2", "Inconclusive", "cancel-reserved-expiry"),
            )
        )
        if args.suite == "wan-outage":
            cases = (("gpt2", "Inconclusive", "wan-outage"),)
        for architecture, outcome, fault in cases:
            name = (
                architecture + "-" + (outcome.lower() if fault == "baseline" else fault)
            )
            work = root / name
            work.mkdir()
            case = {"name": name, "status": "RUNNING", "snapshots": []}
            report["cases"].append(case)
            save()
            torch.manual_seed(11)
            if architecture == "gpt2":
                model = GPT2LMHeadModel(
                    GPT2Config(
                        vocab_size=32, n_positions=16, n_embd=16, n_layer=1, n_head=2
                    )
                )
            else:
                model = LlamaForCausalLM(
                    LlamaConfig(
                        vocab_size=32,
                        hidden_size=16,
                        intermediate_size=32,
                        num_hidden_layers=1,
                        num_attention_heads=2,
                        num_key_value_heads=2,
                    )
                )
            model.save_pretrained(work / "model", safe_serialization=True)
            np.save(work / "tokens.npy", np.arange(321, dtype=np.int64) % 32)
            training = dict(
                model_files=bundle_manifest(work / "model"),
                tokens_sha256=sha256(work / "tokens.npy"),
                context=4,
                steps=50,
                batch_size=2,
                learning_rate=0.001,
                max_grad_norm=1.0,
                seed=7,
                device="cpu",
                parallelism="ddp",
                world_size=2,
            )
            atomic_json(work / "spec.json", training)
            store = LocalArtifactStore(work / "artifacts")
            environment = digest(
                {"kind": "native-cpu-development", "runtime": runtime_identity()}
            )
            inputs = store.publish(
                canonical(
                    {
                        "training": training,
                        "runtime": runtime_identity(),
                        "execution": "native-cpu",
                    }
                ),
                tenant="general-dev",
                readers=("verifier",),
                obligations=("settlement",),
                retain_until=int(time.time()) + 3600,
                safety_period=60,
            )
            job, unit = h(report["run"] + name), h(report["run"] + name + "unit")
            job_spec = JobSpec(
                job,
                "general-dev",
                (LogicalTask("train"),),
                POLICY,
                "sha256:" + environment,
                ("sha256:" + inputs.manifest_hash,),
                "general-lm-v2",
                ResourceProfile(2, 2048),
                ("local",),
                "identified",
                3 * price,
                "drain",
                "bounded",
            )
            case.update(job=job, unit=unit, training=training)
            save()
            customer.create_job(job, "0x" + job_spec.spec_hash[7:], 3 * price)
            start = height()
            terms = dict(
                service="Compute",
                maturity="SuccessOnly",
                provider=bob.ss58_address,
                signing_key="0x" + worker.public_key.hex(),
                beneficiary=bob.ss58_address,
                verifier=dave.ss58_address,
                arbitrator=eve.ss58_address,
                quote_hash=ZERO,
                image_digest="0x" + environment,
                input_manifest_hash="0x" + inputs.manifest_hash,
                parent_unit=None,
                audit_scope=ZERO,
                parent_receipt=ZERO,
                required_audits=0,
                generation=1,
                price=price,
                liability=price,
                submit_by=start
                + (90 if fault in ("cancel-reserved-expiry", "wan-outage") else 200),
                verify_by=start + 240,
                challenge_period=20 if fault == "dispute" else 2,
                arbitrate_by=start + 280,
                challenge_deposit=1000,
            )
            terms["quote_hash"] = canonical_quote_hash(genesis, job, unit, terms)
            customer.reserve(job, unit, terms)
            offered = query("Units", [job, unit])
            validator.approve_role_contract(
                job, unit, 2, terms["quote_hash"], offered["verifier_liability"]
            )
            arbitrator.approve_role_contract(
                job, unit, 3, terms["quote_hash"], offered["arbitrator_liability"]
            )
            provider.accept(job, unit)
            contract = AuthorizationBinding(
                job_spec,
                "train",
                unit,
                1,
                terms["quote_hash"],
                "0x" + inputs.manifest_hash,
                "local",
                island,
                int(time.time()) + 900,
            )
            contracts = {contract.reservation_id: contract}
            reader = FinalizedAuthorizationReader(
                rpc,
                binding_reader=contracts.__getitem__,
                clock=lambda: int(time.time()),
            )
            control = SQLiteControlPlane(
                work / "control.sqlite",
                clock=lambda: int(time.time()),
                authorization_reader=reader,
            )
            control.submit_job(job_spec, "create-" + name)
            owner = "general-live"
            epoch = control.acquire_coordinator(owner, 1200)
            control.authorize_unit(owner, epoch, job, "train", contract.reservation_id)
            attempt = control.start_attempt(owner, epoch, job, "train", 600)
            network_failed = False

            def network_fence():
                control._fence(owner, epoch)
                row = control._unit(job, "train")
                if row["attempt"] != attempt or row["lease_until"] <= time.time():
                    raise PermissionError("checkpoint attempt fence expired")

            def cross_network(source, destination, permanent=False):
                from general_lm_wan_transfer import transfer

                evidence = transfer(
                    source,
                    destination,
                    plan=wan_plan,
                    identity={
                        "job": job,
                        "unit": unit,
                        "reservation": contract.reservation_id,
                        "attempt": attempt,
                        "generation": 1,
                        "epoch": epoch,
                    },
                    fence=network_fence,
                    lease_until=min(
                        contract.submit_until,
                        control._unit(job, "train")["lease_until"],
                    ),
                    permanent=permanent,
                )
                case.setdefault("network_transfers", []).append(evidence)
                save()
                return evidence

            for directory, resume, stop in (
                ("paused", None, 20),
                (
                    "output",
                    work
                    / ("received-midpoint" if wan_plan else "paused/step-00000020"),
                    None,
                ),
            ):
                status = launch(
                    work / "spec.json",
                    work / "model",
                    work / "tokens.npy",
                    work / directory,
                    checkpoint_version=2,
                    resume=resume,
                    stop_after=stop,
                    timeout=180,
                )
                assert status["execution"] == (
                    "CHECKPOINTED" if stop else "COMPLETED"
                ), status
                if wan_plan and stop:
                    try:
                        evidence = cross_network(
                            work / "paused/step-00000020",
                            work / "received-midpoint",
                            fault == "wan-outage",
                        )
                        if fault == "wan-outage":
                            raise AssertionError(
                                "persistent fault unexpectedly recovered"
                            )
                        assert evidence["retries"] > 0, (
                            "required TCP interruption was not observed"
                        )
                    except (
                        ConnectionError,
                        TimeoutError,
                        http.client.IncompleteRead,
                    ):
                        if fault != "wan-outage":
                            raise
                        failure = json.loads(
                            (work / "received-midpoint.transfer.json").read_text()
                        )
                        assert failure["retries"] == 3
                        case["network_failure"] = failure
                        assert not (work / "signer.sqlite").exists()
                        assert control._unit(job, "train")["output"] is None
                        case["receipt_created"] = False
                        customer.cancel(job)
                        control.cancel_job(job)
                        customer.refund(job)
                        expect_dispatch_error(
                            lambda: provider.claim(job, unit), "claim without receipt"
                        )
                        wait_after(terms["submit_by"])
                        relayer.finalize(job, unit)
                        customer.refund(job)
                        final = snapshot(case, "network-outage-refunded", job, unit)
                        assert final["units"][unit]["state"] == "Refunded"
                        assert (
                            final["ledger"]["withdrawn"] == 0
                            and final["ledger"]["refunded"] == 3 * price
                        )
                        expect_dispatch_error(
                            lambda: provider.claim(job, unit),
                            "claim after network refund",
                        )
                        customer.refund(job)
                        assert (
                            snapshot(case, "repeat-refund", job, unit)["ledger"]
                            == final["ledger"]
                        )
                        control.drain_unit(
                            owner,
                            epoch,
                            job,
                            "train",
                            expected_reservation_id=contract.reservation_id,
                            expected_generation=1,
                        )
                        local = dict(control._unit(job, "train"))
                        assert local["auth"] is None and local["lease_until"] == 0
                        assert (
                            local["settlement"] == "closed"
                            and int(local["spent_raw"]) == 0
                        )
                        case["local_terminal"] = {
                            k: local[k]
                            for k in ("auth", "lease_until", "settlement", "spent_raw")
                        }
                        for identifier, obligation in list(
                            store.db.execute(
                                "SELECT artifact,obligation FROM obligations"
                            )
                        ):
                            store.close_obligation(
                                identifier, obligation, now=int(time.time())
                            )
                        case.update(
                            status="PASS",
                            paid_raw=0,
                            refunded_raw=3 * price,
                            remaining_artifact_obligations=0,
                        )
                        control.close()
                        store.db.close()
                        save()
                        network_failed = True
                        break
            if network_failed:
                print(name + " PASS", flush=True)
                continue
            if wan_plan:
                cross_network(work / "output", work / "received-output")
                # No local checkpoint fallback: the signer/replay must consume
                # the exact fully received output after the WAN transfer.
                (work / "output").rename(work / "source-output")
                (work / "received-output").rename(work / "output")
            template = ComputeReceipt(
                genesis,
                job,
                unit,
                contract.reservation_id,
                worker.public_key,
                1,
                terms["quote_hash"],
                terms["image_digest"],
                terms["input_manifest_hash"],
                b"\x01" * 32,
                price,
                0,
                0,
                b"\x02" * 32,
            )
            _, output = publish_output(
                store,
                work / "output",
                training,
                template,
                attempt,
                tenant="general-dev",
                retain_until=int(time.time()) + 3600,
            )
            control.publish_output(
                owner, epoch, job, "train", attempt, 1, "sha256:" + output.manifest_hash
            )
            port = ConfiguredOCIPort(
                control,
                substrate=transport,
                artifacts=store,
                backend=None,
                bindings=contracts,
                inventory=None,
                admission=None,
                provider_signers={"train": worker},
                relayer=ferdie,
                verifier=dave,
            )
            port.set_context(owner, epoch)
            authorization = FinalizedGeneralModelAuthorization(
                rpc=rpc,
                control=control,
                contract=contract,
                owner=owner,
                epoch=epoch,
                clock=lambda: int(time.time()),
            )
            kwargs = dict(
                deployment="local-dev",
                store=store,
                tenant="general-dev",
                spec=training,
                model=work / "model",
                tokens=work / "tokens.npy",
                receipt=template,
                attempt=attempt,
                output_hash=output.manifest_hash,
                signer=worker,
                journal_path=work / "signer.sqlite",
                authorize=authorization,
                settlement_port=port,
                timeout=180,
            )
            adapter = GeneralModelReceiptAdapter(**kwargs)
            verified = adapter.verification()
            if wan_plan:
                case["resumed_step"] = json.loads(
                    (work / "received-midpoint/manifest.json").read_text()
                )["step"]
                assert case["resumed_step"] == 20
                case["independent_verification"] = json.loads(
                    store.read(
                        verified.evidence_hash.hex(),
                        tenant="general-dev",
                        principal="verifier",
                    )
                )
                assert (
                    case["independent_verification"]["verification"]["status"] == "PASS"
                )
                save()
            control.verify_output(
                owner,
                epoch,
                job,
                "train",
                observation=VerificationObservation(
                    job,
                    "train",
                    "sha256:" + output.manifest_hash,
                    POLICY,
                    "sha256:" + verified.evidence_hash.hex(),
                    "accepted",
                ),
            )
            authorization_trace = []
            if wan_plan:
                rpc.transport.close()
                case["rpc_socket_closed_before_signing"] = True
                save()

            def trace_authorization(frame, event, arg):
                if frame.f_code.co_filename.endswith("general_lm_settlement.py"):
                    if event == "exception":
                        authorization_trace.append(
                            {"line": frame.f_lineno, "error": str(arg[1])}
                        )
                    elif event == "return" and arg is False:
                        authorization_trace.append(
                            {"line": frame.f_lineno, "returned": False}
                        )
                return trace_authorization

            sys.settrace(trace_authorization)
            try:
                accepted = authorization(verified, attempt)
            finally:
                sys.settrace(None)
            if not accepted:
                case["authorization_diagnostic"] = authorization_trace
                save()
            assert accepted is True
            assert authorization(verified, attempt + 1) is False
            if fault == "signer-sigkill":
                adapter.close()
                atomic_json(
                    work / "sign-request.json",
                    {
                        "url": args.url,
                        "contract": asdict(contract),
                        "owner": owner,
                        "epoch": epoch,
                        "training": training,
                        "receipt": template.to_dict(),
                        "attempt": attempt,
                        "output_hash": output.manifest_hash,
                    },
                )
                with (work / "sign-child.log").open("wb") as log:
                    child = subprocess.Popen(
                        [
                            sys.executable,
                            str(Path(__file__).with_name("general_lm_sign_once.py")),
                            "--allow-dev-keys",
                            "--request",
                            str(work / "sign-request.json"),
                        ],
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        start_new_session=True,
                    )
                    try:
                        deadline = time.monotonic() + 220
                        while not (work / "receipt-intent.json").exists():
                            if child.poll() is not None:
                                raise RuntimeError(
                                    "signing child exited before durable intent"
                                )
                            if time.monotonic() > deadline:
                                raise TimeoutError("signing child deadline")
                            time.sleep(0.1)
                        child.kill()
                        assert child.wait(timeout=10) == -signal.SIGKILL
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=10)
                case["signer_crash"] = {
                    "pid": child.pid,
                    "returncode": child.returncode,
                    "boundary": "journal committed; no receipt submitted",
                }
                assert query("Units", [job, unit])["state"] == "Reserved"
                adapter = GeneralModelReceiptAdapter(**kwargs)
                intent = json.loads((work / "receipt-intent.json").read_text())
            else:
                intent = adapter.receipt_intent()
                atomic_json(work / "receipt-intent.json", intent)
            receipt = ComputeReceipt.from_dict(intent["receipt"])
            assert receipt.verify_signature(
                bytes.fromhex(intent["signature"][2:]), verify_sr25519
            )
            if fault == "cancel-reserved-expiry":
                customer.cancel(job)
                control.cancel_job(job)
                assert control.get_job(job)["state"] == "draining"
                assert authorization(receipt, attempt) is False
                customer.refund(job)
                cancelled = snapshot(case, "cancelled-reserved", job, unit)
                assert cancelled["ledger"]["locked"] == price
                assert cancelled["ledger"]["refunded"] == 2 * price
                expect_dispatch_error(
                    lambda: relayer.finalize(job, unit), "early expiry", "Deadline"
                )
                wait_after(terms["submit_by"])
                expect_dispatch_error(
                    lambda: relayer.submit_receipt(
                        receipt, bytes.fromhex(intent["signature"][2:])
                    ),
                    "late signed receipt",
                    "Deadline",
                )
                relayer.finalize(job, unit)
                case["journal_intents"] = adapter.journal._db.execute(
                    "SELECT count(*) FROM intents"
                ).fetchone()[0]
                assert case["journal_intents"] == 1
            else:
                assert adapter.deliver_receipt(intent)
                # Discard the delivery acknowledgement, reconstruct the durable signer,
                # and replay the persisted intent against actual finalized storage.
                adapter.close()
                sends = len(report["transactions"])
                adapter = GeneralModelReceiptAdapter(**kwargs)
                assert adapter.deliver_receipt(
                    json.loads((work / "receipt-intent.json").read_text())
                )
                assert len(report["transactions"]) == sends
                try:
                    adapter.journal.sign(replace(receipt, charge_raw=price + 1))
                except ReceiptConflictError:
                    pass
                else:
                    raise AssertionError("conflicting payment signed")
                case["journal_intents"] = adapter.journal._db.execute(
                    "SELECT count(*) FROM intents"
                ).fetchone()[0]
                assert case["journal_intents"] == 1
                before = snapshot(case, "pending", job, unit)
                relayer.submit_receipt(receipt, bytes.fromhex(intent["signature"][2:]))
                assert (
                    snapshot(case, "duplicate-pending", job, unit)["ledger"]
                    == before["ledger"]
                )
                expect_dispatch_error(
                    lambda: provider.claim(job, unit), "claim before settlement"
                )
                if fault == "cancel-pending":
                    customer.cancel(job)
                    control.cancel_job(job)
                    assert control.get_job(job)["state"] == "draining"
                    assert authorization(receipt, attempt) is False
                    customer.refund(job)
                    cancelled = snapshot(case, "cancelled-pending", job, unit)
                    assert cancelled["ledger"]["pending"] == price
                    assert cancelled["ledger"]["refunded"] == 2 * price
                    try:
                        control.drain_unit(owner, epoch, job, "train")
                    except Exception as exc:
                        from flchain_fl.compute import Conflict

                        assert isinstance(exc, Conflict)
                    else:
                        raise AssertionError(
                            "cancel prematurely drained live payment rights"
                        )
                if outcome == "Inconclusive":
                    timed = verify(
                        training,
                        work / "model",
                        work / "tokens.npy",
                        work / "output",
                        timeout=0.001,
                    )
                    assert timed["status"] == "INCONCLUSIVE"
                    timeout_report = store.publish(
                        canonical(timed),
                        tenant="general-dev",
                        readers=("verifier",),
                        obligations=("settlement",),
                        retain_until=int(time.time()) + 3600,
                        safety_period=60,
                    )
                    evidence = "0x" + timeout_report.manifest_hash
                    case["verifier_timeout"] = timed
                else:
                    assert adapter.verification() == receipt
                    evidence = "0x" + receipt.evidence_hash.hex()
                if fault == "dispute":
                    validator.verify(
                        job, unit, "Pass", "0x" + receipt.evidence_hash.hex()
                    )
                    customer.challenge(job, unit, 0, evidence)
                    assert (
                        snapshot(case, "disputed", job, unit)["units"][unit]["state"]
                        == "Disputed"
                    )
                    expect_dispatch_error(
                        lambda: provider.claim(job, unit), "claim during dispute"
                    )
                    arbitrator.arbitrate(job, unit, "Inconclusive", evidence)
                else:
                    validator.verify(job, unit, outcome, evidence)
                    wait_after(query("Units", [job, unit])["challenge_until"])
                    relayer.finalize(job, unit)
            settled = snapshot(case, "settled", job, unit)
            if outcome == "Pass":
                assert settled["units"][unit]["state"] == "Claimable"
                before_balance = rpc.query(
                    "System",
                    "Account",
                    params=[bob.ss58_address],
                    block_hash=rpc.get_chain_finalised_head(),
                ).value["data"]["free"]
                provider.claim(job, unit)
                after_balance = rpc.query(
                    "System",
                    "Account",
                    params=[bob.ss58_address],
                    block_hash=rpc.get_chain_finalised_head(),
                ).value["data"]["free"]
                case["beneficiary_gain_after_claim_fee_raw"] = (
                    after_balance - before_balance
                )
                assert 0 < after_balance - before_balance <= price
                paid = snapshot(case, "claimed-once", job, unit)
                assert paid["ledger"]["withdrawn"] == price
                expect_dispatch_error(
                    lambda: provider.claim(job, unit), "duplicate claim"
                )
                relayer.submit_receipt(receipt, bytes.fromhex(intent["signature"][2:]))
                assert (
                    snapshot(case, "replay-after-paid", job, unit)["ledger"]
                    == paid["ledger"]
                )
            else:
                assert settled["units"][unit]["state"] == "Refunded"
                expect_dispatch_error(
                    lambda: provider.claim(job, unit), "claim after inconclusive refund"
                )
            customer.refund(job)
            final = snapshot(case, "refunded", job, unit)
            expected_paid = price if outcome == "Pass" else 0
            assert final["ledger"]["withdrawn"] == expected_paid
            assert final["ledger"]["refunded"] == 3 * price - expected_paid
            assert all(
                final["ledger"][k] == 0
                for k in ("available", "locked", "pending", "claimable")
            )
            customer.refund(job)
            assert (
                snapshot(case, "repeat-refund", job, unit)["ledger"] == final["ledger"]
            )
            assert authorization(receipt, attempt) is False
            control.drain_unit(
                owner,
                epoch,
                job,
                "train",
                expected_reservation_id=contract.reservation_id,
                expected_generation=1,
            )
            control.drain_unit(
                owner,
                epoch,
                job,
                "train",
                expected_reservation_id=contract.reservation_id,
                expected_generation=1,
            )
            local = dict(control._unit(job, "train"))
            assert (
                local["auth"] is None
                and local["lease_until"] == 0
                and local["settlement"] == "closed"
            )
            assert int(local["spent_raw"]) == expected_paid
            if fault.startswith("cancel-"):
                assert control.get_job(job)["state"] == "closed"
                case["cancelled_job_state"] = "closed"
            close_checkpoint_obligation(
                store,
                output.manifest_hash,
                "settlement",
                tenant="general-dev",
                principal="verifier",
                now=int(time.time()),
            )
            for identifier, obligation in list(
                store.db.execute("SELECT artifact,obligation FROM obligations")
            ):
                assert obligation == "settlement"
                store.close_obligation(identifier, obligation, now=int(time.time()))
            assert (
                store.db.execute("SELECT count(*) FROM obligations").fetchone()[0] == 0
            )
            case["local_terminal"] = {
                k: local[k] for k in ("auth", "lease_until", "settlement", "spent_raw")
            }
            case["remaining_artifact_obligations"] = 0
            case.update(
                status="PASS",
                job=job,
                unit=unit,
                receipt_id=receipt.receipt_id,
                output_manifest_hash=output.manifest_hash,
                paid_raw=expected_paid,
                refunded_raw=3 * price - expected_paid,
            )
            adapter.close()
            control.close()
            store.db.close()
            save()
            print(name + " PASS", flush=True)
        report["role_liabilities"] = {
            k.ss58_address: int(query("Liabilities", [k.ss58_address]))
            for k in (bob, dave, eve)
        }
        assert all(v == 0 for v in report["role_liabilities"].values())
        report["escrow_obligation"] = int(query("EscrowObligation"))
        assert report["escrow_obligation"] == 0
        report["status"] = "PASS"
        save()
    except BaseException as exc:
        report.update(status="INCONCLUSIVE", error=type(exc).__name__ + ": " + str(exc))
        save()
        raise
    finally:
        signal.alarm(0)
        rpc.close()
    print(root / "result.json", flush=True)


if __name__ == "__main__":
    main()
