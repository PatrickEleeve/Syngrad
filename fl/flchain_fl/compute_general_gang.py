"""Fenced two-host general-model supervisor over the installed mTLS gang API."""

import json
from pathlib import Path
import time
import uuid

from .compute_distributed import GangSessionStore, GangFailure, _terminate_group
from .compute_general_gpu import GeneralGPUDescriptor


def run_general_gang(
    transport, output, *, clock=time.time, session_store=None, journal_path=None
):
    if not isinstance(transport.descriptor, GeneralGPUDescriptor):
        raise PermissionError("installed two-host general GPU adapter required")
    config = transport.descriptor.validate_params(transport.manifest.params)
    policy = transport.policy
    policy.validate_training(config, now=int(clock()))
    policy.rank_bindings(config)
    output = Path(output).absolute()
    output.mkdir(parents=True, exist_ok=False)
    stage = output / "candidate"
    stage.mkdir()
    owns_journal = session_store is None
    journal = session_store or GangSessionStore(
        Path(journal_path) if journal_path is not None else output.parent / "gang.sqlite"
    )
    session = uuid.uuid4().hex
    generation = journal.acquire(policy, session)
    handles = []
    deadline = min(transport.lease_until, clock() + config["distributed"]["timeout_seconds"])
    try:
        transport.bind_session(session, generation, policy, config)
        for node in policy.node_ids:
            transport.check_fence()
            intent = transport.prepare_launch(node, (), {}, output / (node + ".log"))
            journal.launch_intent(session, node, intent)
            handle = transport.start(node, (), {}, output / (node + ".log"))
            handles.append(handle)
            journal.record_agent(session, node, handle)
        while True:
            transport.check_fence()
            journal.fence(policy, session, generation, int(clock()))
            codes = [handle.poll() for handle in handles]
            if any(code is not None and code != 0 for code in codes):
                raise GangFailure("general GPU rank failed; no completed evidence")
            if all(code == 0 for code in codes):
                break
            if clock() >= deadline:
                raise TimeoutError("general GPU gang wall-clock deadline")
            time.sleep(0.1)
        transport.check_fence()
        transport.collect(policy.node_ids[0], stage)
        from .general_lm_verifier import completed_snapshot

        completed_snapshot(stage / "training", transport.descriptor.profile["spec"],
                           transport.descriptor.profile["max_bytes"])
        transport.check_fence()
        journal.commit(policy, session, generation, stage, output / "complete", int(clock()))
        return output / "complete"
    except BaseException as exc:
        try:
            (output / "failure.json").write_text(
                json.dumps({"error": type(exc).__name__, "session": session})
            )
        except OSError:
            pass
        # Recover start intents too: an HTTP timeout is not proof of non-start.
        known = {node for node in policy.node_ids[:len(handles)]}
        unknown = False
        for node, identity in journal.db.execute(
            "SELECT node,identity FROM training_agents WHERE session=?", (session,)
        ):
            if node not in known:
                if identity is None:
                    unknown = True
                else:
                    try:
                        handles.append(transport.recover_agent(json.loads(identity)))
                    except Exception:
                        unknown = True
        _terminate_group(handles)
        if unknown:
            raise GangFailure("unconfirmed start/stop; retain gang reservation") from exc
        journal.terminal(policy, session, generation, "failed")
        raise
    finally:
        if owns_journal:
            journal.db.close()
