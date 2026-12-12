"""Admission gates use explicit control/chain fixtures, not hardware evidence."""

from types import SimpleNamespace
import pytest
from flchain_fl.compute_service_remote import configured_remote_port
from flchain_fl.compute_service_gang import GangCoordinatorPort


@pytest.mark.parametrize(
    "field", ["coordinator_ttl", "attempt_ttl", "resource_lease_seconds"]
)
def test_gang_replay_lease_minimum_before_any_rpc(field):
    config = {
        "version": 1,
        "deployment": "local-dev",
        "gang": {},
        "coordinator_ttl": 600,
        "attempt_ttl": 600,
        "resource_lease_seconds": 600,
    }
    config[field] = 599
    with pytest.raises(ValueError):
        configured_remote_port(config)


def test_wrong_node_placement_is_released_before_authorization():
    from dataclasses import dataclass

    @dataclass
    class Profile:
        node_id: str
        region: str = "test"
        trust_level: int = 1

    events = []
    p = object.__new__(GangCoordinatorPort)
    p.gang_policy = SimpleNamespace(node_ids=("a", "b"))
    p.set_context = lambda *_: None
    spec = SimpleNamespace(
        resource_profile=SimpleNamespace(architecture="amd64", cpus=1, ram_mib=1024, gpu_count=0, gpu_memory_mib=0),
        verification_policy_id="byte-lm-ddp-cpu-replay-v1",
        tenant_id="tenant",
        image_digest="sha256:" + "a" * 64,
        trust_policy="identified",
    )
    binding = SimpleNamespace(
        spec=spec, reservation_id="reservation", island_id="island", submit_until=900
    )
    p._contract = lambda *_: (binding, None, None)
    p.control = SimpleNamespace(
        db=SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchone=lambda: None)),
        authorization_reader=lambda _: SimpleNamespace(
            provider_id="provider", maximum_raw=1
        ),
        authorize_unit=lambda *_: events.append("authorized"),
    )
    p.base = SimpleNamespace(
        service_capacity=(),
        substrate=SimpleNamespace(
            query=lambda *a, **kw: True, get_chain_finalised_head=lambda: "head"
        ),
        admission=SimpleNamespace(refresh=lambda _: None),
        workers={n: {"profile": Profile(n)} for n in ("a", "b")},
        inventory=SimpleNamespace(
            register_node=lambda *_: None,
            reserve_gang=lambda *_: {"a": 2},
            release_gang=lambda *_: events.append("released"),
        ),
        resource_lease_seconds=600,
    )
    with pytest.raises(PermissionError, match="each approved node once"):
        p.prepare("owner", 1, "job", "unit")
    assert events == ["released"]


def test_gang_rpc_constructor_matches_installed_substrate_api(monkeypatch):
    import inspect

    substrate = pytest.importorskip("flchain_fl._substrate")
    from flchain_fl.compute_gang_transport import _configured_common

    signature = inspect.signature(substrate.SubstrateInterface)
    observed = []

    class ConstructorReached(Exception):
        pass

    def checked_constructor(*args, **kwargs):
        # Bind against the real dependency API without opening a connection.
        signature.bind(*args, **kwargs)
        observed.append(kwargs)
        raise ConstructorReached

    monkeypatch.setattr(substrate, "SubstrateInterface", checked_constructor)
    with pytest.raises(ConstructorReached):
        _configured_common({"version": 2, "rpc_url": "ws://127.0.0.1:29945"})
    assert observed == [{"url": "ws://127.0.0.1:29945", "ws_options": {"timeout": 10}}]
