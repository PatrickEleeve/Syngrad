from dataclasses import replace
import pytest
from flchain_fl.compute import SQLiteControlPlane, Conflict, LogicalTask
from flchain_fl.compute.admission import FinalizedAdmissionCache, ServiceCapacity
from flchain_fl.compute_chain import AuthorizationBinding
from test_compute_control import spec, H

X = "0x" + "11" * 32
Y = "0x" + "22" * 32
Z = "0x" + "33" * 32
V = "0x" + "44" * 32
A = "0x" + "55" * 32


class Chain:
    def __init__(self, job):
        self.calls = 0
        self.state = "Reserved"
        self.covered = True
        self.job = job

    def get_chain_finalised_head(self):
        return Z

    def get_block_number(self, block):
        return 100

    def get_constant(self, *args, **kwargs):
        return 250000

    def query(self, module, storage, params, block_hash):
        self.calls += 1
        if module == "Timestamp":
            return 100000
        terms = dict(
            provider="provider",
            beneficiary="provider",
            signing_key=Z,
            quote_hash=Z,
            generation=1,
            submit_by=200,
            price=10,
            liability=10,
            verifier=V,
            arbitrator=A,
        )
        values = {
            "Jobs": {"spec_hash": "0x" + self.job.spec_hash[7:], "locked": 20},
            "Units": {
                "state": self.state,
                "terms": terms,
                "verifier_liability": 1,
                "arbitrator_liability": 1,
            },
            "Providers": (Z, "provider", Z, Z),
            "Liabilities": 10 if params[0] == "provider" else 1,
            "Bonds": (20 if self.covered else 1) if params[0] == "provider" else 2,
            "Roles": 2 if params[0] == V else 3,
        }
        return values[storage]


@pytest.fixture
def configured(tmp_path):
    now = [100]
    job = replace(
        spec(),
        job_id=X,
        tasks=(LogicalTask("unit"), LogicalTask("other")),
        budget_raw=20,
    )
    bindings = {}
    for unit, chain_id in (("unit", Y), ("other", Z)):
        b = AuthorizationBinding(job, unit, chain_id, 1, Z, Z, "island", Z, 200)
        bindings[b.reservation_id] = b
    chain = Chain(job)
    db = SQLiteControlPlane(
        tmp_path / "db", clock=lambda: now[0], authorization_reader=lambda _: None
    )
    db.submit_job(job, "request")
    epoch = db.acquire_coordinator("owner", 100)
    cache = FinalizedAdmissionCache(
        db, chain, binding_reader=bindings.get, clock=lambda: now[0], max_age=30
    )
    yield db, epoch, cache, chain, bindings, now
    db.close()


def services(db, epoch, cache):
    for account, role in ((V, "verifier"), (A, "arbitrator")):
        cache.register_service(
            "owner", epoch, ServiceCapacity(account, role, 1, 1, H, 200)
        )


def test_chain_collateral_audited_capacity_and_bounded_no_rpc_cache(configured):
    db, e, cache, chain, bindings, now = configured
    rid = next(iter(bindings))
    with pytest.raises(PermissionError, match="not configured"):
        cache.refresh(rid)
    services(db, e, cache)
    chain.covered = False
    with pytest.raises(PermissionError, match="collateral"):
        cache.refresh(rid)
    chain.covered = True
    cache.refresh(rid)
    count = chain.calls
    assert cache(rid).liability_reserved
    assert chain.calls == count
    now[0] = 131
    with pytest.raises(PermissionError, match="refresh"):
        cache(rid)


def test_slots_remain_reserved_until_finalized_terminal_rights(configured):
    db, e, cache, chain, bindings, now = configured
    services(db, e, cache)
    first, second = bindings
    cache.refresh(first)
    with pytest.raises(Conflict, match="exhausted"):
        cache.refresh(second)
    assert db.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 2
    chain.state = "Offered"
    with pytest.raises(PermissionError):
        cache.refresh(first)


def test_real_local_inventory_probe_distinguishes_measurement_from_declaration():
    from flchain_fl.compute.inventory_probe import probe_local_node

    profile, evidence = probe_local_node(
        node_id="local",
        island_id="island",
        provider_id="provider",
        region="declared",
        trust_level=0,
        verification_policies=("p",),
        data_scopes=("s",),
        image_digests=(H,),
    )
    assert profile.cpus > 0 and profile.ram_mib > 0
    assert profile.gpu_count == 0
    assert profile.capability_source == "local-os"
    assert evidence["measured"]["gpu_devices"] == []
    assert evidence["declared"]["region"] == "declared"
    assert profile.topology_ttl == 0


def test_ss58_aliases_share_one_capacity_identity(configured):
    ss58_encode = pytest.importorskip("flchain_fl._substrate.utils.ss58").ss58_encode

    db, e, cache, chain, bindings, now = configured
    aliases = [ss58_encode(V[2:], ss58_format=prefix) for prefix in (0, 42)]
    for account in aliases:
        cache.register_service(
            "owner", e, ServiceCapacity(account, "verifier", 1, 1, H, 200)
        )
    cache.register_service("owner", e, ServiceCapacity(A, "arbitrator", 1, 1, H, 200))
    assert (
        db.db.execute(
            "SELECT COUNT(*) FROM service_capacity WHERE role='verifier'"
        ).fetchone()[0]
        == 1
    )
    first, second = bindings
    cache.refresh(first)
    with pytest.raises(Conflict, match="exhausted"):
        cache.refresh(second)


def test_first_observation_of_old_finalized_head_cannot_reserve_slots(configured):
    db, e, cache, chain, bindings, now = configured
    services(db, e, cache)
    now[0] = 131
    with pytest.raises(PermissionError, match="fresh finalized"):
        cache.refresh(next(iter(bindings)))
    assert db.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 0
    assert db.db.execute("SELECT COUNT(*) FROM admission_cache").fetchone()[0] == 0


def test_capacity_horizon_is_separate_and_capped_by_both_services(configured):
    db, e, cache, chain, bindings, now = configured
    cache.register_service("owner", e, ServiceCapacity(V, "verifier", 1, 1, H, 190))
    cache.register_service("owner", e, ServiceCapacity(A, "arbitrator", 1, 1, H, 170))
    rid = next(iter(bindings))
    observation = cache.refresh(rid)
    assert observation.expires_at == 130
    assert observation.resource_until == 170
    now[0] = 131
    with pytest.raises(PermissionError, match="refresh"):
        cache(rid)


def test_stalled_head_cannot_double_max_age_and_contract_fields_validated(configured):
    db, e, cache, chain, bindings, now = configured
    services(db, e, cache)
    rid = next(iter(bindings))
    first_obs = cache.refresh(rid)
    assert first_obs.observed_at == 100 and first_obs.expires_at == 130
    # Advance wall clock to 125 while finalized block hash stays frozen at Z.
    now[0] = 125
    second_obs = cache.refresh(rid)
    assert second_obs.observed_at == 100
    assert second_obs.expires_at == 130  # Not extended to 155!

    # Now validate service, image_digest, input_manifest_hash when present on chain.
    orig_query = chain.query

    def with_override(overrides):
        def _query(module, storage, params, block_hash):
            val = orig_query(module, storage, params, block_hash)
            if storage == "Units":
                val = {**val, "terms": {**val["terms"], **overrides}}
            return val

        return _query

    now[0] = 100
    chain.query = with_override({"service": "Audit"})
    with pytest.raises(PermissionError, match="Compute"):
        cache.refresh(rid)
    chain.query = with_override({"image_digest": "0x" + "99" * 32})
    with pytest.raises(PermissionError, match="image_digest"):
        cache.refresh(rid)
    chain.query = with_override({"input_manifest_hash": "0x" + "88" * 32})
    with pytest.raises(PermissionError, match="input_manifest_hash"):
        cache.refresh(rid)
    chain.query = with_override(
        {
            "service": "Compute",
            "image_digest": "0x" + chain.job.image_digest.removeprefix("sha256:"),
            "input_manifest_hash": Z,
        }
    )
    assert cache.refresh(rid).funded is True
