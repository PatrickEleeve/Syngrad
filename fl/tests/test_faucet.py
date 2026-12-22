"""Unit tests for the testnet faucet (scripts/faucet.py).

Import-light: no torch, no substrate-interface. The dispense path is exercised
against a fake chain + fake signer with a fake clock, mirroring the fake-chain
pattern in test_chain_client.py.
"""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from scripts.faucet import (  # noqa: E402
    FaucetConfig,
    FaucetError,
    FaucetRateLimiter,
    FaucetService,
    ss58_account_id,
    validate_ss58_address,
)

# A couple of well-known dev addresses (real ss58 checksums).
ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _ss58_encode(account_id: bytes, prefix: int) -> str:
    """Minimal ss58 encoder (single-byte prefix) for re-encoding tests."""
    import hashlib

    body = bytes([prefix]) + account_id
    checksum = hashlib.blake2b(b"SS58PRE" + body, digest_size=64).digest()[:2]
    raw = body + checksum
    num = int.from_bytes(raw, "big")
    encoded = ""
    while num:
        num, rem = divmod(num, 58)
        encoded = _B58_ALPHABET[rem] + encoded
    n_pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * n_pad + encoded


# --- fake chain -------------------------------------------------------------


class _FakeReceipt:
    def __init__(self, extrinsic_hash: str) -> None:
        self.extrinsic_hash = extrinsic_hash


class _FakeKeypair:
    def __init__(self, address: str) -> None:
        self.ss58_address = address


class _FakeSubstrate:
    """Records composed calls and submitted extrinsics; never touches network."""

    def __init__(self, *, fail_submit: bool = False) -> None:
        self.composed: list[dict] = []
        self.submitted: list[dict] = []
        self.nonce = 0
        self.fail_submit = fail_submit

    def compose_call(self, *, call_module, call_function, call_params):
        record = {
            "call_module": call_module,
            "call_function": call_function,
            "call_params": call_params,
        }
        self.composed.append(record)
        return record

    def get_account_nonce(self, address):
        return self.nonce

    def create_signed_extrinsic(self, *, call, keypair, nonce, era=None):
        return {
            "call": call,
            "keypair": keypair.ss58_address,
            "nonce": nonce,
            "era": era,
        }

    def submit_extrinsic(self, extrinsic, wait_for_inclusion=False):
        if self.fail_submit:
            raise RuntimeError("temporary submit failure")
        self.submitted.append(extrinsic)
        self.nonce += 1
        return _FakeReceipt(f"0xhash{len(self.submitted)}")


class _Clock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _make_service(tmp_path, clock, *, fail_submit=False, **cfg_overrides):
    config = FaucetConfig(
        amount_plancks=42,
        cooldown_seconds=12 * 3600,
        global_limit=3,
        global_window_seconds=3600,
        state_path=str(tmp_path / "faucet_state.json"),
        **cfg_overrides,
    )
    substrate = _FakeSubstrate(fail_submit=fail_submit)
    signer = _FakeKeypair("5FaucetAcct")
    limiter = FaucetRateLimiter(
        cooldown_seconds=config.cooldown_seconds,
        global_limit=config.global_limit,
        global_window_seconds=config.global_window_seconds,
        state_path=config.state_path,
        clock=clock,
    )
    service = FaucetService(
        config, substrate=substrate, signer=signer, limiter=limiter, clock=clock
    )
    return service, substrate


# --- ss58 validation --------------------------------------------------------


@pytest.mark.parametrize("addr", [ALICE, BOB])
def test_validate_accepts_wellformed_addresses(addr):
    assert validate_ss58_address(addr) is True


@pytest.mark.parametrize(
    "addr",
    [
        "",
        "notanaddress",
        ALICE[:-1] + "Z",  # corrupted checksum
        "5Grwva0OIl",       # invalid base58 chars + too short
        ALICE + "extra",    # too long
    ],
)
def test_validate_rejects_bad_addresses(addr):
    assert validate_ss58_address(addr) is False


def test_ss58_account_id_is_prefix_independent():
    account_id = ss58_account_id(ALICE)
    assert isinstance(account_id, bytes) and len(account_id) == 32
    # Re-encode the same public key under other network prefixes.
    for prefix in (0, 2):
        reencoded = _ss58_encode(account_id, prefix)
        assert reencoded != ALICE
        assert ss58_account_id(reencoded) == account_id


# --- rate limiter -----------------------------------------------------------


def test_per_address_cooldown_enforced(tmp_path):
    clock = _Clock()
    limiter = FaucetRateLimiter(
        cooldown_seconds=12 * 3600,
        global_limit=1000,
        global_window_seconds=3600,
        state_path=str(tmp_path / "s.json"),
        clock=clock,
    )
    assert limiter.acquire(ALICE).allowed is True
    # Second attempt within the cooldown is refused with an address scope.
    denied = limiter.acquire(ALICE)
    assert denied.allowed is False
    assert denied.scope == "address"
    assert denied.retry_after == pytest.approx(12 * 3600, abs=1)
    # A different address is unaffected.
    assert limiter.acquire(BOB).allowed is True
    # After the cooldown elapses, the address is permitted again.
    clock.advance(12 * 3600 + 1)
    assert limiter.acquire(ALICE).allowed is True


def test_global_cap_enforced(tmp_path):
    clock = _Clock()
    limiter = FaucetRateLimiter(
        cooldown_seconds=0,  # isolate the global cap from the per-address cooldown
        global_limit=3,
        global_window_seconds=3600,
        state_path=str(tmp_path / "s.json"),
        clock=clock,
    )
    for i in range(3):
        assert limiter.acquire(f"addr-{i}").allowed is True
    denied = limiter.acquire("addr-overflow")
    assert denied.allowed is False
    assert denied.scope == "global"
    # Sliding window frees up after it elapses.
    clock.advance(3601)
    assert limiter.acquire("addr-later").allowed is True


def test_rollback_restores_slot(tmp_path):
    clock = _Clock()
    limiter = FaucetRateLimiter(
        cooldown_seconds=12 * 3600,
        global_limit=2,
        global_window_seconds=3600,
        state_path=str(tmp_path / "s.json"),
        clock=clock,
    )
    reserved_at = clock.now
    assert limiter.acquire(ALICE, reserved_at).allowed is True
    limiter.rollback(ALICE, reserved_at)
    # After rollback the address (and the global slot) are free again.
    assert limiter.acquire(ALICE).allowed is True


def test_state_persists_across_restart(tmp_path):
    clock = _Clock()
    state = str(tmp_path / "s.json")
    first = FaucetRateLimiter(
        cooldown_seconds=12 * 3600,
        global_limit=1000,
        global_window_seconds=3600,
        state_path=state,
        clock=clock,
    )
    assert first.acquire(ALICE).allowed is True
    # A fresh limiter loading the same file still sees the cooldown.
    second = FaucetRateLimiter(
        cooldown_seconds=12 * 3600,
        global_limit=1000,
        global_window_seconds=3600,
        state_path=state,
        clock=clock,
    )
    assert second.acquire(ALICE).allowed is False


# --- dispense (end to end against the fake chain) ---------------------------


def test_dispense_transfers_and_records(tmp_path):
    clock = _Clock()
    service, substrate = _make_service(tmp_path, clock)
    result = service.dispense(ALICE)
    assert result["ok"] is True
    assert result["tx_hash"] == "0xhash1"
    assert result["amount"] == 42
    # A Balances transfer to the requested dest for the configured amount.
    assert len(substrate.composed) == 1
    call = substrate.composed[0]
    assert call["call_module"] == "Balances"
    assert call["call_function"] == "transfer_keep_alive"
    assert call["call_params"] == {"dest": ALICE, "value": 42}
    assert len(substrate.submitted) == 1


def test_dispense_second_request_rate_limited_without_chain_call(tmp_path):
    clock = _Clock()
    service, substrate = _make_service(tmp_path, clock)
    service.dispense(ALICE)
    with pytest.raises(FaucetError) as excinfo:
        service.dispense(ALICE)
    assert excinfo.value.code == "rate_limited"
    # No second transfer was attempted.
    assert len(substrate.submitted) == 1
    # After the cooldown, a new drip goes through.
    clock.advance(12 * 3600 + 1)
    assert service.dispense(ALICE)["ok"] is True
    assert len(substrate.submitted) == 2


def test_dispense_cooldown_not_bypassed_by_prefix_reencoding(tmp_path):
    clock = _Clock()
    service, substrate = _make_service(tmp_path, clock)
    service.dispense(ALICE)
    # The same account re-encoded under another prefix shares the cooldown.
    reencoded = _ss58_encode(ss58_account_id(ALICE), 0)
    with pytest.raises(FaucetError) as excinfo:
        service.dispense(reencoded)
    assert excinfo.value.code == "rate_limited"
    assert len(substrate.submitted) == 1


def test_stale_address_entries_are_pruned(tmp_path):
    clock = _Clock()
    limiter = FaucetRateLimiter(
        cooldown_seconds=100,
        global_limit=1000,
        global_window_seconds=3600,
        state_path=str(tmp_path / "s.json"),
        clock=clock,
    )
    assert limiter.acquire("addr-a").allowed is True
    clock.advance(101)
    # An unrelated acquisition prunes the expired entry.
    assert limiter.acquire("addr-b").allowed is True
    assert limiter.snapshot()["tracked_addresses"] == 1


def test_dispense_rejects_invalid_address_without_chain_call(tmp_path):
    clock = _Clock()
    service, substrate = _make_service(tmp_path, clock)
    with pytest.raises(FaucetError) as excinfo:
        service.dispense("not-an-address")
    assert excinfo.value.code == "invalid_address"
    assert substrate.composed == []
    assert substrate.submitted == []


def test_dispense_rolls_back_on_transfer_failure(tmp_path):
    clock = _Clock()
    service, substrate = _make_service(tmp_path, clock, fail_submit=True)
    with pytest.raises(RuntimeError):
        service.dispense(ALICE)
    # The failed transfer released the reservation, so a retry is permitted
    # (it will also fail while the fake keeps failing, but is NOT rate-limited).
    with pytest.raises(RuntimeError):
        service.dispense(ALICE)


def test_failed_dispense_uses_request_local_nonce(tmp_path):
    clock = _Clock()
    service, substrate = _make_service(tmp_path, clock, fail_submit=True)
    with pytest.raises(RuntimeError):
        service.dispense(ALICE)
    # Another address can succeed after the failure is flipped; Alice's
    # rollback was decided from her own attempted nonce, not a shared field.
    substrate.fail_submit = False
    assert service.dispense(BOB)["ok"] is True
    assert service.dispense(ALICE)["ok"] is True


def test_http_get_drip_returns_405_and_post_scrubs_502_errors(tmp_path):
    from http.server import ThreadingHTTPServer
    import json
    import threading
    import urllib.error
    import urllib.request

    from scripts.faucet import REQUEST_TIMEOUT_SECONDS, _make_handler

    clock = _Clock()
    service, substrate = _make_service(tmp_path, clock)
    handler = _make_handler(service)
    assert handler.timeout == REQUEST_TIMEOUT_SECONDS
    assert hasattr(service, "_conn_lock")

    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        # GET /healthz remains 200 OK
        with urllib.request.urlopen(f"{base}/healthz", timeout=5) as resp:
            assert resp.status == 200
            assert json.loads(resp.read()) == {"status": "ok"}

        # GET /drip must be rejected with 405 Method Not Allowed (POST-only)
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(f"{base}/drip?address={ALICE}", timeout=5)
        assert excinfo.value.code == 405
        assert excinfo.value.headers.get("Allow") == "POST"
        assert substrate.submitted == []

        # POST /drip succeeds
        req = urllib.request.Request(
            f"{base}/drip",
            data=json.dumps({"address": ALICE}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            assert json.loads(resp.read())["ok"] is True

        # Upstream transfer failure returns 502 without leaking raw exception text
        substrate.fail_submit = True
        req_fail = urllib.request.Request(
            f"{base}/drip",
            data=json.dumps({"address": BOB}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req_fail, timeout=5)
        assert err.value.code == 502
        payload = json.loads(err.value.read().decode("utf-8"))
        assert payload["error"] == "transfer_failed"
        assert "temporary submit failure" not in payload["message"]
    finally:
        server.shutdown()
        server.server_close()


def test_faucet_startup_guards_reject_production_and_fail_closed_on_import_error(
    monkeypatch,
):
    import builtins
    from scripts.faucet import validate_faucet_startup

    cfg = FaucetConfig(signer_uri="private-test-signer")
    with pytest.raises(RuntimeError, match="FLCHAIN_DEPLOYMENT_MODE=production"):
        validate_faucet_startup(cfg, env={"FLCHAIN_DEPLOYMENT_MODE": "production"})

    with pytest.raises(RuntimeError, match="unsupported FLCHAIN_DEPLOYMENT_MODE"):
        validate_faucet_startup(cfg, env={"FLCHAIN_DEPLOYMENT_MODE": "staging"})

    # Fail closed if flchain_fl.chain_client cannot be imported.
    real_import = builtins.__import__

    def blocked_import(name, *args, **kwargs):
        if name == "flchain_fl.chain_client":
            raise ImportError("simulated missing dependency")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked_import)
    with pytest.raises(RuntimeError, match="cannot validate FAUCET_SIGNER_URI"):
        validate_faucet_startup(cfg, env={"FLCHAIN_DEPLOYMENT_MODE": "devnet"})
