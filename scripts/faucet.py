#!/usr/bin/env python3
"""FLChain testnet faucet — a rate-limited token dispenser.

A small HTTP endpoint that sends a fixed, signed balance transfer from a funded
faucet account to a requested ss58 address. Two independent limits protect the
faucet balance from draining:

  * a persisted **per-address cooldown** (default: one drip / 12 h), and
  * a **global sliding-window cap** (default: 200 drips / hour across all
    addresses).

Design notes
------------
* **Import-light.** This module imports no torch and no ``substrateinterface``
  at module load — the substrate import is deferred into the connection path
  (mirroring ``flchain_fl.chain_client.SubstrateRPCClient``) so the module,
  its unit tests, and CI can import it without those heavy/optional deps.
* **ss58 validation is self-contained.** :func:`validate_ss58_address` does a
  pure-Python base58 decode + blake2b checksum check (stdlib only), so requests
  are validated even where ``substrateinterface`` is absent.
* **Injectable seams.** :class:`FaucetService` accepts an injected substrate +
  signer (and clock), so tests drive the full dispense path against a fake
  chain with a fake clock — no network, no real keys.

Signing/submission reuses the exact primitives of ``SubstrateRPCClient``:
``compose_call`` → ``get_account_nonce`` → ``create_signed_extrinsic`` →
``submit_extrinsic``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

#: Maximum accepted HTTP request body (the faucet only takes a small JSON
#: document, so anything larger is rejected rather than buffered).
MAX_BODY_BYTES = 1024

# --- ss58 validation (pure Python, stdlib only) -----------------------------

_SS58_PREFIX = b"SS58PRE"
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {c: i for i, c in enumerate(_BASE58_ALPHABET)}


def _b58decode(value: str) -> bytes:
    """Decode a base58 string to bytes (Bitcoin/Substrate alphabet).

    Raises ``ValueError`` on any non-alphabet character or empty input.
    """
    if not value:
        raise ValueError("empty base58 string")
    num = 0
    for char in value:
        digit = _BASE58_INDEX.get(char)
        if digit is None:
            raise ValueError(f"invalid base58 character: {char!r}")
        num = num * 58 + digit
    # Convert the integer to big-endian bytes.
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    # Restore leading zero bytes (encoded as leading '1's).
    n_pad = len(value) - len(value.lstrip("1"))
    return b"\x00" * n_pad + body


def ss58_account_id(address: str) -> bytes | None:
    """Return the 32-byte account id of a well-formed ss58 address, else ``None``.

    Validates a standard 32-byte account id with a 1- or 2-byte network prefix
    and the 2-byte blake2b checksum defined by the SS58 format. This covers all
    standard Substrate/Polkadot account addresses (dev prefix 42, Polkadot 0,
    Kusama 2, ...). Not a network-prefix allow-list: any valid checksum passes.
    The returned account id is prefix-independent, so rate limiting keyed on it
    cannot be bypassed by re-encoding the same key under another prefix.
    """
    if not isinstance(address, str) or not address:
        return None
    try:
        raw = _b58decode(address)
    except ValueError:
        return None
    if len(raw) < 3:
        return None
    first = raw[0]
    if first < 64:
        prefix_len = 1
    elif first < 128:
        prefix_len = 2
    else:
        return None
    # Standard account id: 32-byte public key + 2-byte checksum.
    if len(raw) != prefix_len + 32 + 2:
        return None
    body, checksum = raw[:-2], raw[-2:]
    expected = hashlib.blake2b(_SS58_PREFIX + body, digest_size=64).digest()[:2]
    if expected != checksum:
        return None
    return body[prefix_len:]


def validate_ss58_address(address: str) -> bool:
    """Return ``True`` iff *address* is a well-formed ss58 account address."""
    return ss58_account_id(address) is not None


# --- rate limiting ----------------------------------------------------------


@dataclass(slots=True)
class RateLimitDecision:
    """Outcome of a rate-limit acquisition."""

    allowed: bool
    scope: str = ""            # "" | "address" | "global"
    retry_after: float = 0.0   # seconds until the request would be permitted


class FaucetRateLimiter:
    """Persisted per-address cooldown + global sliding-window cap.

    Thread-safe. State is a small JSON document (per-address last-drip unixtime
    map + a list of recent global drip times); it is flushed after every
    mutation so a restart preserves cooldowns. Acquisition is atomic: a
    successful :meth:`acquire` reserves the slot; roll it back with
    :meth:`rollback` if the downstream transfer fails.
    """

    def __init__(
        self,
        *,
        cooldown_seconds: float = 12 * 3600,
        global_limit: int = 200,
        global_window_seconds: float = 3600,
        state_path: str | os.PathLike[str] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._cooldown = float(cooldown_seconds)
        self._global_limit = int(global_limit)
        self._global_window = float(global_window_seconds)
        self._state_path = Path(state_path) if state_path is not None else None
        self._clock = clock
        self._lock = threading.Lock()
        self._per_address: dict[str, float] = {}
        self._global_events: list[float] = []
        self._load()

    # -- persistence --
    def _load(self) -> None:
        if self._state_path is None or not self._state_path.exists():
            return
        try:
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        raw_addr = data.get("per_address", {})
        if isinstance(raw_addr, dict):
            self._per_address = {
                str(k): float(v) for k, v in raw_addr.items()
            }
        raw_global = data.get("global_events", [])
        if isinstance(raw_global, list):
            self._global_events = [float(v) for v in raw_global]

    def _save(self) -> None:
        if self._state_path is None:
            return
        payload = {
            "per_address": self._per_address,
            "global_events": self._global_events,
        }
        tmp = self._state_path.with_suffix(self._state_path.suffix + ".tmp")
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(payload), encoding="utf-8")
            tmp.replace(self._state_path)
        except OSError as exc:
            # Persistence is best-effort, but a silent failure would let
            # cooldowns reset on restart — make it visible.
            print(
                f"faucet: failed to persist rate-limit state: {exc}",
                file=sys.stderr,
            )

    # -- window maintenance (call under lock) --
    def _prune_global(self, now: float) -> None:
        cutoff = now - self._global_window
        self._global_events = [t for t in self._global_events if t > cutoff]

    def _prune_addresses(self, now: float) -> None:
        cutoff = now - self._cooldown
        expired = [k for k, t in self._per_address.items() if t <= cutoff]
        for key in expired:
            del self._per_address[key]

    def acquire(self, address: str, now: float | None = None) -> RateLimitDecision:
        """Atomically check both limits and, if allowed, reserve a slot."""
        if now is None:
            now = self._clock()
        with self._lock:
            last = self._per_address.get(address)
            if last is not None and now - last < self._cooldown:
                return RateLimitDecision(
                    allowed=False,
                    scope="address",
                    retry_after=max(0.0, self._cooldown - (now - last)),
                )
            self._prune_addresses(now)
            self._prune_global(now)
            if len(self._global_events) >= self._global_limit:
                oldest = min(self._global_events)
                return RateLimitDecision(
                    allowed=False,
                    scope="global",
                    retry_after=max(0.0, self._global_window - (now - oldest)),
                )
            # Reserve.
            self._per_address[address] = now
            self._global_events.append(now)
            self._save()
            return RateLimitDecision(allowed=True)

    def rollback(self, address: str, reserved_at: float) -> None:
        """Undo a reservation made by :meth:`acquire` (transfer failed)."""
        with self._lock:
            if self._per_address.get(address) == reserved_at:
                del self._per_address[address]
            try:
                self._global_events.remove(reserved_at)
            except ValueError:
                pass
            self._save()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._prune_global(self._clock())
            return {
                "tracked_addresses": len(self._per_address),
                "global_events_in_window": len(self._global_events),
                "global_limit": self._global_limit,
            }


# --- faucet service ---------------------------------------------------------


@dataclass(slots=True)
class FaucetConfig:
    """Faucet configuration (env-overridable via :meth:`from_env`)."""

    rpc_url: str = "ws://127.0.0.1:9944"
    signer_uri: str = ""
    amount_plancks: int = 1_000_000_000_000  # 1 unit at 12 decimals
    transfer_call: str = "transfer_keep_alive"
    cooldown_seconds: float = 12 * 3600
    global_limit: int = 200
    global_window_seconds: float = 3600
    state_path: str = "faucet_state.json"
    bind_host: str = "127.0.0.1"
    port: int = 9109
    ws_options: dict[str, Any] = field(default_factory=lambda: {"max_size": 2**24})

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "FaucetConfig":
        env = env if env is not None else dict(os.environ)
        return cls(
            rpc_url=env.get("CHAIN_RPC_URL", cls.rpc_url),
            signer_uri=env.get("FAUCET_SIGNER_URI", env.get("CHAIN_SIGNER_URI", "")),
            amount_plancks=int(env.get("FAUCET_AMOUNT_PLANCKS", cls.amount_plancks)),
            transfer_call=env.get("FAUCET_TRANSFER_CALL", cls.transfer_call),
            cooldown_seconds=float(env.get("FAUCET_COOLDOWN_SECONDS", cls.cooldown_seconds)),
            global_limit=int(env.get("FAUCET_GLOBAL_LIMIT", cls.global_limit)),
            global_window_seconds=float(
                env.get("FAUCET_GLOBAL_WINDOW_SECONDS", cls.global_window_seconds)
            ),
            state_path=env.get("FAUCET_STATE_PATH", cls.state_path),
            bind_host=env.get("FAUCET_BIND_HOST", cls.bind_host),
            port=int(env.get("FAUCET_PORT", cls.port)),
        )


class FaucetError(Exception):
    """Raised for a caller-visible faucet failure (validation / rate limit)."""

    def __init__(self, code: str, message: str, *, retry_after: float = 0.0) -> None:
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


class FaucetService:
    """Validates, rate-limits, and dispenses testnet tokens.

    ``substrate`` and ``signer`` may be injected for tests; otherwise they are
    lazily constructed from *config* on first dispense (deferring the
    ``substrateinterface`` import).
    """

    def __init__(
        self,
        config: FaucetConfig,
        *,
        substrate: Any | None = None,
        signer: Any | None = None,
        limiter: FaucetRateLimiter | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._config = config
        self._clock = clock
        self._substrate = substrate
        self._signer = signer
        self._nonce_lock = threading.Lock()
        self._conn_lock = threading.Lock()
        self._limiter = limiter or FaucetRateLimiter(
            cooldown_seconds=config.cooldown_seconds,
            global_limit=config.global_limit,
            global_window_seconds=config.global_window_seconds,
            state_path=config.state_path,
            clock=clock,
        )

    # -- connection (deferred substrate import) --
    def _ensure_connected(self) -> None:
        if self._substrate is not None and self._signer is not None:
            return
        with self._conn_lock:
            if self._substrate is not None and self._signer is not None:
                return
            try:
                from flchain_fl._substrate import (  # type: ignore[import-untyped]
                    Keypair,
                    SubstrateInterface,
                )
            except ImportError as exc:  # pragma: no cover - exercised only w/o dep
                raise ImportError(
                    "The 'substrate' extra is required to run the faucet. "
                    "Install it with: pip install './fl[substrate]'"
                ) from exc
            if self._signer is None:
                if not self._config.signer_uri:
                    raise RuntimeError(
                        "faucet signer URI is required (set FAUCET_SIGNER_URI)"
                    )
                self._signer = Keypair.create_from_uri(self._config.signer_uri)
            if self._substrate is None:
                try:
                    self._substrate = SubstrateInterface(
                        url=self._config.rpc_url, ws_options=self._config.ws_options
                    )
                except TypeError:
                    self._substrate = SubstrateInterface(url=self._config.rpc_url)

    def _transfer(self, dest: str, attempted: dict[str, int | None] | None = None) -> str:
        """Compose, sign, and submit a Balances transfer; return the tx hash.

        ``attempted["nonce"]`` is filled with this request's signer nonce
        *before* submit so a failed transfer can still be correlated without
        a shared ``_last_submit_nonce`` (Codex P2).
        """
        self._ensure_connected()
        call = self._substrate.compose_call(
            call_module="Balances",
            call_function=self._config.transfer_call,
            call_params={"dest": dest, "value": self._config.amount_plancks},
        )
        # The lock must span submission: the on-chain nonce only advances once
        # a prior extrinsic is included, so a concurrent request that read the
        # same nonce would produce a colliding (rejected) extrinsic.
        with self._nonce_lock:
            addr = self._signer.ss58_address
            nonce = int(self._substrate.get_account_nonce(addr))
            if attempted is not None:
                attempted["nonce"] = nonce
            try:
                extrinsic = self._substrate.create_signed_extrinsic(
                    call=call, keypair=self._signer, nonce=nonce
                )
                receipt = self._substrate.submit_extrinsic(
                    extrinsic, wait_for_inclusion=True
                )
            except Exception:
                # Decide inclusion before releasing the lock so a concurrent
                # dispense cannot move the signer nonce and make this request
                # attribute that advancement to itself (Codex P2).
                if attempted is not None:
                    attempted["advanced"] = self._nonce_advanced(nonce)
                raise
        return str(getattr(receipt, "extrinsic_hash", receipt))

    def _nonce_advanced(self, attempted_nonce: int | None) -> bool:
        """True if the signer's nonce moved past *this request's* attempted nonce.

        Used to disambiguate a failed dispense: if the nonce advanced past the
        nonce this request submitted, the extrinsic was accepted into the pool
        or a block and a retry would double-send, so the reservation MUST stay.
        When the outcome cannot be confirmed (RPC error) it is treated as
        advanced — the safe side against double-sending. A request that never
        reserved a nonce (``None``) has not submitted and may roll back.
        """
        if attempted_nonce is None:
            return False
        if self._substrate is None or self._signer is None:
            return False
        try:
            current = int(self._substrate.get_account_nonce(self._signer.ss58_address))
        except Exception:
            return True
        return current > int(attempted_nonce)

    def dispense(self, address: str) -> dict[str, Any]:
        """Validate, rate-limit, and transfer to *address*.

        Returns a JSON-serialisable result dict. Raises :class:`FaucetError`
        for an invalid address or a rate-limit rejection (never touching the
        chain in those cases).
        """
        account_id = ss58_account_id(address)
        if account_id is None:
            raise FaucetError("invalid_address", f"not a valid ss58 address: {address!r}")
        # Rate-limit on the decoded public key, not the address string — the
        # same account re-encoded under another ss58 network prefix must share
        # one cooldown slot.
        limiter_key = account_id.hex()
        now = self._clock()
        decision = self._limiter.acquire(limiter_key, now)
        if not decision.allowed:
            raise FaucetError(
                "rate_limited",
                f"rate limited ({decision.scope}); retry after "
                f"{decision.retry_after:.0f}s",
                retry_after=decision.retry_after,
            )
        attempted: dict[str, int | bool | None] = {"nonce": None, "advanced": None}
        try:
            tx_hash = self._transfer(address, attempted)
        except Exception:
            # A failure after the extrinsic was composed may still mean the
            # transfer landed (submit-RPC timeout / inclusion-wait failure).
            # Prefer the in-lock verdict (`advanced`); fall back to a
            # request-local nonce check if submit failed before that ran.
            advanced = attempted.get("advanced")
            if advanced is None:
                advanced = self._nonce_advanced(
                    attempted["nonce"] if isinstance(attempted["nonce"], int) else None
                )
            if not advanced:
                self._limiter.rollback(limiter_key, now)
            raise
        return {
            "ok": True,
            "address": address,
            "amount": self._config.amount_plancks,
            "tx_hash": tx_hash,
        }


# --- HTTP surface -----------------------------------------------------------

#: Socket timeout applied to each incoming HTTP request connection so a
#: slowloris client cannot pin worker threads indefinitely.
REQUEST_TIMEOUT_SECONDS = 10.0


def _make_handler(service: FaucetService) -> type[BaseHTTPRequestHandler]:
    class FaucetHandler(BaseHTTPRequestHandler):
        server_version = "flchain-faucet/1"
        timeout = REQUEST_TIMEOUT_SECONDS

        def _send(
            self,
            status: HTTPStatus,
            payload: dict[str, Any],
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for header, value in (extra_headers or {}).items():
                self.send_header(header, value)
            self.end_headers()
            self.wfile.write(body)

        def _address_from_request(self) -> str | None:
            raw_length = self.headers.get("Content-Length")
            if raw_length:
                try:
                    length = int(raw_length)
                except ValueError:
                    # Malformed Content-Length — reject as a bad request.
                    return None
                if length < 0 or length > MAX_BODY_BYTES:
                    # Over the body cap (or nonsensical): reject, don't buffer.
                    return None
                if length:
                    try:
                        raw_body = self.rfile.read(length)
                        data = json.loads(raw_body.decode("utf-8"))
                        if isinstance(data, dict) and isinstance(data.get("address"), str):
                            return data["address"]
                    except (ValueError, UnicodeDecodeError, TimeoutError, OSError):
                        return None
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if "address" in qs and qs["address"]:
                return qs["address"][0]
            return None

        def _handle_post(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path in ("/healthz", "/readyz"):
                self._send(HTTPStatus.OK, {"status": "ok"})
                return
            if parsed.path not in ("/", "/drip", "/request"):
                self._send(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
                return
            address = self._address_from_request()
            if address is None:
                self._send(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "missing_address"},
                )
                return
            try:
                result = service.dispense(address)
            except FaucetError as exc:
                status = (
                    HTTPStatus.TOO_MANY_REQUESTS
                    if exc.code == "rate_limited"
                    else HTTPStatus.BAD_REQUEST
                )
                self._send(
                    status,
                    {
                        "ok": False,
                        "error": exc.code,
                        "message": str(exc),
                        "retry_after": exc.retry_after,
                    },
                )
                return
            except Exception as exc:  # pragma: no cover - transport failures
                print(
                    f"faucet: upstream transfer failed ({type(exc).__name__})",
                    file=sys.stderr,
                )
                self._send(
                    HTTPStatus.BAD_GATEWAY,
                    {
                        "ok": False,
                        "error": "transfer_failed",
                        "message": "upstream chain transfer failed",
                    },
                )
                return
            self._send(HTTPStatus.OK, result)

        def do_GET(self) -> None:  # noqa: N802 - stdlib naming
            parsed = urlparse(self.path)
            if parsed.path in ("/healthz", "/readyz"):
                self._send(HTTPStatus.OK, {"status": "ok"})
                return
            if parsed.path in ("/", "/drip", "/request"):
                self._send(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    {
                        "ok": False,
                        "error": "method_not_allowed",
                        "message": "use POST /drip with JSON body",
                    },
                    extra_headers={"Allow": "POST"},
                )
                return
            self._send(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802 - stdlib naming
            self._handle_post()

        def log_message(self, *_args: Any) -> None:  # silence default logging
            pass

    return FaucetHandler


def _ensure_fl_on_sys_path() -> None:
    fl_dir = str(Path(__file__).resolve().parents[1] / "fl")
    if fl_dir not in sys.path:
        sys.path.insert(0, fl_dir)


def validate_faucet_startup(
    config: FaucetConfig, env: dict[str, str] | None = None
) -> None:
    """Enforce non-production deployment posture and signer validation fail-closed."""
    resolved_env = dict(os.environ) if env is None else dict(env)
    raw_mode = resolved_env.get("FLCHAIN_DEPLOYMENT_MODE", "").strip().lower()
    if raw_mode == "production":
        raise RuntimeError(
            "testnet faucet must not run with FLCHAIN_DEPLOYMENT_MODE=production"
        )
    if raw_mode and raw_mode not in {"local", "devnet"}:
        raise RuntimeError(
            f"unsupported FLCHAIN_DEPLOYMENT_MODE for testnet faucet: {raw_mode!r}"
        )
    if config.signer_uri:
        _ensure_fl_on_sys_path()
        try:
            from flchain_fl.chain_client import _validate_signer_uri
        except ImportError as exc:
            raise RuntimeError(
                "cannot validate FAUCET_SIGNER_URI: flchain_fl.chain_client is unavailable"
            ) from exc
        _validate_signer_uri("FAUCET_SIGNER_URI", config.signer_uri)


def serve_forever(service: FaucetService, host: str, port: int) -> None:  # pragma: no cover
    handler = _make_handler(service)
    httpd = ThreadingHTTPServer((host, port), handler)
    print(f"flchain faucet listening on http://{host}:{port} (POST /drip)", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - CLI glue
    parser = argparse.ArgumentParser(description="FLChain testnet faucet")
    parser.add_argument("--host", default=None, help="bind host")
    parser.add_argument("--port", type=int, default=None, help="bind port")
    parser.add_argument("--serve", action="store_true", help="run the HTTP faucet")
    parser.add_argument(
        "--drip", metavar="SS58", default=None, help="one-shot: dispense to an address and exit"
    )
    args = parser.parse_args(argv)

    config = FaucetConfig.from_env()
    if args.host:
        config.bind_host = args.host
    if args.port:
        config.port = args.port

    validate_faucet_startup(config)

    service = FaucetService(config)
    if args.drip:
        try:
            print(json.dumps(service.dispense(args.drip)))
        except FaucetError as exc:
            print(json.dumps({"ok": False, "error": exc.code, "message": str(exc)}))
            return 1
        return 0
    serve_forever(service, config.bind_host, config.port)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
