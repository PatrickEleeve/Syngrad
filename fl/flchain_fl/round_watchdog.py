"""A hard wall-clock deadline for a single FL worker epoch round.

This is the *belt-and-suspenders* backstop that sits underneath the socket-layer
resilience in :mod:`flchain_fl.chain_client`. The primary defence is that
``SubstrateRPCClient`` now gives its websocket a finite recv timeout and rebuilds
the connection on a stale error, so a wedged chain RPC *raises* and
``_retry_rpc`` recovers in-process. The watchdog covers the residual case where
some blocking call the client does not own — or a socket blocked in a C-level
``recv()`` that even the timeout somehow does not interrupt — parks the round
anyway.

Every other deadline in the round path (``_wait_for_block_inclusion``, the
``AggregatorClient`` gRPC timeouts, ``wait_for_round_sketch``) is a *polling*
deadline: it only fires if the underlying blocking call returns or raises.
None of them can interrupt a call already blocked inside a socket ``recv()``,
and a background timer that raises into the main thread cannot unblock a
C-level ``recv()`` either. The one mechanism that reliably survives a wedged
socket is to terminate the process: the worker container runs
``restart: unless-stopped``, so exit yields a fresh process with a fresh
websocket, and the chain-derived epoch makes it resume at the current epoch
with no double-submission.

The module deliberately depends only on the standard library so it can be unit
tested (and reasoned about) without importing the heavyweight worker stack
(torch, grpc, ...).
"""

from __future__ import annotations

import json
import os
import threading
from typing import Callable

__all__ = ["RoundWatchdog", "force_exit_for_restart"]


def force_exit_for_restart(epoch: int, timeout_seconds: float) -> None:
    """Default watchdog action: log a structured line and terminate the process.

    ``os._exit`` bypasses ``atexit``/``finally`` handlers (which could
    themselves be blocked on the same wedged socket) and terminates
    immediately. Exit code 75 is ``EX_TEMPFAIL`` — "temporary failure, retry" —
    which reads correctly for an orchestrator restart.
    """
    print(
        json.dumps(
            {
                "event": "round_watchdog_timeout",
                "epoch": epoch,
                "timeout_seconds": timeout_seconds,
                "action": "force_exit_for_restart",
            }
        ),
        flush=True,
    )
    os._exit(75)


class RoundWatchdog:
    """Force an action if a single epoch round exceeds ``timeout_seconds``.

    Usage mirrors a guard around the round body::

        watchdog = RoundWatchdog(180)
        while running:
            watchdog.arm(epoch=epoch)   # start the deadline
            ... run the round (chain RPCs, aggregation) ...
            watchdog.disarm()           # round finished (or is parking/idle)

    ``arm`` is idempotent-safe: it cancels any previous timer first, so re-arming
    for a new round never leaves two timers running. A ``timeout_seconds`` of
    ``0`` (or negative) disables the watchdog entirely — used for the in-memory
    backend and local tests, where a hang is a test bug, not a wedged socket.

    ``on_timeout`` defaults to :func:`force_exit_for_restart`; tests inject a
    recorder so the deadline can be exercised without killing the test process.
    It is invoked from a background :class:`threading.Timer` thread.
    """

    def __init__(
        self,
        timeout_seconds: float,
        on_timeout: Callable[[int, float], None] | None = None,
    ) -> None:
        self._timeout = float(timeout_seconds)
        self._on_timeout = on_timeout or force_exit_for_restart
        self._timer: threading.Timer | None = None
        # Monotonic token bumped on every arm/disarm. ``threading.Timer.cancel``
        # cannot stop a timer whose callback has already passed the internal
        # "not finished" gate (``cancel`` only sets an event); such a timer
        # would still run ``_fire`` even though the round completed and
        # ``disarm`` was called — force-killing a HEALTHY worker at the exact
        # deadline boundary. ``_fire`` re-checks this token under the lock and
        # no-ops if it was superseded, closing that race.
        self._generation = 0
        self._lock = threading.Lock()

    @property
    def timeout_seconds(self) -> float:
        return self._timeout

    def _fire(self, epoch: int, generation: int) -> None:
        with self._lock:
            # Lost the race against disarm()/arm(): a newer generation (or a
            # cancel that could not stop this already-triggered timer)
            # superseded us. Do nothing rather than exit a healthy worker.
            if generation != self._generation or self._timer is None:
                return
            self._timer = None
            # Invoked under the lock so a concurrent disarm() cannot interleave
            # between the check and the action; the default action (os._exit)
            # does not return, and injected test actions are trivial.
            self._on_timeout(epoch, self._timeout)

    def arm(self, epoch: int) -> None:
        """Start (or restart) the deadline for ``epoch``. No-op if disabled."""
        if self._timeout <= 0:
            return
        with self._lock:
            self._cancel_locked()
            generation = self._generation
            timer = threading.Timer(
                self._timeout, self._fire, args=(epoch, generation)
            )
            timer.daemon = True
            self._timer = timer
            timer.start()

    def disarm(self) -> None:
        """Cancel the deadline. Safe to call when not armed."""
        with self._lock:
            self._cancel_locked()

    def _cancel_locked(self) -> None:
        # Bump the generation first so any timer already past its internal
        # cancel gate sees a stale token in ``_fire`` and becomes a no-op.
        self._generation += 1
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
