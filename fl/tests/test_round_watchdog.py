"""RoundWatchdog: the hard per-round deadline that bounds a wedged epoch round.

These tests simulate a chain RPC that blocks forever (the observed silent
freeze: a half-open websocket whose ``recv()`` never returns) and assert the
round is bounded — the watchdog fires within its timeout even while a blocking
call is outstanding. They import only the standard-library-only
``round_watchdog`` module, so they run without the heavyweight worker stack.
"""

from __future__ import annotations

import threading
import time

from flchain_fl.round_watchdog import RoundWatchdog, force_exit_for_restart


def test_watchdog_bounds_a_round_blocked_on_a_wedged_rpc():
    fired = threading.Event()
    captured: dict[str, float] = {}

    def on_timeout(epoch: int, timeout_seconds: float) -> None:
        captured["epoch"] = epoch
        captured["timeout"] = timeout_seconds
        fired.set()

    # A chain RPC that never returns: nothing else in the round can unblock it.
    wedged_rpc_returned = threading.Event()

    watchdog = RoundWatchdog(0.1, on_timeout=on_timeout)
    watchdog.arm(epoch=7)
    try:
        # Stand in for the round body blocking inside the wedged RPC. Without the
        # watchdog this wait would hang forever; the deadline must bound it.
        assert not wedged_rpc_returned.wait(timeout=0.02)
        assert fired.wait(timeout=2.0), "watchdog did not bound a blocked round"
    finally:
        watchdog.disarm()

    assert captured == {"epoch": 7, "timeout": 0.1}
    assert not wedged_rpc_returned.is_set()  # the RPC never returned on its own


def test_disarm_cancels_a_completed_round_before_it_fires():
    fired = threading.Event()
    watchdog = RoundWatchdog(0.2, on_timeout=lambda *_: fired.set())

    watchdog.arm(epoch=1)
    watchdog.disarm()  # round finished quickly

    assert not fired.wait(timeout=0.5), "watchdog fired for a round that finished"


def test_rearm_cancels_the_previous_deadline():
    fires: list[int] = []
    lock = threading.Lock()

    def on_timeout(epoch: int, _timeout: float) -> None:
        with lock:
            fires.append(epoch)

    watchdog = RoundWatchdog(0.15, on_timeout=on_timeout)
    watchdog.arm(epoch=1)  # first round's deadline...
    watchdog.arm(epoch=2)  # ...superseded by the next round's before it can fire
    time.sleep(0.4)
    watchdog.disarm()

    assert fires == [2], f"expected exactly one fire for epoch 2, got {fires}"


def test_zero_timeout_disables_the_watchdog():
    fired = threading.Event()
    watchdog = RoundWatchdog(0, on_timeout=lambda *_: fired.set())

    watchdog.arm(epoch=1)
    assert watchdog._timer is None  # never scheduled a timer
    assert not fired.wait(timeout=0.3)


def test_fire_after_disarm_is_a_noop():
    # The disarm-vs-fire race: threading.Timer.cancel() cannot stop a timer
    # whose callback already passed the internal gate. Simulate that timer
    # winning the race (firing with the generation it was armed under, AFTER a
    # disarm superseded it) and assert the generation guard makes it a no-op —
    # a healthy worker that finished its round is NOT force-exited.
    fired: list[int] = []
    watchdog = RoundWatchdog(60, on_timeout=lambda epoch, _t: fired.append(epoch))

    watchdog.arm(epoch=1)
    stale_generation = watchdog._generation
    watchdog.disarm()  # round completed: supersede + cancel

    watchdog._fire(1, stale_generation)  # the raced-past-cancel timer fires

    assert fired == []


def test_fire_with_current_generation_runs_the_action():
    fired: list[int] = []
    watchdog = RoundWatchdog(60, on_timeout=lambda epoch, _t: fired.append(epoch))

    watchdog.arm(epoch=5)
    watchdog._fire(5, watchdog._generation)  # the legitimately-armed timer fires

    assert fired == [5]


def test_stale_timer_after_rearm_does_not_fire():
    # A re-arm for the next round must invalidate the previous round's timer.
    fired: list[int] = []
    watchdog = RoundWatchdog(60, on_timeout=lambda epoch, _t: fired.append(epoch))

    watchdog.arm(epoch=1)
    gen_round_1 = watchdog._generation
    watchdog.arm(epoch=2)  # next round supersedes round 1

    watchdog._fire(1, gen_round_1)  # round 1's timer races in late
    assert fired == []

    watchdog._fire(2, watchdog._generation)  # round 2's timer fires legitimately
    assert fired == [2]


def test_default_action_is_force_exit_for_restart():
    assert RoundWatchdog(5)._on_timeout is force_exit_for_restart
