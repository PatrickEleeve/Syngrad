"""Near-tied max-pool windows: replay every honest branch, accept none else.

Hosts with different SIMD kernels (AVX-512 vs AVX2) sum a convolution in a
different order, so a max-pool window whose top two inputs are within a few
float32 ulps can pick a different winner on each host. The gradient then
flows to a different position and the step moves the parameters by a
learning-rate-sized amount. The first fleet calibration hit exactly this
(round 88, step 19: gap 1.3e-8, deviation 2.35e-4 against <= 1.8e-7 for
every other step).
"""

from __future__ import annotations

import pytest

torch = pytest.importorskip("torch")

from flchain_fl.step_reexec import (  # noqa: E402
    MAX_TIE_WINDOWS,
    TieOverflowError,
    TorchStepReexecutor,
)
from flchain_fl.trainer import LocalTrainer  # noqa: E402
from flchain_fl.transcript_audit import (  # noqa: E402
    FINDING_NOT_REEXECUTABLE,
    FINDING_STEP_MISMATCH,
    guided_overflow_deviation,
    recompute_candidates,
    recompute_candidates_with_optimizer,
    tie_overflow_finding,
)


class _PoolNet(torch.nn.Module):
    """1x1 conv to two channels, then 2x2 max-pool, then a linear head.

    Channel 0 sums the two input channels (where the tests build ties);
    channel 1 takes their difference, so positions that tie in channel 0
    from different inputs are still distinct points of the computation.
    """

    def __init__(self, windows: int = 1) -> None:
        super().__init__()
        self.conv = torch.nn.Conv2d(2, 2, kernel_size=1, bias=False)
        self.pool = torch.nn.MaxPool2d(2)
        self.head = torch.nn.Linear(2 * windows, 1, bias=False)
        with torch.no_grad():
            self.conv.weight.copy_(torch.tensor([[1.0, 1.0], [1.0, -1.0]]).reshape(2, 2, 1, 1))
            self.head.weight.fill_(1.0)

    def forward(self, input, target=None):  # noqa: A002 - matches record keys
        return self.head(self.pool(self.conv(input)).flatten(1))


def _factory(windows: int = 1):
    def build():
        model = _PoolNet(windows)
        optimizer = torch.optim.SGD(model.parameters(), lr=0.1)

        def loss_fn(output, batch):
            return ((output.squeeze(1) - batch["target"]) ** 2).mean()

        return model, optimizer, loss_fn

    return build


def _tied_image(windows: int = 1):
    # Each window: position (0,0) is 0.5 + 0.25 = 0.75 and position (0,1) is
    # 0.25 + (0.5 - 2^-23) -- one float32 ulp below: a near-tie between
    # positions whose channel inputs differ, so the conv-weight gradient
    # depends on which one a host rounds into the lead.
    image = torch.zeros(2, 2, 2 * windows)
    for w in range(windows):
        image[0, 0, 2 * w], image[1, 0, 2 * w] = 0.5, 0.25
        image[0, 0, 2 * w + 1], image[1, 0, 2 * w + 1] = 0.25, 0.5 - 2.0**-23
    return image


def _step(windows: int = 1, image=None):
    model, _optimizer, _loss = _factory(windows)()
    return {
        "state_before": LocalTrainer.flatten_parameters(model),
        "optimizer_before": [],
        "batch": [{"input": _tied_image(windows) if image is None else image, "target": 0.0}],
        "hyper_params": {},
    }


def _linf(a, b):
    return max(abs(float(x) - float(y)) for x, y in zip(a, b, strict=True))


def test_a_near_tie_yields_both_honest_branches():
    replay = TorchStepReexecutor(_factory())
    candidates = replay.step_candidates(**_step())
    # The pool's own pick, then each tied position forced to win.
    assert len(candidates) == 3
    # The primary candidate is exactly what step() returns.
    assert candidates[0] == replay.step(**_step())
    # The branches differ by a learning-rate-sized amount, far above noise:
    # without enumeration an honest host that broke the tie the other way
    # would be judged against the wrong branch.
    assert _linf(candidates[1], candidates[2]) > 1e-2
    # Forcing a winner nudges forward values by at most the tie gap, so the
    # pool's own pick agrees with one forced branch to float noise.
    assert min(_linf(candidates[0], c) for c in candidates[1:]) < 1e-6


def test_the_other_hosts_honest_result_matches_a_candidate():
    replay = TorchStepReexecutor(_factory())
    candidates = replay.step_candidates(**_step())
    primary = candidates[0]
    # The host that broke the tie the other way committed the other branch.
    (other_host,) = [c for c in candidates[1:] if _linf(c, primary) > 1e-2]
    assert min(_linf(candidate, other_host) for candidate in candidates) == 0.0


def test_a_skipped_step_still_matches_no_candidate():
    step = _step()
    candidates = TorchStepReexecutor(_factory()).step_candidates(**step)
    # A worker that skipped the step claims state_after == state_before.
    assert min(_linf(c, step["state_before"]) for c in candidates) > 1e-2


def test_without_a_tie_there_is_exactly_one_candidate():
    image = _tied_image()
    image[0, 0, 0] = 0.9  # position (0,0) now wins by 0.4
    replay = TorchStepReexecutor(_factory())
    candidates = replay.step_candidates(**_step(image=image))
    assert candidates == [replay.step(**_step(image=image))]


def test_beyond_the_cap_the_step_cannot_be_decided():
    windows = MAX_TIE_WINDOWS + 1
    replay = TorchStepReexecutor(_factory(windows))
    with pytest.raises(TieOverflowError) as raised:
        replay.step_candidates(**_step(windows))
    overflow = raised.value
    assert overflow.primary == replay.step(**_step(windows))
    # Only the conv feeds the pools; the head is branch-independent.
    conv = 2 * 2
    assert overflow.routed == [True] * conv + [False] * (len(overflow.primary) - conv)


def test_over_the_cap_an_honest_branch_abstains_and_a_fabrication_fails():
    windows = MAX_TIE_WINDOWS + 1
    step = _step(windows)
    with pytest.raises(TieOverflowError) as raised:
        TorchStepReexecutor(_factory(windows)).step_candidates(**step)
    overflow = raised.value
    conv = 2 * 2
    # An honest host that broke the ties differently: only conv coordinates
    # differ, which cannot be decided -> abstain (never FAIL).
    other_branch = list(overflow.primary)
    other_branch[0] += 0.05
    honest = tie_overflow_finding(overflow, other_branch, epsilon=1e-4, step=3)
    assert honest.kind == FINDING_NOT_REEXECUTABLE
    # A skipped step also moves the branch-independent head: FAIL.
    skipped = tie_overflow_finding(overflow, step["state_before"], epsilon=1e-4, step=3)
    assert skipped.kind == FINDING_STEP_MISMATCH
    assert all(not flag for flag in overflow.routed[conv:])


def test_exactly_equal_positions_are_not_ties():
    # Flat regions (MNIST background) give identical values in every channel
    # from identical inputs: host-independent, and the same gradient whichever
    # position wins. Counting them would blow the cap on every real image.
    image = torch.zeros(2, 2, 2)
    image[0].fill_(0.5)
    replay = TorchStepReexecutor(_factory())
    assert len(replay.step_candidates(**_step(image=image))) == 1


def test_bit_equal_positions_from_different_inputs_are_ties():
    # 0.5 + 0.25 and 0.25 + 0.5 are bit-equal in the pooled channel, but the
    # positions differ in the other channel: another host's summation order
    # can split them, so both branches must be replayed.
    image = _tied_image()
    image[1, 0, 1] = 0.5  # exact tie in channel 0
    replay = TorchStepReexecutor(_factory())
    assert len(replay.step_candidates(**_step(image=image))) == 3


def test_up_to_the_cap_every_branch_combination_is_replayed():
    replay = TorchStepReexecutor(_factory(2))
    assert len(replay.step_candidates(**_step(2))) == 1 + 4


def test_backends_without_enumeration_fall_back_to_one_step():
    class Plain:
        def step(self, **_kwargs):
            return [1.0, 2.0]

    class Broken:
        def step(self, **_kwargs):
            return None

    assert recompute_candidates(Plain(), state_before=[]) == [[1.0, 2.0]]
    assert recompute_candidates(Broken(), state_before=[]) == []


def _other_host_branch(replay, step, windows, flipped):
    """The honest state of a host that broke the given windows' ties the other way."""
    ties = []
    replay._run(
        step["state_before"], step["optimizer_before"], step["batch"],
        step["hyper_params"], record_ties=ties,
    )
    assert len(ties) == windows
    # In every _tied_image window the pool picks position 0; position 1 is
    # the one-ulp runner-up another host can round into the lead.
    forced = [(ties[i][0], ties[i][1], ties[i][2][1]) for i in flipped]
    return replay._run(
        step["state_before"], step["optimizer_before"], step["batch"],
        step["hyper_params"], flips=forced,
    )


def test_past_the_cap_a_guided_search_finds_an_honest_hosts_branch():
    windows = MAX_TIE_WINDOWS + 1  # 5 windows, 32 branches: over both caps
    step = _step(windows)
    replay = TorchStepReexecutor(_factory(windows))
    honest = _other_host_branch(replay, step, windows, flipped=[0, 2, 3])
    assert _linf(honest, replay.step(**step)) > 1e-2
    with pytest.raises(TieOverflowError) as raised:
        replay.step_candidates(**step, claimed=honest)
    overflow = raised.value
    # Linear, not exponential: far fewer replays than the 32 branches.
    assert 1 < len(overflow.candidates) <= 1 + 2 * windows * 2
    assert min(_linf(c, honest) for c in overflow.candidates) < 1e-6
    assert tie_overflow_finding(overflow, honest, epsilon=1e-4, step=3) is None


def test_the_guided_search_cannot_turn_a_skipped_step_into_a_pass():
    windows = MAX_TIE_WINDOWS + 1
    step = _step(windows)
    replay = TorchStepReexecutor(_factory(windows))
    with pytest.raises(TieOverflowError) as raised:
        replay.step_candidates(**step, claimed=step["state_before"])
    finding = tie_overflow_finding(
        raised.value, step["state_before"], epsilon=1e-4, step=3
    )
    assert finding is not None and finding.kind == FINDING_STEP_MISMATCH


def test_the_audit_path_passes_the_claim_to_the_search():
    windows = MAX_TIE_WINDOWS + 1
    step = _step(windows)
    replay = TorchStepReexecutor(_factory(windows))
    honest = _other_host_branch(replay, step, windows, flipped=[1, 4])
    with pytest.raises(TieOverflowError) as raised:
        recompute_candidates(replay, claimed=honest, **step)
    assert min(_linf(c, honest) for c in raised.value.candidates) < 1e-6


def _momentum_factory(windows: int):
    def build():
        model, _optimizer, loss_fn = _factory(windows)()
        return model, torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9), loss_fn

    return build


def test_v3_guided_search_keeps_parameters_and_momentum_from_one_replay():
    """PoTT v3 (ADR 0049) past the cap: each guided replay is a (θ, o) pair."""
    windows = MAX_TIE_WINDOWS + 1
    step = {**_step(windows), "hyper_params": {"optimizer": "SGD", "learning_rate": 0.1}}
    replay = TorchStepReexecutor(_momentum_factory(windows))
    ties = []
    replay._run(
        step["state_before"], step["optimizer_before"], step["batch"],
        step["hyper_params"], record_ties=ties,
    )
    forced = [(ties[i][0], ties[i][1], ties[i][2][1]) for i in (0, 2, 3)]
    theta, momentum, _markers = replay._run(
        step["state_before"], step["optimizer_before"], step["batch"],
        step["hyper_params"], flips=forced, with_optimizer=True,
    )
    with pytest.raises(TieOverflowError) as raised:
        recompute_candidates_with_optimizer(replay, claimed=theta, **step)
    overflow = raised.value
    assert all(isinstance(candidate, tuple) for candidate in overflow.candidates)
    deviation = guided_overflow_deviation(
        overflow, theta, successor=momentum, optimizer_weight=0.1
    )
    assert deviation is not None and deviation < 1e-6
    assert tie_overflow_finding(
        overflow, theta, epsilon=1e-4, step=3, successor=momentum, optimizer_weight=0.1
    ) is None

    # The honest branch's θ with another branch's momentum matches no replay.
    _theta, primary_momentum, _ = replay._run(
        step["state_before"], step["optimizer_before"], step["batch"],
        step["hyper_params"], with_optimizer=True,
    )
    assert tie_overflow_finding(
        overflow, theta, epsilon=1e-4, step=3,
        successor=primary_momentum, optimizer_weight=0.1,
    ) is not None


def test_the_parameter_api_reports_bare_vectors_on_overflow():
    windows = MAX_TIE_WINDOWS + 1
    step = _step(windows)
    replay = TorchStepReexecutor(_momentum_factory(windows))
    with pytest.raises(TieOverflowError) as raised:
        replay.step_candidates(**step, claimed=step["state_before"])
    assert raised.value.candidates
    assert all(isinstance(candidate, list) for candidate in raised.value.candidates)


# --- Gate ties: a near-zero ReLU input in an all-zero pool window ---------


class _GateNet(torch.nn.Module):
    """1x1 conv -> ReLU -> 2x2 max-pool -> linear head (the MnistCNN shape)."""

    def __init__(self) -> None:
        super().__init__()
        self.conv = torch.nn.Conv2d(1, 1, kernel_size=1)
        self.relu = torch.nn.ReLU()
        self.pool = torch.nn.MaxPool2d(2)
        # The head bias always learns, so even a closed-gate step moves.
        self.head = torch.nn.Linear(1, 1)
        with torch.no_grad():
            self.conv.weight.fill_(1.0)
            self.conv.bias.fill_(-1.0)
            self.head.weight.fill_(1.0)
            self.head.bias.fill_(0.0)

    def forward(self, input, target=None):  # noqa: A002 - matches record keys
        return self.head(self.pool(self.relu(self.conv(input))).flatten(1))


def _gate_factory(host_shift: float = 0.0):
    """`host_shift` stands in for another host's summation order: it moves
    the conv output by a rounding-sized amount, never the parameters."""

    def build():
        model = _GateNet()
        if host_shift:
            model.conv.register_forward_hook(lambda _m, _a, out: out + host_shift)
        optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)

        def loss_fn(output, batch):
            return ((output.squeeze(1) - batch["target"]) ** 2).mean()

        return model, optimizer, loss_fn

    return build


def _gate_step():
    # conv output = image - 1: three positions are clearly dead (-1) and one
    # sits at -7.5e-8, as in cpu-v2 round 100246 step 46 on the AMD host.
    image = torch.tensor([[[0.0, 0.0], [0.0, 1.0 - 7.5e-8]]])
    model, _optimizer, _loss = _gate_factory()()
    return {
        "state_before": LocalTrainer.flatten_parameters(model),
        "optimizer_before": [],
        "batch": [{"input": image, "target": 1.0}],
        "hyper_params": {"optimizer": "SGD", "learning_rate": 0.1},
    }


def test_a_near_zero_relu_gate_is_replayed_open_and_closed():
    step = _gate_step()
    here = TorchStepReexecutor(_gate_factory())
    # The other host lands on the positive side: its ReLU passes, the
    # position wins the window and the conv receives the full gradient.
    there = TorchStepReexecutor(_gate_factory(host_shift=1.7e-7))
    claimed, claimed_momentum, _ = there.step_candidates_with_optimizer(**step)[0]
    primary = here.step(**step)
    assert _linf(primary, claimed) > 1e-2  # without gate ties: a false positive

    candidates = here.step_candidates_with_optimizer(**step)
    assert len(candidates) == 1 + 2  # primary, gate kept, gate opened
    assert min(_linf(theta, claimed) for theta, *_ in candidates) < 1e-5
    # θ and momentum still come from one replay (ADR 0049).
    assert min(
        max(_linf(theta, claimed), 0.1 * _linf(momentum, claimed_momentum))
        for theta, momentum, _ in candidates
    ) < 1e-5


def test_the_open_host_still_replays_the_closed_branch():
    """The reverse direction is an ordinary winner tie (window max > 0)."""
    step = _gate_step()
    here = TorchStepReexecutor(_gate_factory(host_shift=1.7e-7))
    claimed = TorchStepReexecutor(_gate_factory()).step(**step)
    candidates = here.step_candidates(**step)
    assert min(_linf(theta, claimed) for theta in candidates) < 1e-5


def test_a_gate_tie_cannot_pass_a_skipped_step():
    step = _gate_step()
    candidates = TorchStepReexecutor(_gate_factory()).step_candidates(**step)
    assert min(_linf(theta, step["state_before"]) for theta in candidates) > 1e-2


def test_a_dead_window_far_from_zero_is_not_a_gate_tie():
    step = _gate_step()
    step["batch"] = [{"input": torch.tensor([[[0.0, 0.0], [0.0, 0.5]]]), "target": 1.0}]
    assert len(TorchStepReexecutor(_gate_factory()).step_candidates(**step)) == 1


class _HiddenNet(torch.nn.Module):
    """Linear -> ReLU -> Linear: a gate no max-pool follows (MnistCNN head)."""

    def __init__(self) -> None:
        super().__init__()
        self.hidden = torch.nn.Linear(1, 2)
        self.relu = torch.nn.ReLU()
        self.head = torch.nn.Linear(2, 1)
        with torch.no_grad():
            self.hidden.weight.fill_(1.0)
            # Unit 0 sits at the input minus one (near zero for input ~1);
            # unit 1 is clearly open, so the step always moves.
            self.hidden.bias.copy_(torch.tensor([-1.0, 1.0]))
            self.head.weight.fill_(1.0)
            self.head.bias.fill_(0.0)

    def forward(self, input, target=None):  # noqa: A002 - matches record keys
        return self.head(self.relu(self.hidden(input)))


def _hidden_factory(host_shift: float = 0.0):
    def build():
        model = _HiddenNet()
        if host_shift:
            model.hidden.register_forward_hook(lambda _m, _a, out: out + host_shift)
        optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)

        def loss_fn(output, batch):
            return ((output.squeeze(1) - batch["target"]) ** 2).mean()

        return model, optimizer, loss_fn

    return build


def _hidden_step(value: float = 1.0 - 1.0e-7):
    # Unit 0's pre-activation is -1.0e-7 here, as in cpu-v3 round 101109
    # step 25 on the AMD host (+4.8e-8 on Intel).
    model, _optimizer, _loss = _hidden_factory()()
    return {
        "state_before": LocalTrainer.flatten_parameters(model),
        "optimizer_before": [],
        "batch": [{"input": torch.tensor([value]), "target": 0.0}],
        "hyper_params": {"optimizer": "SGD", "learning_rate": 0.1},
    }


@pytest.mark.parametrize("here_shift,there_shift", [(0.0, 1.5e-7), (1.5e-7, 0.0)])
def test_a_near_zero_gate_without_a_pool_is_replayed_both_ways(here_shift, there_shift):
    step = _hidden_step()
    here = TorchStepReexecutor(_hidden_factory(here_shift))
    there = TorchStepReexecutor(_hidden_factory(there_shift))
    claimed, claimed_momentum, _ = there.step_candidates_with_optimizer(**step)[0]
    assert _linf(here.step(**step), claimed) > 1e-2  # without the toggle: a false positive

    candidates = here.step_candidates_with_optimizer(**step)
    assert len(candidates) == 1 + 2  # primary, gate kept, gate toggled
    assert min(
        max(_linf(theta, claimed), 0.1 * _linf(momentum, claimed_momentum))
        for theta, momentum, _ in candidates
    ) < 1e-5


def test_a_standalone_gate_cannot_pass_a_skipped_step():
    step = _hidden_step()
    candidates = TorchStepReexecutor(_hidden_factory()).step_candidates(**step)
    assert min(_linf(theta, step["state_before"]) for theta in candidates) > 1e-2


def test_a_hidden_unit_far_from_zero_is_not_a_gate_tie():
    step = _hidden_step(value=0.5)
    assert len(TorchStepReexecutor(_hidden_factory()).step_candidates(**step)) == 1


def test_a_relu_feeding_a_pool_records_no_standalone_gate():
    # The pool's own gate tie covers it; a second record would double the
    # branches (and, once toggled, break the pool's view of its ReLU input).
    candidates = TorchStepReexecutor(_gate_factory()).step_candidates(**_gate_step())
    assert len(candidates) == 1 + 2


def test_past_the_cap_standalone_gates_route_into_the_layer_below():
    def build():
        model, optimizer, loss_fn = _hidden_factory()()
        # One near-zero unit past the cap, plus one open unit that sets the
        # tolerance scale.
        model.hidden = torch.nn.Linear(1, MAX_TIE_WINDOWS + 2)
        model.head = torch.nn.Linear(MAX_TIE_WINDOWS + 2, 1)
        with torch.no_grad():
            model.hidden.weight.fill_(1.0)
            model.hidden.bias.fill_(-1.0)
            model.hidden.bias[-1] = 1.0
        optimizer = torch.optim.SGD(model.parameters(), lr=0.1)
        return model, optimizer, loss_fn

    torch.manual_seed(0)
    model, _optimizer, _loss = build()
    state = LocalTrainer.flatten_parameters(model)
    replay = TorchStepReexecutor(lambda: _seeded(build))
    with pytest.raises(TieOverflowError) as raised:
        replay.step_candidates(
            state_before=state,
            optimizer_before=[],
            batch=[{"input": torch.tensor([1.0 - 1.0e-7]), "target": 0.0}],
            hyper_params={},
        )
    hidden = 2 * (MAX_TIE_WINDOWS + 2)
    assert raised.value.routed == [True] * hidden + [False] * (len(state) - hidden)


def _seeded(build):
    torch.manual_seed(0)
    return build()
