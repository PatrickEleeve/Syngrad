"""Spec 55 audit economics (carried forward from Spec 54). Probability checks assume ideal distinct draws."""

import hashlib
import json
import math
import re
import sys
from collections import Counter
from fractions import Fraction as F
from itertools import permutations
from pathlib import Path

from flchain_fl.pott import derive_audit_steps

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "scripts"))
import calibrate_audit_epsilon as calib  # noqa: E402


def read(p):
    return (root / p).read_text(encoding="utf8")


def number(pat, s):
    v = re.search(pat, s)
    assert v, pat
    return int(v[1].replace("_", ""))


def test_runtime_and_lean_assumptions():
    manifest = json.loads(read("protocol/current-capabilities.json"))
    assert (manifest["runtime_spec_version"], manifest["fl_protocol_version"]) == (
        55,
        14,
    )
    rt = read("chain/runtime/src/lib.rs")
    powlib = read("chain/pallets/fl-pow/src/lib.rs")
    slash = read("chain/pallets/rewards/src/slashing.rs")

    def cn(name):
        return number(r"type " + name + r" = ConstU\d+<([\d_]+)>;", rt)

    assert (
        number(r"AuditProbability: Perbill = Perbill::from_percent\((\d+)\)", rt) * 100
        == cn("AuditProbabilityBps")
        == manifest["audit_probability_bps"]
    )
    assert (
        cn("MaxAuditCommittee"),
        cn("MaxChallengeCommittee"),
        cn("ChallengeCommitteeMultiplier"),
    ) == (7, 14, 2)
    assert cn("AnomalyAuditTimeoutBlocks") == 2000
    assert cn("AnomalyAuditTimeoutBlocks") > (
        cn("AuditEntropyDelayBlocks")
        + cn("AuditVoteDeadlineBlocks")
        + cn("ChallengeWindowBlocks")
        + cn("MaxChallengeAttempts") * (cn("AuditVoteDeadlineBlocks") + 300)
    )
    assert cn("BlocksPerYear") == 10_512_000
    assert "let threshold = members.saturating_mul(2).div_ceil(3).max(1);" in powlib
    assert (cn("MinTrainSteps"), cn("MaxTrainSteps")) == (50, 500)
    assert (
        cn("InitialWorkerReliabilityBps") == 5000
        and cn("EconomicSafetyMarginX100") == 300
    )
    assert "if commitment.num_steps > context.max_train_steps {" in read(
        "chain/pallets/fl-pow/src/verification.rs"
    )
    m = number(r"pub const AUDITED_STEPS_PER_ROUND: u32 = ([0-9_]+);", rt)
    assert m == 5 == manifest["audited_steps_per_round"]
    assert "let mut selected = picked[..wanted - 2].to_vec();" in powlib
    assert "let start = picked[0].min(num_leaves - 3);" in powlib
    assert "type AuditedStepsPerRound = ConstU32<AUDITED_STEPS_PER_ROUND>;" in rt
    assert (
        "type MaxRewardPerCommitment = <Runtime as pallet_rewards::Config>::BaseRewardPerCommitment;"
        in rt
    )
    assert number(r"Self::AuditFailure => ([\d_]+),", slash) == cn(
        "AuditFailureSlashBps"
    )
    params = dict(
        bpsDenom=number(r"/ ([\d_]+)u128;", slash),
        auditProbabilityBps=cn("AuditProbabilityBps"),
        auditFailureSlashBps=cn("AuditFailureSlashBps"),
        auditFailureEscalationBps=number(
            r"Self::AuditFailure => ([\d_]+),", slash.split("fn escalation_bps")[1]
        ),
        slashCapBps=number(r"\.min\(([\d_]+)\) as u16", slash),
        minWorkerBond=cn("MinWorkerBond"),
        baseRewardPerCommitment=cn("BaseRewardPerCommitment"),
        auditedStepsPerRound=m,
        uniformAnchors=m - 2,
        minWorkersPerShard=cn("MinWorkersPerShard"),
        minRobustCohort=cn("MinRobustCohort"),
        minAuditCommitteeSize=cn("MinAuditCommitteeSize"),
        challengeWindowBlocks=cn("ChallengeWindowBlocks"),
        anomalyAuditTimeoutBlocks=cn("AnomalyAuditTimeoutBlocks"),
    )
    lean = {
        k: int(v)
        for k, v in re.findall(
            r"^def (\w+) : Nat := (\d+)",
            read("formal/lean/FlchainFormal/Params.lean"),
            re.M,
        )
    }
    assert lean == params and len(lean) == 14, (lean, params)


# Independent mathematical representation: include the window, then
# take the first two distinct draws outside it. This preserves anchors 2 and 3.
def picks(n, draws):
    a = min(draws[0], n - 3)
    w = [a, a + 1, a + 2]
    return sorted(w + [x for x in draws if x not in w][:2])


def draws(beacon, n):
    vals = {}
    for i in range(4 * n + 65):
        chunks = (b"flchain-pott-audit-step-v1", beacon, i.to_bytes(4, "big"))
        raw = hashlib.sha256(
            b"".join(len(x).to_bytes(4, "big") + x for x in chunks)
        ).digest()
        for off in range(0, 32, 4):
            vals[int.from_bytes(raw[off : off + 4], "big") % n] = None
            if len(vals) == 5:
                return list(vals)
    raise AssertionError("draw guard hit")


def test_sampler_agrees_with_independent_window_and_fill():
    cases = 0
    for n in range(50, 501):
        for b in range(64):
            beacon = hashlib.sha256(f"cpu-review-{b}".encode()).digest()
            expect = picks(n, draws(beacon, n))
            result = derive_audit_steps(beacon, n, 5)
            assert len(set(result)) == 5 and expect == result
            cases += 1
    assert cases == 28864


# Conditional on the first anchor, the two additional outside-window
# selections are uniform among n-3 steps under the ideal draw model.
def hit(n, i):
    w = sum(min(a, n - 3) <= i < min(a, n - 3) + 3 for a in range(n))
    return F(w, n) + F(n - w, n) * F(2, n - 3)


def test_draw_space_including_nonuniform_exposure():
    for n in range(5, 10):
        counts = Counter(x for d in permutations(range(n), 5) for x in picks(n, d))
        for i in range(n):
            assert F(counts[i], math.perm(n, 5)) == hit(n, i)
        if n == 7:
            assert counts[0] == 1440 and counts[3] == 1800
    print(
        "Exhaustive ideal-draw checks n=5..9 including Lean 7-step counterexample passed."
    )
    for n in (50, 500):
        exposure = [hit(n, i) for i in range(n)]
        assert sum(exposure) == 5
        assert min(exposure) == hit(n, 0) < F(5, n) < max(exposure)
        # The full-fabrication collateral cannot simply be reused as a
        # proof of deterrence for a selectively omitted early step.
        assert F(1, 4) * min(exposure) * 900 < F(3, 4) * 100


def test_held_out_sample_size_is_minimal_for_zero_failures():
    for strata in (1, 2):
        alpha = 0.05 / strata
        trials = math.ceil(math.log(alpha) / math.log1p(-0.001))

        def at(n):
            return calib.exact_binomial_upper_bound(0, n, confidence=1 - alpha)

        assert at(trials) <= 0.001 < at(trials - 1)
        assert trials == {1: 2995, 2: 3688}[strata]


def test_committee_and_economic_thresholds():
    # Sampling without replacement from a fixed eligible pool.
    def quorum_probability(pool, adversaries, committee, threshold):
        return F(
            sum(
                math.comb(adversaries, i) * math.comb(pool - adversaries, committee - i)
                for i in range(threshold, committee + 1)
            ),
            math.comb(pool, committee),
        )

    for size, threshold in [(7, 5), (14, 10)]:
        assert quorum_probability(21, threshold - 1, size, threshold) == 0
        assert quorum_probability(21, threshold, size, threshold) > 0
    # Three abstentions can deny honest quorum without capturing a vote.
    assert quorum_probability(7, 3, 7, 3) == 1 and quorum_probability(7, 3, 7, 5) == 0

    audit = F(1, 4)
    for cost, reserve in [(0, 900), (125, 1500)]:
        exposure = max(cost, (1 - audit) * 100)
        assert audit * (reserve - 1) < 3 * exposure == audit * reserve
        assert audit * F(1, 3) * reserve == exposure
        assert audit * F(1, 4) * reserve < exposure
