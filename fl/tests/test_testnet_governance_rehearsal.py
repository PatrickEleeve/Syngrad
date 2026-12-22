"""Keep the release rehearsal's disposable governance valid at genesis."""

from pathlib import Path
from types import SimpleNamespace


def test_emergency_track_has_stricter_recovery_policy_and_enough_members(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    from testnet_governance_rehearsal import COUNCIL_SIZE, SAFETY_SIZE, governed_spec

    council = [SimpleNamespace(ss58_address=f"c{i}") for i in range(COUNCIL_SIZE)]
    safety = [SimpleNamespace(ss58_address=f"s{i}") for i in range(SAFETY_SIZE)]
    patch = {"balances": {"balances": []}, "computeGovernance": {"rewardsHalted": True}}
    governed_spec({"genesis": {"runtimeGenesis": {"patch": patch}}}, council, safety)
    governance = patch["computeGovernance"]
    tracks = dict(governance["trackPolicies"])
    assert governance["rewardsHalted"] is True
    assert tracks["Emergency"]["delay"] == 0
    recovery = tracks["Recovery"]
    assert recovery["threshold"] > tracks["Ordinary"]["threshold"]
    assert recovery["delay"] > tracks["Ordinary"]["delay"]
    for track, policy in tracks.items():
        roster = "safetyMembers" if track == "Emergency" else "councilMembers"
        assert len(governance[roster]) >= policy["threshold"] + 2
        assert policy["lifetime"] > policy["delay"]
