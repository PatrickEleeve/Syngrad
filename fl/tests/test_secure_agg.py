from flchain_fl.secure_agg import PairwiseMaskingProtocol


def test_pairwise_masks_cancel_out(monkeypatch):
    monkeypatch.setenv("FLCHAIN_ALLOW_SIMPLE_AGG", "1")
    round_id = 9
    alice = PairwiseMaskingProtocol.mask_value("alice", ["bob"], round_id, 100)
    bob = PairwiseMaskingProtocol.mask_value("bob", ["alice"], round_id, 200)

    assert alice + bob == 300

