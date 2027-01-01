"""Security-boundary tests for encrypted threshold-unmask share transport."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import replace
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from flchain_fl.threshold_unmask import (
    EncryptedShareEnvelope,
    EnvelopeRejected,
    RelayKeyPair,
    SecretKind,
    StateConflictError,
    ThresholdUnmaskStateError,
    ThresholdUnmaskStateStore,
    UnmaskRoundContext,
    apply_self_mask_scalar,
    assert_relay_key_separation,
    cancel_self_mask_scalar,
    canonical_cohort,
    canonical_cohort_hash,
    canonical_context_hash,
    canonical_plan_hash,
    decrypt_share,
    derive_self_mask,
    derive_self_mask_stream,
    envelope_from_relay_bytes,
    envelope_hash_bytes,
    encrypt_share,
    holder_id_for,
    iter_self_mask_stream_batches,
)
from flchain_fl.worker import AggregatorClient


def _context(**changes) -> UnmaskRoundContext:
    fields = {
        "protocol_version": 8,
        "genesis_hash": bytes.fromhex("42" * 32),
        "task_id": 73,
        "epoch": 9,
        "shard_id": 2,
        "chain_round": 887,
        "attempt": 1,
        "cohort": ("worker-c", "worker-a", "worker-b", "worker-d"),
    }
    fields.update(changes)
    return UnmaskRoundContext(**fields)


def _material():
    context = _context()
    mask_keys = {worker: X25519PrivateKey.generate() for worker in context.cohort}
    relay_keys = {
        worker: RelayKeyPair.generate(mask_private_key=mask_keys[worker])
        for worker in context.cohort
    }
    plan_hash = canonical_plan_hash(
        context,
        threshold=2,
        relay_public_keys={
            worker: key.public_key for worker, key in relay_keys.items()
        },
    )
    return context, mask_keys, relay_keys, plan_hash


def _envelope():
    context, mask_keys, relay_keys, plan_hash = _material()
    secret = b"signed-shamir-share-for-worker-b"
    envelope = encrypt_share(
        secret,
        context=context,
        plan_hash=plan_hash,
        dealer_id="worker-d",
        holder_id="worker-b",
        holder_share_id=holder_id_for(context, "worker-b"),
        secret_kind=SecretKind.PAIRWISE_MASK_KEY,
        threshold=2,
        dealer_relay_private_key=relay_keys["worker-d"].private_key,
        holder_relay_public_key=relay_keys["worker-b"].public_key,
    )
    return secret, envelope, context, mask_keys, relay_keys, plan_hash


def _decrypt(envelope, context, relay_keys, plan_hash, **changes):
    args = {
        "context": context,
        "plan_hash": plan_hash,
        "expected_dealer_id": "worker-d",
        "expected_holder_id": "worker-b",
        "expected_holder_share_id": holder_id_for(context, "worker-b"),
        "expected_secret_kind": SecretKind.PAIRWISE_MASK_KEY,
        "expected_threshold": 2,
        "holder_relay_private_key": relay_keys["worker-b"].private_key,
        "dealer_relay_public_key": relay_keys["worker-d"].public_key,
    }
    args.update(changes)
    return decrypt_share(envelope, **args)


def test_canonical_context_cohort_and_plan_bind_every_key():
    context, _, relays, plan_hash = _material()
    assert context.cohort == ("worker-a", "worker-b", "worker-c", "worker-d")
    assert canonical_cohort(reversed(context.cohort)) == context.cohort
    assert holder_id_for(context, "worker-a") == 1
    assert holder_id_for(context, "worker-d") == 4
    assert canonical_context_hash(context) != canonical_context_hash(
        _context(attempt=2)
    )
    assert canonical_cohort_hash(context) == canonical_cohort_hash(
        reversed(context.cohort)
    )

    replacement = RelayKeyPair.generate(mask_private_key=X25519PrivateKey.generate())
    changed = {worker: key.public_key for worker, key in relays.items()}
    changed["worker-c"] = replacement.public_key
    assert plan_hash != canonical_plan_hash(
        context, threshold=2, relay_public_keys=changed
    )


def test_encrypt_decrypt_round_trip_and_canonical_serialization():
    secret, envelope, context, _, relays, plan_hash = _envelope()
    assert _decrypt(envelope, context, relays, plan_hash) == secret

    encoded = envelope.to_bytes()
    restored = EncryptedShareEnvelope.from_bytes(encoded)
    assert restored == envelope
    assert restored.envelope_id == envelope.envelope_id


def test_relay_adapters_verify_exact_canonical_hash_and_nonce():
    _, envelope, _, _, _, _ = _envelope()
    encoded = envelope.to_bytes()
    digest = envelope_hash_bytes(envelope)
    assert digest == bytes.fromhex(envelope.envelope_id)
    assert (
        envelope_from_relay_bytes(
            encoded,
            expected_hash=digest,
            expected_nonce=envelope.nonce,
        )
        == envelope
    )

    wrong_hash = bytearray(digest)
    wrong_hash[0] ^= 1
    with pytest.raises(EnvelopeRejected, match="content hash mismatch"):
        envelope_from_relay_bytes(encoded, expected_hash=wrong_hash)
    wrong_nonce = bytearray(envelope.nonce)
    wrong_nonce[-1] ^= 1
    with pytest.raises(EnvelopeRejected, match="nonce mismatch"):
        envelope_from_relay_bytes(encoded, expected_nonce=wrong_nonce)
    with pytest.raises(EnvelopeRejected, match="non-canonical"):
        envelope_from_relay_bytes(json.dumps(envelope.to_dict(), indent=2).encode())


def test_ciphertext_and_digest_tampering_are_rejected():
    _, envelope, context, _, relays, plan_hash = _envelope()
    corrupted = bytearray(envelope.ciphertext)
    corrupted[3] ^= 0x80
    with pytest.raises(EnvelopeRejected, match="hash mismatch"):
        _decrypt(
            replace(envelope, ciphertext=bytes(corrupted)),
            context,
            relays,
            plan_hash,
        )

    digest = bytearray(envelope.ciphertext_hash)
    digest[-1] ^= 1
    with pytest.raises(EnvelopeRejected, match="hash mismatch"):
        _decrypt(
            replace(envelope, ciphertext_hash=bytes(digest)),
            context,
            relays,
            plan_hash,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("attempt", 2),
        ("chain_round", 888),
        ("epoch", 10),
        ("task_id", 74),
        ("shard_id", 3),
        ("protocol_version", 9),
        ("genesis_hash", bytes.fromhex("24" * 32)),
    ],
)
def test_wrong_chain_context_is_rejected(field, value):
    _, envelope, context, _, relays, plan_hash = _envelope()
    wrong_context = replace(context, **{field: value})
    with pytest.raises(EnvelopeRejected):
        _decrypt(
            envelope,
            wrong_context,
            relays,
            plan_hash,
            expected_holder_share_id=holder_id_for(wrong_context, "worker-b"),
        )


def test_wrong_kind_holder_threshold_and_plan_are_rejected():
    _, envelope, context, _, relays, plan_hash = _envelope()
    with pytest.raises(EnvelopeRejected):
        _decrypt(
            envelope,
            context,
            relays,
            plan_hash,
            expected_secret_kind=SecretKind.SELF_MASK_SEED,
        )
    with pytest.raises(EnvelopeRejected):
        _decrypt(
            envelope,
            context,
            relays,
            plan_hash,
            expected_holder_id="worker-c",
            expected_holder_share_id=holder_id_for(context, "worker-c"),
            holder_relay_private_key=relays["worker-c"].private_key,
        )
    with pytest.raises(EnvelopeRejected):
        _decrypt(envelope, context, relays, plan_hash, expected_threshold=3)
    with pytest.raises(EnvelopeRejected):
        _decrypt(envelope, context, relays, bytes.fromhex("99" * 32))


def test_wrong_relay_private_key_cannot_decrypt():
    _, envelope, context, _, relays, plan_hash = _envelope()
    with pytest.raises(EnvelopeRejected):
        _decrypt(
            envelope,
            context,
            relays,
            plan_hash,
            holder_relay_private_key=relays["worker-c"].private_key,
        )


def test_relay_key_must_be_separate_from_reconstructable_mask_key():
    mask_key = X25519PrivateKey.generate()
    relay = RelayKeyPair.generate(mask_private_key=mask_key)
    assert relay.public_key != mask_key.public_key().public_bytes_raw()
    assert_relay_key_separation(relay.private_key, mask_key)

    mask_raw = mask_key.private_bytes_raw()
    with pytest.raises(ValueError, match="independent"):
        RelayKeyPair.from_private(mask_raw, mask_private_key=mask_raw)
    with pytest.raises(ValueError, match="independent"):
        assert_relay_key_separation(mask_raw, mask_raw)


def test_self_mask_is_deterministic_context_bound_and_cancellable():
    context = _context()
    seed = bytes.fromhex("c7" * 32)
    first = derive_self_mask(seed, context=context, worker_id="worker-a")
    assert first == derive_self_mask(seed, context=context, worker_id="worker-a")
    assert first != derive_self_mask(
        seed, context=replace(context, attempt=2), worker_id="worker-a"
    )
    assert first != derive_self_mask(seed, context=context, worker_id="worker-b")

    value = -(2**62) + 1234
    masked = apply_self_mask_scalar(value, seed, context=context, worker_id="worker-a")
    assert (
        cancel_self_mask_scalar(masked, seed, context=context, worker_id="worker-a")
        == value
    )
    # Scalar-norm observations must not disclose vector coordinate zero.
    assert first != derive_self_mask_stream(
        seed,
        context=context,
        worker_id="worker-a",
        start_index=0,
        count=1,
    )[0]


def test_scalar_self_mask_domain_golden_vector():
    assert (
        derive_self_mask(
            bytes.fromhex("c7" * 32),
            context=_context(),
            worker_id="worker-a",
        )
        == 17731585695327385972
    )


def test_self_mask_vector_stream_is_chunk_boundary_invariant():
    context = _context()
    seed = bytes.fromhex("9a" * 32)
    complete = derive_self_mask_stream(
        seed,
        context=context,
        worker_id="worker-a",
        start_index=0,
        count=23,
    )
    chunked = derive_self_mask_stream(
        seed,
        context=context,
        worker_id="worker-a",
        start_index=0,
        count=7,
    ) + derive_self_mask_stream(
        seed,
        context=context,
        worker_id="worker-a",
        start_index=7,
        count=16,
    )
    assert chunked == complete
    assert all(0 <= value < 2**64 for value in complete)


def test_self_mask_stream_batches_cross_the_million_coordinate_boundary():
    context = _context()
    seed = bytes.fromhex("9a" * 32)
    batches = list(
        iter_self_mask_stream_batches(
            seed,
            context=context,
            worker_id="worker-a",
            start_index=0,
            count=1_000_017,
        )
    )
    assert [len(batch) for batch in batches] == [1_000_000, 17]
    assert batches[1] == derive_self_mask_stream(
        seed,
        context=context,
        worker_id="worker-a",
        start_index=1_000_000,
        count=17,
    )


def test_state_store_persists_all_sections_across_restart(tmp_path):
    secret, envelope, _, _, _, _ = _envelope()
    directory = tmp_path / "threshold-state"
    store = ThresholdUnmaskStateStore(directory)
    assert store.initialize(
        keys={"relay-private": b"r" * 32, "relay-public": b"p" * 32}
    )
    assert store.put_envelope(envelope.envelope_id, envelope)
    assert store.put_received_share("dealer-d-holder-b-mask", secret)
    assert store.record_ack("dealer-d-holder-b-mask", b"accepted@block-991")
    assert store.record_reveal("dropout-d-mask", b"prepared:tx-digest")

    restarted = ThresholdUnmaskStateStore(directory).load()
    assert restarted.keys["relay-private"] == b"r" * 32
    assert restarted.envelopes[envelope.envelope_id] == envelope
    assert restarted.received_shares["dealer-d-holder-b-mask"] == secret
    assert restarted.acknowledgements["dealer-d-holder-b-mask"] == b"accepted@block-991"
    assert restarted.reveal_journal["dropout-d-mask"] == b"prepared:tx-digest"


def test_state_store_exact_retries_are_idempotent_and_conflicts_fail(tmp_path):
    secret, envelope, _, _, _, _ = _envelope()
    store = ThresholdUnmaskStateStore(tmp_path / "threshold-state")
    assert store.initialize(keys={"relay-private": b"r" * 32})
    assert not store.initialize(keys={"relay-private": b"r" * 32})
    assert store.put_key("identity-public", b"i" * 32)
    assert not store.put_key("identity-public", b"i" * 32)
    assert store.put_envelope("share-envelope", envelope)
    assert not store.put_envelope("share-envelope", envelope)
    assert store.put_received_share("share", secret)
    assert not store.put_received_share("share", secret)
    assert store.record_ack("share", b"ack")
    assert not store.record_ack("share", b"ack")
    assert store.record_reveal("share", b"revealed")
    assert not store.record_reveal("share", b"revealed")

    operations = (
        lambda: store.initialize(keys={"relay-private": b"x" * 32}),
        lambda: store.put_key("identity-public", b"x" * 32),
        lambda: store.put_received_share("share", b"different"),
        lambda: store.record_ack("share", b"different"),
        lambda: store.record_reveal("share", b"different"),
    )
    for operation in operations:
        with pytest.raises(StateConflictError):
            operation()


def test_state_store_envelope_batch_is_all_or_nothing_on_write_failure(
    tmp_path, monkeypatch
):
    _, first, _, _, _, _ = _envelope()
    _, second, _, _, _, _ = _envelope()
    store = ThresholdUnmaskStateStore(tmp_path / "threshold-state")
    store.initialize()
    original_write = store._write_state

    def fail_before_replace(_state):
        raise ThresholdUnmaskStateError("injected batch write failure")

    monkeypatch.setattr(store, "_write_state", fail_before_replace)
    with pytest.raises(ThresholdUnmaskStateError, match="injected"):
        store.put_envelopes({"batch-a": first, "batch-b": second})
    assert ThresholdUnmaskStateStore(store.directory).load().envelopes == {}

    monkeypatch.setattr(store, "_write_state", original_write)
    assert store.put_envelopes({"batch-a": first, "batch-b": second})
    restarted = ThresholdUnmaskStateStore(store.directory).load()
    assert restarted.envelopes == {"batch-a": first, "batch-b": second}


def test_contribution_binding_is_unique_atomic_and_pruned_with_settlement(tmp_path):
    store = ThresholdUnmaskStateStore(tmp_path / "threshold-state")
    store.initialize()
    cohort_hash = bytes.fromhex("ab" * 32)
    assert store.bind_contribution(
        task_id=7,
        epoch=9,
        shard_id=2,
        context_id=101,
        cohort_hash=cohort_hash,
        setup_chain_round_id=88,
        setup_attempt=3,
    )
    assert not store.bind_contribution(
        task_id=7,
        epoch=9,
        shard_id=2,
        context_id=101,
        cohort_hash=cohort_hash,
        setup_chain_round_id=88,
        setup_attempt=3,
    )
    with pytest.raises(StateConflictError, match="another context"):
        store.bind_contribution(
            task_id=7,
            epoch=9,
            shard_id=2,
            context_id=202,
            cohort_hash=bytes.fromhex("cd" * 32),
            setup_chain_round_id=89,
            setup_attempt=4,
        )
    assert store.contribution_binding(7, 9, 2) == (101, cohort_hash, 88, 3)
    store.put_key(
        "round-contribution-101",
        (7).to_bytes(8, "big") + (9).to_bytes(4, "big") + (2).to_bytes(4, "big"),
    )
    with pytest.raises(ThresholdUnmaskStateError, match="duplicate context"):
        store.put_key(
            "round-contribution-202",
            (7).to_bytes(8, "big")
            + (9).to_bytes(4, "big")
            + (2).to_bytes(4, "big"),
        )
    assert store.prune_contributions({(7, 9, 2)}) == 1
    assert store.contribution_binding(7, 9, 2) is None


def test_state_store_prunes_discoverable_old_rounds_after_restart(tmp_path):
    secret, envelope, _, _, _, _ = _envelope()
    directory = tmp_path / "threshold-state"
    store = ThresholdUnmaskStateStore(directory)
    store.initialize(keys={"identity-public-key": b"i" * 32})
    for epoch in (1, 3):
        store.put_key(f"mask-private-{epoch}", bytes([epoch]) * 32)
        store.put_key(f"mask-public-{epoch}", bytes([epoch + 1]) * 32)
        store.put_key(f"relay-private-{epoch}", bytes([epoch + 2]) * 32)
        store.put_key(f"relay-public-{epoch}", bytes([epoch + 3]) * 32)
    for context_id, epoch in ((101, 1), (202, 3)):
        prefix = f"in-{context_id}-dealer-1"
        store.put_key(f"round-epoch-{context_id}", epoch.to_bytes(4, "big"))
        store.put_key(f"self-mask-seed-{context_id}", bytes([epoch + 4]) * 32)
        store.put_envelope(prefix, envelope)
        store.put_received_share(prefix, secret)
        store.record_ack(prefix, b"ack")
        store.record_reveal(f"reveal-{context_id}", b"reveal")

    restarted = ThresholdUnmaskStateStore(directory)
    assert restarted.prune_rounds_through_epoch(1) == 1
    state = restarted.load()
    assert state.keys["identity-public-key"] == b"i" * 32
    assert "round-epoch-101" not in state.keys
    assert "self-mask-seed-101" not in state.keys
    assert "mask-private-1" not in state.keys
    assert "relay-private-1" not in state.keys
    assert "round-epoch-202" in state.keys
    assert "self-mask-seed-202" in state.keys
    assert "mask-private-3" in state.keys
    assert "in-101-dealer-1" not in state.envelopes
    assert "in-101-dealer-1" not in state.received_shares
    assert "in-101-dealer-1" not in state.acknowledgements
    assert "reveal-101" not in state.reveal_journal
    assert "in-202-dealer-1" in state.envelopes
    assert restarted.prune_rounds_through_epoch(1) == 0


def test_state_store_key_bundle_is_atomic_on_conflict(tmp_path, monkeypatch):
    store = ThresholdUnmaskStateStore(tmp_path / "threshold-state")
    store.initialize()
    store.put_key("pair-public", b"p" * 32)
    before = store.path.read_bytes()
    with pytest.raises(StateConflictError):
        store.put_keys(
            {
                "pair-private": b"s" * 32,
                "pair-public": b"x" * 32,
            }
        )
    assert store.path.read_bytes() == before
    assert "pair-private" not in store.load().keys

    writes = 0
    original_write = store._write_state

    def observed_write(state):
        nonlocal writes
        writes += 1
        original_write(state)

    monkeypatch.setattr(store, "_write_state", observed_write)
    assert store.put_keys(
        {"mask-private": b"m" * 32, "mask-public": b"n" * 32}
    )
    assert writes == 1


def test_state_store_prunes_contribution_keys_and_setup_seeds_by_embedded_epoch(
    tmp_path,
):
    store = ThresholdUnmaskStateStore(tmp_path / "threshold-state")
    store.initialize(keys={"identity-private-key": b"i" * 32})
    contribution_prefixes = (
        "mask-private-context-",
        "mask-public-context-",
        "relay-private-context-",
        "relay-public-context-",
    )
    for prefix in contribution_prefixes:
        store.put_key(f"{prefix}7-1-2", b"o" * 32)
        store.put_key(f"{prefix}9-3-4", b"n" * 32)
    store.put_key("self-mask-seed-setup-1-7-2", b"s" * 32)
    store.put_key("self-mask-seed-setup-3-9-4", b"t" * 32)
    assert store.contribution_contexts() == {(7, 1, 2), (9, 3, 4)}

    # Contribution-scoped material can exist before round metadata. It is
    # still retired in the same atomic journal replacement by its embedded
    # epoch; the return value continues to count pruned round records only.
    assert store.prune_rounds_through_epoch(1) == 0
    keys = store.load().keys
    assert keys["identity-private-key"] == b"i" * 32
    for prefix in contribution_prefixes:
        assert f"{prefix}7-1-2" not in keys
        assert keys[f"{prefix}9-3-4"] == b"n" * 32
    assert "self-mask-seed-setup-1-7-2" not in keys
    assert keys["self-mask-seed-setup-3-9-4"] == b"t" * 32


def test_state_store_prunes_only_explicitly_settled_contributions(tmp_path):
    secret, envelope, _, _, _, _ = _envelope()
    store = ThresholdUnmaskStateStore(tmp_path / "threshold-state")
    store.initialize(keys={"identity-private-key": b"i" * 32})
    contributions = ((101, 7, 1, 2), (202, 9, 4, 3))
    for context_id, task_id, epoch, shard_id in contributions:
        suffix = f"{task_id}-{epoch}-{shard_id}"
        for prefix in (
            "mask-private-context-",
            "mask-public-context-",
            "relay-private-context-",
            "relay-public-context-",
        ):
            store.put_key(f"{prefix}{suffix}", bytes([epoch]) * 32)
        store.put_key(
            f"self-mask-seed-setup-{epoch}-{task_id}-{shard_id}",
            bytes([epoch + 1]) * 32,
        )
        store.put_key(f"round-epoch-{context_id}", epoch.to_bytes(4, "big"))
        store.put_key(
            f"round-contribution-{context_id}",
            task_id.to_bytes(8, "big")
            + epoch.to_bytes(4, "big")
            + shard_id.to_bytes(4, "big"),
        )
        store.put_key(f"self-mask-seed-{context_id}", bytes([epoch + 2]) * 32)
        entry_id = f"in-{context_id}-dealer-1"
        store.put_envelope(entry_id, envelope)
        store.put_received_share(entry_id, secret)
        store.record_ack(entry_id, b"ack")
        store.record_reveal(f"reveal-{context_id}", b"reveal")

    assert store.contribution_contexts() == {(7, 1, 2), (9, 4, 3)}
    assert store.prune_contributions({(7, 1, 2)}) == 1
    state = store.load()
    assert store.contribution_contexts() == {(9, 4, 3)}
    assert state.keys["identity-private-key"] == b"i" * 32
    assert "round-contribution-101" not in state.keys
    assert "mask-private-context-7-1-2" not in state.keys
    assert "self-mask-seed-setup-1-7-2" not in state.keys
    assert "in-101-dealer-1" not in state.envelopes
    assert "reveal-101" not in state.reveal_journal
    assert "round-contribution-202" in state.keys
    assert "mask-private-context-9-4-3" in state.keys
    assert "in-202-dealer-1" in state.envelopes


def test_worker_cleanup_requires_strict_finalized_task_settlement():
    contribution = (7, 1, 2)

    class _Store:
        def __init__(self):
            self.pruned = []

        def contribution_contexts(self):
            return {contribution}

        def prune_contributions(self, values):
            self.pruned.append(set(values))
            return len(values)

    store = _Store()
    client = object.__new__(AggregatorClient)
    client._threshold_unmask_enabled = True
    client._threshold_stores = {"worker-a": store}
    client._threshold_rounds = {("worker-a", 7, 1, 2): {}}
    client._threshold_mask_keys = {("worker-a", 7, 1, 2): object()}
    client._threshold_relay_keys = {("worker-a", 7, 1, 2): object()}

    for result in (False, "true", None):
        client._chain_client = SimpleNamespace(
            is_task_epoch_settled=lambda _task, _epoch, result=result: result
        )
        client._cleanup_session_state(100)
    assert store.pruned == []
    assert client._threshold_rounds

    client._chain_client = SimpleNamespace(
        is_task_epoch_settled=lambda _task, _epoch: True
    )
    client._cleanup_session_state(100)
    assert store.pruned == [{contribution}]
    assert client._threshold_rounds == {}
    assert client._threshold_mask_keys == {}
    assert client._threshold_relay_keys == {}


@pytest.mark.parametrize(
    "malformed_name, expected_error",
    [
        ("mask-private-context-7-not-an-epoch-2", "contribution key id"),
        ("relay-public-context-07-1-2", "contribution key id"),
        ("self-mask-seed-setup-1-7", "setup seed id"),
    ],
)
def test_state_store_prune_malformed_scoped_key_ids_fails_before_atomic_delete(
    tmp_path, malformed_name, expected_error
):
    store = ThresholdUnmaskStateStore(tmp_path / "threshold-state")
    store.initialize(keys={"identity-private-key": b"i" * 32})
    for prefix in (
        "mask-private-context-",
        "mask-public-context-",
        "relay-private-context-",
        "relay-public-context-",
    ):
        store.put_key(f"{prefix}7-1-2", b"k" * 32)
    store.put_key("self-mask-seed-setup-1-7-2", b"s" * 32)
    store.put_key(malformed_name, b"x" * 32)
    before = store.path.read_bytes()

    with pytest.raises(ThresholdUnmaskStateError, match=expected_error):
        store.prune_rounds_through_epoch(1)

    # No eligible key was removed and the journal bytes did not change.
    assert store.path.read_bytes() == before
    keys = store.load().keys
    assert "mask-private-context-7-1-2" in keys
    assert "mask-public-context-7-1-2" in keys
    assert "relay-private-context-7-1-2" in keys
    assert "relay-public-context-7-1-2" in keys
    assert "self-mask-seed-setup-1-7-2" in keys


def test_state_store_permissions_are_private(tmp_path):
    directory = tmp_path / "threshold-state"
    store = ThresholdUnmaskStateStore(directory)
    store.initialize(keys={"relay-private": b"r" * 32})
    if os.name == "posix":
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
        assert stat.S_IMODE(store.lock_path.stat().st_mode) == 0o600


def test_state_store_missing_corrupt_and_unsafe_state_fail_closed(tmp_path):
    directory = tmp_path / "threshold-state"
    store = ThresholdUnmaskStateStore(directory)
    with pytest.raises(ThresholdUnmaskStateError, match="missing"):
        store.load()

    store.initialize(keys={"relay-private": b"r" * 32})
    raw = json.loads(store.path.read_text())
    raw["keys"]["relay-private"] = "eA=="  # valid base64, invalid state hash
    store.path.write_text(json.dumps(raw, sort_keys=True, separators=(",", ":")))
    if os.name == "posix":
        store.path.chmod(0o600)
    with pytest.raises(ThresholdUnmaskStateError, match="hash mismatch"):
        store.load()

    store.path.write_text("not-json")
    if os.name == "posix":
        store.path.chmod(0o600)
    with pytest.raises(ThresholdUnmaskStateError, match="corrupt"):
        store.load()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission modes")
def test_state_store_rejects_insecure_directory_and_file_modes(tmp_path):
    directory = tmp_path / "threshold-state"
    store = ThresholdUnmaskStateStore(directory)
    store.initialize(keys={"relay-private": b"r" * 32})

    store.path.chmod(0o644)
    with pytest.raises(ThresholdUnmaskStateError, match="0600"):
        store.load()
    store.path.chmod(0o600)

    directory.chmod(0o755)
    with pytest.raises(ThresholdUnmaskStateError, match="0700"):
        store.load()


def test_envelope_parser_rejects_noncanonical_json():
    _, envelope, _, _, _, _ = _envelope()
    pretty = json.dumps(envelope.to_dict(), indent=2).encode()
    with pytest.raises(ValueError, match="canonical"):
        EncryptedShareEnvelope.from_bytes(pretty)


def test_state_store_prune_rounds_through_epoch_respects_task_id_scope(tmp_path):
    secret, envelope, _, _, _, _ = _envelope()
    store = ThresholdUnmaskStateStore(tmp_path / "threshold-state")
    store.initialize(keys={"identity-private-key": b"i" * 32})
    # Unscoped epoch keys shared across tasks must survive task-scoped pruning.
    store.put_key("mask-private-1", b"u" * 32)
    store.put_key("round-epoch-999", (1).to_bytes(4, "big"))

    for context_id, task_id, epoch, shard_id in ((101, 7, 1, 0), (202, 8, 1, 0)):
        suffix = f"{task_id}-{epoch}-{shard_id}"
        store.put_key(f"mask-private-context-{suffix}", bytes([task_id]) * 32)
        store.put_key(f"self-mask-seed-setup-{epoch}-{task_id}-{shard_id}", b"s" * 32)
        store.put_key(f"round-epoch-{context_id}", epoch.to_bytes(4, "big"))
        store.put_key(
            f"round-contribution-{context_id}",
            task_id.to_bytes(8, "big")
            + epoch.to_bytes(4, "big")
            + shard_id.to_bytes(4, "big"),
        )
        store.put_envelope(f"in-{context_id}-dealer-1", envelope)
        store.put_received_share(f"in-{context_id}-dealer-1", secret)

    assert store.prune_rounds_through_epoch(1, task_id=7) == 1
    state = store.load()
    assert "round-epoch-101" not in state.keys
    assert "round-contribution-101" not in state.keys
    assert "mask-private-context-7-1-0" not in state.keys
    assert "self-mask-seed-setup-1-7-0" not in state.keys
    assert "in-101-dealer-1" not in state.envelopes

    # Task 8 and unscoped epoch keys remain intact.
    assert "round-epoch-202" in state.keys
    assert "round-contribution-202" in state.keys
    assert "mask-private-context-8-1-0" in state.keys
    assert "self-mask-seed-setup-1-8-0" in state.keys
    assert "in-202-dealer-1" in state.envelopes
    assert "mask-private-1" in state.keys
    assert "round-epoch-999" in state.keys


def test_state_store_prune_rounds_rejects_noncanonical_round_epoch_id(tmp_path):
    store = ThresholdUnmaskStateStore(tmp_path / "threshold-state")
    store.initialize()
    store.put_key("round-epoch-01", (1).to_bytes(4, "big"))
    with pytest.raises(ThresholdUnmaskStateError, match="round metadata id"):
        store.prune_rounds_through_epoch(1)
