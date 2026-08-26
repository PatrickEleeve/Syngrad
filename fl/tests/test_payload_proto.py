"""FL-005 protobuf compatibility locks for payload-root-bound uploads."""

from flchain_fl.proto import worker_pb2


def _field_numbers(message_type):
    return {field.name: field.number for field in message_type.DESCRIPTOR.fields}


def test_payload_commitment_fields_are_append_only_and_number_locked():
    assert _field_numbers(worker_pb2.VectorPrepareRequest) == {
        "worker_id": 1,
        "task_id": 2,
        "epoch": 3,
        "shard_index": 4,
        "dh_public_key": 5,
        "vector_length": 6,
        "total_chunks": 7,
        "protocol_version": 8,
    }
    assert _field_numbers(worker_pb2.VectorPrepareResponse) == {
        "ready": 1,
        "peer_public_keys": 2,
        "cohort_hash": 3,
        "message": 4,
    }
    assert _field_numbers(worker_pb2.GradientChunkRequest) == {
        "worker_id": 1,
        "task_id": 2,
        "epoch": 3,
        "shard_index": 4,
        "chunk_index": 5,
        "masked_chunk": 6,
        "payload_hash": 7,
        "commitment_ref": 8,
        "total_chunks": 9,
        "vector_length": 10,
        "unmask_stream_hashes": 11,
        "payload_root": 12,
        "payload_proof": 13,
        "protocol_version": 14,
    }
    assert _field_numbers(worker_pb2.GradientChunkResponse) == {
        "accepted": 1,
        "chunks_received": 2,
        "receipt_signature": 3,
        "receipt_signer": 4,
        "receipt_round_id": 5,
        "receipt_attempt": 6,
        "receipt_shard_index": 7,
        "payload_root": 8,
        "protocol_version": 9,
    }
    assert _field_numbers(worker_pb2.ChunkReceipt) == {
        "chunk_index": 1,
        "payload_hash": 2,
        "receipt_signature": 3,
        "receipt_signer": 4,
        "receipt_round_id": 5,
        "receipt_attempt": 6,
        "receipt_shard_index": 7,
        "payload_root": 8,
        "protocol_version": 9,
    }
    assert _field_numbers(worker_pb2.SketchOpeningResponse) == {
        "accepted": 1,
        "receipt_signature": 2,
        "receipt_signer": 3,
        "receipt_round_id": 4,
        "receipt_attempt": 5,
        "receipt_shard_index": 6,
        "completion_receipt": 7,
        "receipt_protocol_version": 8,
        "payload_root": 9,
        "masked_payload_hash": 10,
    }
    assert _field_numbers(worker_pb2.UploadQuery) == {
        "worker_id": 1,
        "task_id": 2,
        "epoch": 3,
        "round_id": 4,
        "attempt": 5,
        "idempotency_token": 6,
        "payload_root": 7,
        "protocol_version": 8,
    }
    assert _field_numbers(worker_pb2.UploadStatus) == {
        "known": 1,
        "last_sequence": 2,
        "chunks_received": 3,
        "receipts": 4,
        "payload_root": 5,
        "protocol_version": 6,
        "verified_chunks_bitmap": 7,
    }
    assert _field_numbers(worker_pb2.UploadAck) == {
        "accepted": 1,
        "last_sequence": 2,
        "chunks_received": 3,
        "message": 4,
        "receipts": 5,
        "payload_root": 6,
        "protocol_version": 7,
        "verified_chunks_bitmap": 8,
    }


def test_payload_commitment_fields_round_trip_exactly():
    root = bytes(range(32))
    proof = [b"\xa1" * 32, b"\xb2" * 32]
    request = worker_pb2.GradientChunkRequest(
        worker_id="worker-7",
        task_id=42,
        epoch=8,
        shard_index=3,
        chunk_index=5,
        masked_chunk=b"masked",
        payload_hash=b"\xcc" * 32,
        commitment_ref=b"\xdd" * 32,
        total_chunks=10,
        vector_length=99,
        payload_root=root,
        payload_proof=proof,
        protocol_version=4,
    )
    decoded = worker_pb2.GradientChunkRequest.FromString(request.SerializeToString())
    assert decoded.payload_root == root
    assert list(decoded.payload_proof) == proof
    assert decoded.protocol_version == 4

    status = worker_pb2.UploadStatus(
        known=True,
        last_sequence=5,
        chunks_received=6,
        payload_root=root,
        protocol_version=4,
        verified_chunks_bitmap=b"\x3f\x00",
    )
    decoded_status = worker_pb2.UploadStatus.FromString(status.SerializeToString())
    assert decoded_status.payload_root == root
    assert decoded_status.protocol_version == 4
    assert decoded_status.verified_chunks_bitmap == b"\x3f\x00"

    prepared = worker_pb2.VectorPrepareResponse(
        ready=True,
        peer_public_keys={"worker-a": b"\xa0" * 32, "worker-b": b"\xb0" * 32},
        cohort_hash=b"\xc0" * 32,
        message="frozen",
    )
    decoded_prepared = worker_pb2.VectorPrepareResponse.FromString(
        prepared.SerializeToString()
    )
    assert decoded_prepared.ready is True
    assert dict(decoded_prepared.peer_public_keys) == {
        "worker-a": b"\xa0" * 32,
        "worker-b": b"\xb0" * 32,
    }
    assert decoded_prepared.cohort_hash == b"\xc0" * 32

    completion = worker_pb2.SketchOpeningResponse(
        accepted=True,
        receipt_signature=b"\x51" * 64,
        receipt_signer=b"\x52" * 32,
        receipt_round_id=9,
        receipt_attempt=2,
        receipt_shard_index=3,
        completion_receipt=True,
        receipt_protocol_version=6,
        payload_root=root,
        masked_payload_hash=b"\x53" * 32,
    )
    decoded_completion = worker_pb2.SketchOpeningResponse.FromString(
        completion.SerializeToString()
    )
    assert decoded_completion.completion_receipt is True
    assert decoded_completion.receipt_protocol_version == 6
    assert decoded_completion.payload_root == root
    assert decoded_completion.masked_payload_hash == b"\x53" * 32


def test_historical_payload_messages_keep_v4_fields_at_defaults():
    # This is the exact behavior an old sender observes: appended fields are
    # absent on the wire and therefore decode to protobuf defaults. No old
    # field is reused to smuggle v4 semantics.
    historical = worker_pb2.GradientChunkRequest(
        worker_id="worker-old",
        task_id=1,
        epoch=2,
        shard_index=0,
        chunk_index=0,
        masked_chunk=b"legacy",
        payload_hash=b"\x11" * 32,
        commitment_ref=b"\x22" * 32,
        total_chunks=1,
        vector_length=1,
    )
    decoded = worker_pb2.GradientChunkRequest.FromString(historical.SerializeToString())
    assert decoded.payload_root == b""
    assert list(decoded.payload_proof) == []
    assert decoded.protocol_version == 0

    historical_status = worker_pb2.UploadStatus(known=True, chunks_received=1)
    decoded_status = worker_pb2.UploadStatus.FromString(
        historical_status.SerializeToString()
    )
    assert decoded_status.payload_root == b""
    assert decoded_status.protocol_version == 0
    assert decoded_status.verified_chunks_bitmap == b""

    historical_opening = worker_pb2.SketchOpeningResponse(
        accepted=True,
        receipt_signature=b"legacy",
    )
    decoded_opening = worker_pb2.SketchOpeningResponse.FromString(
        historical_opening.SerializeToString()
    )
    assert decoded_opening.completion_receipt is False
    assert decoded_opening.receipt_protocol_version == 0
    assert decoded_opening.payload_root == b""
    assert decoded_opening.masked_payload_hash == b""
