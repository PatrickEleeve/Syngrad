from flchain_fl.compute_artifacts import LocalArtifactStore, digest
from flchain_fl.compute_verification import VerificationPolicy, verify_deterministic


def test_trusted_fixture_end_to_end(tmp_path):
    store = LocalArtifactStore(tmp_path)
    source = b"1\n2\n3\n"

    def trusted_sum(data):
        return str(sum(map(int, data.split()))).encode()

    manifest = store.publish(
        trusted_sum(source),
        tenant="t",
        readers=("v",),
        obligations=("audit",),
        retain_until=100,
        safety_period=7,
    )
    output = store.read(manifest.manifest_hash, tenant="t", principal="v")
    policy = VerificationPolicy("sum-v1", "sha256:" + "a" * 64, digest(source), "1")
    result = verify_deterministic(
        policy,
        input_bytes=source,
        output_bytes=output,
        actual_image_digest=policy.image_digest,
        recompute=trusted_sum,
    )
    assert result.status == "PASS"
    assert result.recomputed_output_sha256 == manifest.content_sha256
    assert (
        verify_deterministic(
            policy,
            input_bytes=source,
            output_bytes=b"7",
            actual_image_digest=policy.image_digest,
            recompute=trusted_sum,
        ).status
        == "FAIL"
    )
    assert (
        verify_deterministic(
            policy,
            input_bytes=source,
            output_bytes=None,
            actual_image_digest=policy.image_digest,
            recompute=trusted_sum,
        ).status
        == "INCONCLUSIVE"
    )
    assert (
        verify_deterministic(
            policy,
            input_bytes=source,
            output_bytes=output,
            actual_image_digest="wrong",
            recompute=trusted_sum,
        ).status
        == "INCONCLUSIVE"
    )

    def unavailable(data):
        raise OSError("storage unavailable")

    assert (
        verify_deterministic(
            policy,
            input_bytes=source,
            output_bytes=output,
            actual_image_digest=policy.image_digest,
            recompute=unavailable,
        ).status
        == "INCONCLUSIVE"
    )
