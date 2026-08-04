use flchain_privacy::{
    ProofContext, PublicParams, ReconstructionError, VssError, commit_integer,
    generate_mod_proof, generate_range_proof, prove_secret, prove_secret_with_context,
    reconstruct_secret, verify_bundle, verify_bundle_with_context, verify_mod_proof,
    verify_range_proof,
};
use num_bigint::BigUint;

#[test]
fn vss_bundle_verifies_and_reconstructs() {
    let params = PublicParams::demo(4, 3);
    let bundle = prove_secret(&params, BigUint::from(12_345u32), 7).unwrap();

    assert!(verify_bundle(&params, &bundle));

    let reconstructed = reconstruct_secret(&params, &bundle.shares[..params.threshold]).unwrap();
    assert_eq!(reconstructed, bundle.secret);
}

#[test]
fn prove_secret_rejects_out_of_range_secret() {
    let params = PublicParams::demo(4, 3);
    // The secret must lie in Z_{lift_prime}; an out-of-range value must be
    // rejected with an error rather than panicking.
    let err = prove_secret(&params, BigUint::from(params.lift_prime), 7).unwrap_err();
    assert!(matches!(err, VssError::SecretOutOfRange(..)));
}

#[test]
fn tampered_lifted_secret_fails_verification() {
    let params = PublicParams::demo(4, 3);
    let mut bundle = prove_secret(&params, BigUint::from(7_777u32), 11).unwrap();
    // Replace the claimed lifted secret with an inconsistent value that still
    // passes the range bound but no longer matches the share residues.
    bundle.lifted_secret = BigUint::from(0u8);
    assert!(!verify_bundle(&params, &bundle));
}

#[test]
fn reconstruct_secret_rejects_foreign_share_prime() {
    let params = PublicParams::demo(4, 3);
    let bundle = prove_secret(&params, BigUint::from(12_345u32), 7).unwrap();
    let mut shares = bundle.shares[..params.threshold].to_vec();
    // A share referencing a prime outside the configured CRT set must be
    // rejected outright.
    shares[0].prime = 2;
    let err = reconstruct_secret(&params, &shares).unwrap_err();
    assert!(matches!(err, ReconstructionError::UnknownSharePrime(_)));
}

#[test]
fn reconstruct_secret_rejects_duplicate_share_prime() {
    let params = PublicParams::demo(4, 3);
    let bundle = prove_secret(&params, BigUint::from(12_345u32), 7).unwrap();
    let mut shares = bundle.shares[..params.threshold].to_vec();
    shares[1].prime = shares[0].prime;
    let err = reconstruct_secret(&params, &shares).unwrap_err();
    assert!(matches!(err, ReconstructionError::DuplicateSharePrime(_)));
}

#[test]
fn corrupted_residue_fails_verification() {
    let params = PublicParams::demo(4, 3);
    let mut bundle = prove_secret(&params, BigUint::from(7_777u32), 11).unwrap();
    bundle.mod_proofs[0].shard_residue += 1;

    assert!(!verify_bundle(&params, &bundle));
}

#[test]
fn tampered_mod_claimed_value_fails_verification() {
    let params = PublicParams::demo(4, 3);
    let mut bundle = prove_secret(&params, BigUint::from(7_777u32), 11).unwrap();
    bundle.public_mod_proof.claimed_value += BigUint::from(1u32);

    assert!(!verify_bundle(&params, &bundle));
}

#[test]
fn missing_shard_mod_proof_fails_verification() {
    let params = PublicParams::demo(4, 3);
    let mut bundle = prove_secret(&params, BigUint::from(7_777u32), 11).unwrap();
    bundle.mod_proofs.pop();
    bundle.shares.pop();

    assert!(!verify_bundle(&params, &bundle));
}

#[test]
fn direct_mod_proof_rejects_invalid_prime_and_residue() {
    let params = PublicParams::demo(4, 3);
    let secret = BigUint::from(123u32);
    let randomness = BigUint::from(456u32);
    let commitment = commit_integer(&params, &secret, &randomness);

    assert!(
        generate_mod_proof(
            &params,
            &commitment,
            &secret,
            &secret,
            &randomness,
            0,
            &BigUint::from(1u32),
            &BigUint::from(2u32),
        )
        .is_none()
    );

    let mut proof = generate_mod_proof(
        &params,
        &commitment,
        &secret,
        &secret,
        &randomness,
        params.crt_primes[0],
        &BigUint::from(1u32),
        &BigUint::from(2u32),
    )
    .unwrap();
    proof.shard_residue = proof.shard_prime;

    assert!(!verify_mod_proof(&params, &commitment, &proof));
}

#[test]
fn range_proof_invalid_witness_returns_invalid_proof_without_panic() {
    let params = PublicParams::demo(4, 3);
    let witness = params.p_min.clone();
    let randomness = BigUint::from(456u32);
    let commitment = commit_integer(&params, &witness, &randomness);

    let proof = generate_range_proof(
        &params,
        &commitment,
        &witness,
        &witness,
        &randomness,
        &BigUint::from(1u32),
    );

    assert!(!verify_range_proof(&params, &commitment, &proof));
}

#[test]
fn context_bound_bundle_rejects_replay_in_other_context() {
    let params = PublicParams::demo(4, 3);
    let context = ProofContext::new(7, 3, 1, b"worker-a".to_vec(), [9u8; 32]);
    let bundle = prove_secret_with_context(&params, BigUint::from(5_555u32), 13, &context).unwrap();

    assert!(verify_bundle_with_context(&params, &bundle, &context));

    let replay_context = ProofContext::new(7, 4, 1, b"worker-a".to_vec(), [9u8; 32]);
    assert!(!verify_bundle_with_context(
        &params,
        &bundle,
        &replay_context
    ));
}
