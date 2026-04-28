use flchain_privacy::{PublicParams, prove_secret, reconstruct_secret, verify_bundle};
use num_bigint::BigUint;

#[test]
fn vss_bundle_verifies_and_reconstructs() {
    let params = PublicParams::demo(4, 3);
    let bundle = prove_secret(&params, BigUint::from(12_345u32), 7);

    assert!(verify_bundle(&params, &bundle));

    let reconstructed = reconstruct_secret(&params, &bundle.shares[..params.threshold]).unwrap();
    assert_eq!(reconstructed, bundle.secret);
}

#[test]
fn corrupted_residue_fails_verification() {
    let params = PublicParams::demo(4, 3);
    let mut bundle = prove_secret(&params, BigUint::from(7_777u32), 11);
    bundle.mod_proofs[0].shard_residue += 1;

    assert!(!verify_bundle(&params, &bundle));
}
