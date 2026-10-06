//! On-chain VSS verification cost at production modulus width (B1).
//!
//! Since spec 40 (ADR 0047) the runtime no longer runs these NIZK
//! verifications; it only decodes the parameters/proofs and validates the
//! parameter structure (the "residual" line below). The NIZK numbers remain
//! the measurement that decision rests on.
//!
//! An example rather than a test so the SAME code runs natively and in
//! WebAssembly, the environment the runtime actually verifies in.
//!
//! Mirrors what `flchain-fl-pow::verification::verify_commitment` checks for
//! one `submit_commitment`: one range proof and two mod proofs (the public
//! lift-prime residue and the shard residue). Uses the production-WIDTH test
//! modulus; modexp cost depends on width, not on whether the factorization is
//! secret.
//!
//! Native:
//!
//!     cargo run -p flchain-privacy --release --example verify_cost
//!
//! WebAssembly (wasm32 `num-bigint` uses 32-bit limbs; this is the number
//! the runtime weight must cover):
//!
//!     rustup target add wasm32-wasip1
//!     cargo build -p flchain-privacy --release --example verify_cost --target wasm32-wasip1
//!     node scripts/run_wasi.mjs target/wasm32-wasip1/release/examples/verify_cost.wasm

use std::time::Instant;

use flchain_privacy::{
    ProofContext, PublicParams, prove_secret_with_context, verify_mod_proof_with_context,
    verify_range_proof_with_context,
};
use num_bigint::BigUint;

fn main() {
    let params = PublicParams::insecure_wide_for_tests(4, 2);
    assert!(params.rsa_modulus.bits() >= 2048);
    let context = ProofContext::new(7, 3, 1, vec![0xAB; 32], [0x11; 32]);
    let bundle = prove_secret_with_context(&params, BigUint::from(1_234u32), 9, &context)
        .expect("proof generation");
    let shard_proof = &bundle.mod_proofs[1];

    let runs = 5;
    let modulus_bytes = params.rsa_modulus.to_bytes_be();
    let g_bytes = params.generator_g.to_bytes_be();
    let h_bytes = params.generator_h.to_bytes_be();
    let mut residual_ms = f64::MAX;
    for _ in 0..runs {
        // What verify_commitment still does per submission: decode the
        // 2048-bit parameters and validate their structure (gcd checks).
        let start = Instant::now();
        let mut decoded = params.clone();
        decoded.rsa_modulus = BigUint::from_bytes_be(&modulus_bytes);
        decoded.generator_g = BigUint::from_bytes_be(&g_bytes);
        decoded.generator_h = BigUint::from_bytes_be(&h_bytes);
        assert!(decoded.validate_structure().is_ok());
        residual_ms = residual_ms.min(start.elapsed().as_secs_f64() * 1e3);
    }
    let mut range_ms = f64::MAX;
    let mut public_mod_ms = f64::MAX;
    let mut shard_mod_ms = f64::MAX;
    for _ in 0..runs {
        let start = Instant::now();
        assert!(verify_range_proof_with_context(
            &params,
            &bundle.commitment,
            &bundle.range_proof,
            &context
        ));
        range_ms = range_ms.min(start.elapsed().as_secs_f64() * 1e3);

        let start = Instant::now();
        assert!(verify_mod_proof_with_context(
            &params,
            &bundle.commitment,
            &bundle.public_mod_proof,
            &context
        ));
        public_mod_ms = public_mod_ms.min(start.elapsed().as_secs_f64() * 1e3);

        let start = Instant::now();
        assert!(verify_mod_proof_with_context(
            &params,
            &bundle.commitment,
            shard_proof,
            &context
        ));
        shard_mod_ms = shard_mod_ms.min(start.elapsed().as_secs_f64() * 1e3);
    }
    let total = range_ms + public_mod_ms + shard_mod_ms;
    println!(
        "{} best-of-{runs}: range {range_ms:.2} ms, public mod {public_mod_ms:.2} ms, \
         shard mod {shard_mod_ms:.2} ms, total {total:.2} ms; \
         residual decode+validate {residual_ms:.3} ms (modulus {} bits)",
        if cfg!(target_family = "wasm") {
            "wasm"
        } else {
            "native"
        },
        params.rsa_modulus.bits()
    );
}
