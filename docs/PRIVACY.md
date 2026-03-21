# Privacy Prototype Notes

The current implementation is a prototype intended to stabilize interfaces and verification flow.

## What the Prototype Proves

- the public quantized norm matches the integer commitment,
- the committed value is below `P_min`,
- the committed value is consistent with a shard residue modulo `p_i`.

## What Is Still Missing

- production-strength Boudot-style integer range proofs,
- lifted-secret privacy with separate `p_0`,
- malicious-secure secure aggregation,
- distributed RSA setup or a transparent alternative.

## Safety Boundary

Do not treat the current `privacy` crate as production cryptography.

It is suitable for:

- domain-level verification tests,
- API design,
- prototype simulations,
- integration planning between chain and worker components.

