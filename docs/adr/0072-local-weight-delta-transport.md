# ADR 0072: lossless local-FL weight transfer with full fallback

Status: implemented for the trusted local operator file/API path only.

## Invariant and threat model

A transport optimization must reconstruct exactly the same named tensor bytes
before invoking the existing aggregation checks. The training base version/root
continues to control sync barriers, stale-update weights and replay protection.
An XOR reference is only a transport cache entry; it cannot change that training
base. Full fallback never makes an unknown training base acceptable.

The caller authenticates both the packet digest and expected update/snapshot
context through its existing authenticated channel (acceptance uses SSH). A
worker-provided hash by itself is not authentication. Operators trust workers
with their local data, but packet corruption, stale caches, replay, incorrect
shapes and excessive allocation must fail without altering journal state.

## Decision

`weight_transport` defines opt-in local file format `flchain-local-weights-v1`,
magic `FLWGT01\0`: bounded canonical JSON header and raw/Zstd tensor bytes.
Tensor names are sorted, data is little-endian float32/float64 and C contiguous.
The header binds schema, expanded byte count, exact target byte hash/model root,
transport base model root, codec/mode, payload hash and application context.
The externally authenticated SHA256 covers the complete packet, including header.

The sender computes the cheapest full packet (raw or Zstd level 3). XOR is
considered only for an exact root advertised by the receiver and matching schema.
It must save at least 256 bytes and 1% versus the full packet, including headers.
Otherwise send full. This is a **byte-size** policy, not a CPU latency guarantee.
There is no minimum network bandwidth requirement in this policy.

`transfer_weights` retries exactly once with full weights when the authenticated
receiver reports `MissingTransportBase`. Integrity/context/aggregation errors do
not trigger retry. `attempted_wire_bytes` includes both attempts; reserve budget
and lease for that cost. Low-level CLI callers perform this retry explicitly by
re-encoding without `--base` / `--peer-root`. A full retry retains the update ID,
training base and exact target; existing journal fingerprinting deduplicates it.
Receiver caches are explicit operator-owned files, not unbounded automatic stores.
The original journal still discards obsolete tensor payloads and retains roots.

Decode bounds the envelope/header/tensor dimensions before allocation, requires
known codecs and finite tensors, bounds the Zstd window/output, disallows trailing
compressed frames, and validates final bytes and model root. No partially decoded
model reaches aggregation. CLI publication validates before creating output and
uses an exclusive atomic link; existing output files cannot be replaced.

## Integration and compatibility

`LocalFederatedAggregator.snapshot_transfer` and `submit_transfer` use the same
journal and merge/replay checks as NPZ snapshot/submit. The existing CLI adds
opt-in transport flags. Plain NPZ commands remain available without Zstd.
Install the optional `weights` extra for encoded transfer; CI installs this extra
so the new regression module executes rather than silently skipping.

This is a new local operator file representation, **not a modification of FL12,
protobuf, signed receipts, SCALE, proof domains or funded compute checkpoint v2**.
The chain and authenticated secure-aggregation gRPC messages are untouched:
spec51 / FL12 remain unchanged; no chain migration or reset. Production async
secure aggregation/settlement remains unsupported. This representation must not
be exposed on that wire without its own protocol review/version change.

## Rejected alternatives and validation

Lossy quantization or relaxed replay tolerances are unnecessary. Always-XOR is
incorrect when caches disagree and wasteful for incompressible updates. Reusing
the current global model as an implicit asynchronous base corrupts stale updates.
Blackwell-only nvCOMP/DE introduces unavailable hardware requirements; this local
path uses CPU NumPy/Zstd and does not claim GPU-accelerated decoding.

Regression tests compare encoded sync/async journal results with full-model
submission, restart/retry, stale rejection, missing/mismatched cache full fallback,
no-savings fallback, malformed input, exact schema/hash binding and CLI round trips.
Hardware evidence is recorded separately; unit passes are not two-host evidence.
Original CUDA fixture and rtol=1e-5 / atol=1e-6 remain unchanged; no Rust builds are
required for this change.
