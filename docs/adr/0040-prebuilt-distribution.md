# ADR 0040: Prebuilt, version-pinned distribution

- Status: Accepted for the v0.4.0 distribution
- Date: 2026-08-31
- Scope: packaging and deployment only; no runtime, storage, protobuf, or
  `FL_PROTOCOL_VERSION` change

## Context

The original developer quick start built the Substrate node, the PyO3 privacy
extension, and several Docker images on the operator's machine. A full Rust
workspace build can create tens of gigabytes of compiler output even though the
resulting node binary is much smaller. That is acceptable for protocol
developers, but it is not an acceptable default installation path for node
operators or federated-learning participants.

The distribution path also has to defend against a different class of failure:
an unpinned `latest` asset, an incomplete GitHub Release, a missing checksum, or
a binary built for an incompatible runtime/protocol must never be treated as a
usable installation. On mixed CPU architectures, independently generated
runtime WASM can also produce different genesis hashes, so downloading
multi-architecture node images alone does not make independently generated
chain specs interchangeable.

## Threat model

The design must fail closed when:

- a release asset is missing, truncated, or changed in transit;
- a release advertises a runtime spec or FL protocol different from the
  checked-in capability manifest;
- the host operating system, architecture, Python ABI, or requested role has no
  published artifact;
- a Linux host uses musl, an unrecognized libc, or a glibc older than the
  advertised native-node ABI baseline;
- a mutable image tag drifts after an operator has reviewed a deployment;
- only part of a release has been uploaded; or
- heterogeneous validator hosts generate different genesis/runtime bytes;
- a dependency resolver changes `Cargo.lock` during a release build;
- a reusable image job overwrites a commit-addressed tag before the other
  release components succeed; or
- a GHCR package is authenticated-only even though a published release claims
  that ordinary users can pull it;
- a native Python dependency drifts, an aggregator inherits a worker's Torch
  environment, or an installed wheel no longer matches its recorded asset; or
- a Python-free node setup selects an arbitrary older tag whose protocol
  compatibility was not checked by the current checkout.

Checksums protect against accidental corruption and asset substitution after a
manifest has been selected. They do not by themselves protect a compromised
release account; signed provenance is a follow-up hardening layer.

## Decision

1. Python roles download a fixed release manifest and only install artifacts
   whose SHA-256 digest and compatibility fields match it. The Python-free
   node-only path is narrower: it accepts only the release fixed by the
   checkout and verifies that asset's exact `SHA256SUMS` entry. Neither path
   queries `releases/latest`.
2. Default and host Docker Compose files contain prebuilt, version-pinned GHCR
   images and no `build` sections. Source builds live in explicit developer
   overlay files. Wrapper scripts require `FLCHAIN_BUILD_FROM_SOURCE=1`; a
   direct Compose invocation opts in by explicitly adding the build overlay.
3. Production deployments pin OCI manifest digests, not mutable tags. A
   semantic-version tag is allowed for the local quick start.
4. One release workflow owns the GitHub Release. Node binaries, privacy wheels,
   the version-matched pure-Python `flchain-fl` wheel, four role images,
   checksums, compatibility metadata, and the canonical public-testnet raw
   chain spec must all succeed before the release is published. Ordinary setup
   installs that wheel; an editable checkout is available only through an
   explicit developer mode.
5. The node downloader writes to a user cache, never to the repository's
   `target/` directory. An explicitly supplied `FLCHAIN_NODE_BIN` remains a
   user-trusted override.
6. Mixed-architecture public-testnet validators mount the same canonical raw
   chain spec from the release. A private devnet instead exports its own local
   raw spec exactly once and distributes that same file to every host. Neither
   topology independently generates a supposedly equivalent genesis from each
   architecture-specific node image.
7. The worker image may remain comparatively large because it carries the
   machine-learning runtime. Node-only operators download only the node image;
   build caches and Rust toolchains are never part of the runtime contract.
8. Cargo and Maturin release builds resolve `Cargo.lock` with `--locked`, and
   every cloud build checks that it did not modify the checkout.
9. Image jobs push untagged content-addressed manifests (`repository@sha256:`),
   not a mutable SHA or semantic tag. The owner workflow creates a complete
   draft GitHub Release, downloads and hashes every draft asset, proves all four
   packages are anonymously pullable by digest, and preflights every target tag
   for conflicts. It then promotes the verified digests to the full
   `sha-<40-character-commit>` and `vX.Y.Z` tags. The draft is published only as
   the final operation. A package tag without a published GitHub Release is not
   a supported consumption signal.
10. Every third-party action in the release, wheel, and image workflows is
    pinned to a full commit SHA. A nearby major-version comment records the
    update intent without restoring a mutable action reference.
11. Raw Linux node filenames carry their GNU libc ABI floor. The x86_64 build
    is pinned to Ubuntu 22.04 / glibc 2.35 and the aarch64 build to Ubuntu
    24.04 / glibc 2.39; CI checks the runner's exact libc before compiling.
    The shared resolver detects GNU libc before selecting an asset and fails
    closed for musl, unknown libc, and older versions. The digest-pinned OCI
    node image is the supported portable fallback.
12. Unix node-only setup requires no Python. Its reduced curl/SHA256SUMS
    resolver is deliberately limited to the release fixed by the checkout;
    it never accepts an arbitrary `FLCHAIN_VERSION` as proof of compatibility.
13. Native Python roles are a convenience path that requires
    `FLCHAIN_NATIVE_PYTHON_CONVENIENCE=1`. A manifest-listed copy of `uv.lock`
    supplies exact third-party versions and wheel hashes. Marker evaluation is
    fail-closed and specialized to CPython, the only supported native ABI.
    Aggregator requirements exclude Torch. Worker requirements add a fixed
    CPU-only Torch 2.10.0 and reject CUDA at runtime; because cross-platform
    CPU-index Torch hashes are not available in the release lock, this single
    wheel is version-pinned but explicitly not claimed as hash-verified.
14. A successful native installation writes a JSON receipt containing the
    release, role, and SHA-256 of the `flchain-fl`, privacy, and lock assets.
    Reusing one `.venv` for another role fails closed. Production consumers use
    the role OCI image pinned by the manifest digest.

## Rejected alternatives

- **Build on first run.** This reproduces the disk-space and toolchain burden
  that the distribution is intended to remove.
- **Use `latest` as a convenience fallback.** A mutable tag cannot prove
  runtime/protocol compatibility or reproduce a reviewed deployment.
- **Let Python roles download without a release manifest.** A filename or
  Python package version is not a reliable protocol compatibility signal. The
  node-only checksum resolver is safe only because it cannot select a release
  other than the one fixed by the matching checkout.
- **Install the pure-Python code from the current checkout by default.** This
  could combine arbitrary branch code with a fixed node/privacy release.
- **Silently fall back to a local compiler.** The same command would have
  different behavior and trust assumptions depending on whether Cargo happens
  to be installed.
- **Let every architecture generate its own chain spec.** The embedded runtime
  WASM may differ and cause a genesis mismatch.

## Consequences

- Developers must opt in to source builds, while ordinary users get a smaller
  and predictable installation.
- A new platform is unsupported until its manifest-listed, checksummed assets exist; it
  is not silently built from source.
- Native Python installation is not the production reproducibility boundary;
  the manifest digest-pinned OCI image is. This is explicit rather than an
  inaccurate claim that every platform's Torch wheel is in the release manifest.
- A release is not publicly usable while the repository and GHCR packages are
  private. Package visibility is therefore an explicit public-release gate.
- A first publish can stop after creating untagged GHCR manifests so a
  maintainer can make the four packages public. A rerun remains safe because no
  GitHub Release or version tags were published before the anonymous-pull gate.
- Release automation becomes more complex, but partial or incompatible
  releases fail before publication instead of failing on an operator's host.
