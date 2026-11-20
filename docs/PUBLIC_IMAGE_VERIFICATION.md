# Anonymous GHCR image verification

This runbook checks the four canonical FLChain OCI images: `node`, `worker`,
`aggregator`, and `monitor`. It does not change repository or package
visibility, push tags, publish images or releases, or merge anything.

1. Run `python3 scripts/check_distribution.py check-composes` (Python 3.11+)
   to check that distribution defaults agree. This is a local, read-only check.
2. Obtain a trusted local `release-manifest.json` for the intended version
   from release preparation. Alternatively record all four immutable digests
   from trusted build output or reviewed digest-pinned Compose overrides.
   Do not use the registry response as the source of expected digests.
3. Run the read-only verifier and retain its output:

   ```bash
   python3 scripts/verify_public_images.py --manifest /path/to/release-manifest.json --json
   # Equivalent if the four expected digests are available independently:
   python3 scripts/verify_public_images.py --version v0.5.0 --json \
     --digest node="$NODE_DIGEST" --digest worker="$WORKER_DIGEST" \
     --digest aggregator="$AGGREGATOR_DIGEST" --digest monitor="$MONITOR_DIGEST"
   ```

The verifier sends an unauthenticated GHCR token request for each repository
and uses only that short-lived pull token. It does not read Docker or GitHub
credentials, use a proxy, or follow redirects. It downloads only manifests
(not image layers), hashes the raw bytes, and confirms both the version tag
and immutable digest resolve to the expected manifest. The release workflow's
own digest-pull and tag-promotion gates remain separate and unchanged.

For a version with no trusted digests, run `python3 scripts/verify_public_images.py
--json` to probe the checked-in Compose version without claiming verification.
The result still fails; the report shows the known versioned references and
explains unavailable digests or denied requests. The report identifies each
full pinned reference when known, the registry URL, token and manifest HTTP
statuses, and the digest observed for a successful manifest request. Exit
codes are `0` (all four passed), `1` (failed or inconclusive), and `2` (invalid
input or local setup).
