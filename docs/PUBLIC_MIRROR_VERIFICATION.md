# Public mirror verification

This is a read-only check of a Git source mirror, not a release procedure.
Changing repository or package visibility, creating a mirror, pushing tags, and
publishing releases or images are out of scope.

## Reversible local preparation

1. Work in a local checkout and identify the exact ref and commit approved for
   public distribution. Record the expected commit independently of the mirror.
2. Run `python3 scripts/verify_public_mirror.py --preflight --json` with Python
   3.11 or newer, as required by the existing distribution checker. This checks
   for a tracked root license, obvious secret filenames in the Git index, and
   the existing distribution Compose contract. Resolve failures locally; the
   current checkout does not have a tracked root license.
3. Separately review licensing, Git history and refs, and non-Git surfaces that
   could become public (for example issues and release assets). The filename
   check is not a content or history scan and may flag legitimate files.

## Anonymous check

```bash
# Compare the canonical repo's advertised HEAD to local HEAD.
python3 scripts/verify_public_mirror.py --json

# Compare a specific mirror ref to an independently recorded commit and
# shallow-fetch that ref into a disposable bare repo to check its tree.
python3 scripts/verify_public_mirror.py --mirror-url https://github.com/OWNER/MIRROR.git \
  --ref refs/heads/main --expected-commit "$EXPECTED_SHA" --clone --json
```

Without `--expected-commit`, the script uses local `HEAD` or the local commit
at `--ref`. Short names denote branches; use a full ref such as
`refs/tags/v1.0.0` for a tag. Without `--clone`, a pass verifies only the
advertised ref, not that its tree can be fetched. Remote commands use an
isolated home and Git configuration, no inherited credentials or proxies, and
no redirects or interactive prompts. A local `file://` URL can exercise the
check in tests but is not evidence of public access.

While [the canonical repository](https://github.com/PatrickEleeve/FLChain) is
private, the expected result is **FAIL: auth required (ls-remote)**. A missing
ref, mismatch, or inconclusive network response also fails. Exit codes are
`0` for pass, `1` for a failed or inconclusive check, and `2` for invalid input
or a local setup error. Retain the JSON result with the checked URL, ref, and
expected commit as verification evidence.
