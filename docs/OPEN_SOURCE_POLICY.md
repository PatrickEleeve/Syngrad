# Open source intake and distribution

## Import and update

1. Identify the owner, source URL, immutable revision or archive hash, files copied,
   license text, upstream NOTICE and any file-specific exceptions. Record these in
   THIRD_PARTY_NOTICES.md and the relevant vendor README. Preserve headers.
   Mark modified Apache files individually. A language port can still be a derivative.
2. Prefer a versioned dependency. Keep examples, model weights, datasets, generated
   bindings, OS packages and bundled binaries in scope. Record terms separately for
   each. A code license does not automatically cover weights, data or trademarks.
3. Stage new files before running the checks. From the repository root with Python 3.11+
   run the following commands, inspecting all changes before commit.

```sh
python3 scripts/license_inventory.py --refresh
python3 scripts/test_license_inventory.py
python3 scripts/license_inventory.py --output /tmp/syngrad-license-review
```

Refresh contacts crates.io and PyPI for new coordinates. It verifies Cargo archive
checksums and reads package metadata without executing dependency code. PyPI
declarations are advisory. Inspect the exact wheel and its bundled libraries.
Delete the associated ledger row to refetch changed metadata for an existing version.
For a replaced file at the same version, recheck the hash and upstream source.
The TSV columns are ecosystem, package, version and declaration. A vendored
coordinate refers to the upstream version with local changes.

Only uncomplicated MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause and ISC alternatives
receive standard triage. For other changes the refresh stops until the matching
row in compliance/review.tsv is added or retired manually. The fifth field is
`pending:` plus a documented issue or `reviewed:` plus the evidence and scope.
Add an exact-version evidence row using the [decision rules](DEPENDENCY_DECISIONS.md).
The unresolved rule requires UNKNOWN and a pending record. Update the evidence URL,
response hash and reviewed location when replacing artifacts. Run refresh again
after editing. Never replace an ambiguous declaration with a
permissive guess. No new third-party code with unclear rights should ship.
Have a maintainer review all baseline changes, license switches and overrides.
A pending row tracks work and grants no permission.

## Before distribution

- Run the offline check on the release commit. Download the CI artifact
  `license-inventory`. Its CycloneDX 1.5 file covers lock coordinates and vendored
  sources. The review list includes all nonstandard declarations even after review.
  CI validates consistency, not the independence or legal quality of approval.
- For each target build, reconcile actual linked crates, Python and native wheels,
  image layers, models and data with this inventory. Generate a separate artifact
  SBOM and include applicable texts, notices and source access. Inspect NOTICE files
  including moka, cfg_aliases and prefix-trie where distributed. Verify that
  obligations for any selected dual-license branch are met.
- For the node, provide the GPL text, exact corresponding source and scripts
  needed to build and install it. Check that source access works for each binary
  and image recipient, including pinned dependencies and patches. A repository
  URL alone does not establish completeness. Keep source available alongside each
  download. Verify the commit link in the generated release notes before publishing.
- For wheels, verify dist-info license payloads and the private client text.
  For containers review base image, OS and accelerator redistribution conditions.
  Keep artifact digests and the review decision. Escalate disputed rights,
  commercial restrictions or unclear copyleft combinations before distribution.

## Boundaries

CI hashes tracked license texts, vendor trees, recognized manifests, locks and
selected archive formats. It detects changes to recognizable attribution lines
in supported source languages. It records workflow action and Docker FROM references.
It cannot detect unattributed copying, determine authorship, resolve patents,
or verify the contents of an arbitrary binary. Do not reset the baseline to
dismiss a finding. Review scripts and snapshots together.
