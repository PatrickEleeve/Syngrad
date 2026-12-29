# Syngrad open source review, 2026-12-29

**Base** [91bc0ea8](https://github.com/PatrickEleeve/Syngrad/tree/91bc0ea8f6b15a526737f3ade18f5091027c1cdf).
The 1,302 tracked paths reproduced Git tree 71285811a6cf3d06bc40cfb1ab7f25782701df9c.
Reviewed attribution markers, manifests, distribution recipes, 633 reachable commit
messages, four published source tags, release descriptions and all 22 published
wheel file lists. Compared retained vendor files with original archives. This
does not reconstruct every deleted file or establish the rights of every author.

## Follow-up on PR 257

[Decisions](DEPENDENCY_DECISIONS.md) and [response digests](../compliance/evidence.tsv)
cover all 238 original entries. 237 have scoped intake decisions. The
cuda-toolkit metapackage remains pending. The original counts below describe
the initial screen. The reviewed entries include restricted components.

[Download historical source pointers and notices](../compliance/history.tar.gz).
The supplement indexes all four published source revisions and original asset
digests. Across four Cargo locks 1,093 unique registry archives were verified
against their pinned checksums. The archive contains 465 distinct upstream
notice, attribution and license text extracts, indexed per release. Source
headers and links supplement missing standalone license files. Some components
declare terms only in their manifests. The ring 0.16.20 archive uses a license
file. The supplement includes its separate fiat notice. A lock lists candidate
inputs including tooling. It cannot establish actual linkage per binary.

The early MIT metadata and the later licensing transition need maintainer
confirmation of copyright authority. No new copyright owner has been asserted.
Keep historical downloads byte-identical and provide this supplement next to
the original files. No signature, tag or binary is replaced.

## Early authorship review

Follow all parents from the [last pre-transition commit](https://github.com/PatrickEleeve/Syngrad/commit/857f58ed4292edef11f6e3db727ce0e45be9a649)
before [6babe032](https://github.com/PatrickEleeve/Syngrad/commit/6babe032552c98820c3d09e2838c9cd925940433).
Counts include merges and overlap across rows. GitHub login mappings, Git author
and committer fields and Co-authored-by trailers were inspected separately.

| Revision | Reachable commits | PatrickEleeve | Claude | Devin | Unlinked local identity |
| --- | ---: | ---: | ---: | ---: | ---: |
| v0.1.0 | 2 | 2 | 0 | 0 | 0 |
| v0.2.0 | 66 | 25 | 41 | 0 | 0 |
| v0.3.0 | 91 | 32 | 59 | 0 | 0 |
| 857f58ed | 564 | 339 | 177 | 27 | 21 |

The unlinked identity used one local address on 2026-10-06. Its 18 ordinary
commits and three merges all credit agents, 18 Claude and three Codex.
[PR 95](https://github.com/PatrickEleeve/Syngrad/pull/95) explicitly attributes
the latter three to Codex. No additional human contributor was identified
from the committer or co-author fields. GitHub's web merge identity was
counted separately from authors. Agent attribution cannot establish the
identity of the local operator, ownership or rights to third-party material.
No license grants have been changed.

To reproduce, use a full clone and run
`git log --format='%H %an %cn %B' 857f58ed` and repeat for each tag.
Use the GitHub commit objects to group aliases by linked account.
Keep raw addresses out of the published report.

## Release findings

| Priority | Evidence | Follow-up |
| --- | --- | --- |
| High | [v0.1.0](https://github.com/PatrickEleeve/Syngrad/releases/tag/v0.1.0), [v0.2.0](https://github.com/PatrickEleeve/Syngrad/releases/tag/v0.2.0) and [v0.3.0](https://github.com/PatrickEleeve/Syngrad/releases/tag/v0.3.0) declare MIT in the workspace, inherited by the node. No standalone LICENSE in these source archives. The latter two distributed node binaries. | Reconstruct each build's linked dependency graph and contributor authority. Preserve old tags. Once ownership and applicable terms are established, supplement each download page with accurate notices and corresponding source instructions. Do not assume the later GPL designation applies retroactively. |
| High | [6babe032](https://github.com/PatrickEleeve/Syngrad/commit/6babe032552c98820c3d09e2838c9cd925940433) changed license metadata to Apache-2.0 and GPL-3.0-or-later for the node. Release descriptions inspected did not identify the node's license. | Keep prior notices and establish the basis for the transition, including contributions made before it. Do not market the whole tree as Apache-only. For [v0.5.0](https://github.com/PatrickEleeve/Syngrad/releases/tag/v0.5.0) verify access to matching source and build inputs under [GPL section 6](https://www.gnu.org/licenses/gpl-3.0.html#section6). Future notes link the exact source revision. |
| High | Six v0.3.0 and fifteen v0.5.0 native privacy wheels lacked paths containing LICENSE or NOTICE. The v0.5.0 universal wheel carried only the private Substrate LICENSE under those names. | Preserve released bytes. Verify linked libraries and supply missing attribution with affected downloads. New builds include project license files and check wheel contents. |
| Medium | Vendor READMEs record changes at directory level. Seven Python files differ from upstream and the Apache sp-wasm-interface manifest is patched. | Added individual change notices under [Apache section 4](https://www.apache.org/licenses/LICENSE-2.0#redistribution). Preserve these on refresh. |
| Open | Node image previously copied the executable without an explicit project license bundle. | Include component texts and the MIT notices. Check actual image layers, corresponding source access and all linked notices before distribution. |

These are evidence gaps, not findings of infringement. The release owner should
record artifact-specific dispositions before redistributing affected builds.
No historical asset or tag was changed.

## Provenance and coverage

All nine original Rust vendor archives matched the SHA-256 values in
[chain/vendor](../chain/vendor/README.md). Six libp2p-family crates, litep2p,
sc-executor-wasmtime and sp-wasm-interface were compared. All nine Cargo
manifests differ. Other differences affect libp2p src/lib.rs, mDNS behaviour,
identify generated structs and litep2p source, schemas and README. The retained
executor and Wasm-interface Rust code matched. The upstream Python wheel
matched the [recorded hash](../fl/flchain_fl/_substrate/README.md). Of 20 retained
Python modules, seven differed before adding notices. No omitted original
copyright line was identified in the compared modified files. Preserve the
[MIT terms](https://opensource.org/license/mit) with redistributed copies.

The base inventory covers 956 registry crates, 229 Python name/version pairs
and ten source copies. All 956 Cargo archives matched Cargo.lock before reading
their manifests. The Python set combines fl/uv.lock, the three Docker locks and
the experiment lock. It includes optional, development and platform variants.
Read the [ledger](../compliance/licenses.tsv) with the [review queue](../compliance/review.tsv).
The 238 queue entries include 237 declarations needing interpretation and one
unknown. Counts do not imply 238 violations or that all packages are shipped.

### Classpath

36 registry crates and the patched executor declare GPL-3.0-or-later WITH
Classpath-exception-2.0. Preserve component terms and review modifications,
linkage and source delivery. The node's own GPL declaration contains no such exception.

### Copyleft

Inspect psycopg and psycopg-binary (LGPL), certifi, tqdm, pathspec, hypothesis,
attohttpc, option-ext and webpki-roots (MPL or compound terms). Check actual
distribution, modified files and replacement/source requirements by target.

### Accelerators

Fourteen NVIDIA coordinates have proprietary declarations or EULA evidence.
For nvidia-nccl-cu13, nvidia-cudnn-cu13 and nvidia-nvshmem-cu13 the wheel metadata
supplied the declaration. The nvidia-cuda-runtime Linux wheel contained an EULA.
cuda-toolkit 13.0.3.0 remains UNKNOWN. Its universal wheel had no license-named
file and its PyPI fields were uninformative. Inspect NVIDIA terms for each actual
redistributable and exclude unresolved payloads. A metapackage and its binaries
can have different terms.

### Compound

Review AND obligations separately. Record the selected OR branch, including
legacy Cargo slash alternatives. The CPU torch 2.13.0+cpu declaration came
from installed Linux wheel metadata. Check the additional bundled texts.

### Additional

Review Unicode, LLVM exception, Zlib and other nonstandard declarations against
the shipped artifact. Do not infer an exception for unrelated components.

### Metadata

PyPI expression, abbreviated free text or classifiers are evidence only.
Missing fields were supplemented by inspecting wheel licenses for mypy-extensions
1.1.0, fsspec 2026.7.0 and smoldot-light 0.1.0 (one Windows wheel). Confirm
each published platform. Review [build inputs](../compliance/build-inputs.tsv)
separately, including build tools, base images and packages installed by scripts.
The ledger cannot establish the licenses of future model weights, datasets,
system packages or downloaded tools. No Psyche, Prime DiLoCo or Hivemind
dependency was identified in the audited locks.
