# Dependency intake decisions

Review scope on 2026-12-29 covers exact package versions used as build or
runtime inputs. It does not authorize shipping every library from an optional
environment. Use the [review queue](../compliance/review.tsv) for the original
declaration and the [evidence ledger](../compliance/evidence.tsv) for each
decision. Join on ecosystem, package and version.

The remaining evidence columns are SHA-256 of the referenced response, URL,
evidence type, inspected location or first two matching names plus remaining
count, selected terms or handling, and rule below. Checksums for Cargo archives
match Cargo.lock or the vendor manifest. PyPI wheels and source archives
were checked against registry digests. A METADATA digest covers the sidecar
only. One representative distribution per Python version was examined, so
recheck bundled code on every shipping platform. Keep upstream notices even
when choosing one branch of an alternative. Compound grants apply together.

### retain
Keep the indicated license, original attribution and disclaimer. For Apache
carry relevant NOTICE entries, identify changes and preserve applicable patent
and attribution notices. Where the upstream declaration offers alternatives,
the ledger identifies the selected branch. The legacy array-bytes slash
declaration is backed by the packaged LICENSE-APACHE2. Retain cffi's MIT-0
text and check file exceptions.

### classpath
Keep GPL terms, exception and notices with these components. Provide applicable
corresponding source and changes. Review independent module boundaries under
the [exception](https://spdx.org/licenses/Classpath-exception-2.0.html).
The node's own GPL designation remains separate.

### llvm
Preserve Apache-2.0 and the [LLVM exception](https://spdx.org/licenses/LLVM-exception.html).
Do not assume the exception extends to unrelated files.

### unicode
Retain Unicode copyright and permission notices with software or accompanying
documentation. Check any additional data terms.

### dedication
CC0-1.0. Preserve provenance and separate component notices.

### zlib
Retain the notice in source, mark altered versions and represent origin accurately.

### combined
Retain all component texts. In particular multiaddr and uvloop ship both
MIT and Apache files, python-dateutil distinguishes earlier BSD contributions,
SymPy includes latex2sympy, and PyCryptodome separates public domain portions
from BSD-2-Clause. Preserve greenlet's PSF text and regex's CPython terms.

### mpl
For distributed covered files make their source including modifications
available, tell recipients where to find it and preserve notices.
Carry tqdm's MIT portion too. See [MPL section 3](https://www.mozilla.org/en-US/MPL/2.0/).

### lgpl
Keep psycopg separately replaceable. For bundled deployments, verify LGPL/GPL
texts, library source, replacement or relinking, reverse engineering rights
and native library terms before shipment. See [LGPL section 4](https://spdx.org/licenses/LGPL-3.0-only.html).

### notice
Keep s3transfer's NOTICE.txt. The sampled tokenizers wheel lacked a license
file. Carry its Apache text from the same version's source distribution.

### native
Retain all platform-specific subcomponent notices including BLAS and compiler
runtime notices where present. For torch and triton the checks here cover
metadata only. Audit native linkage and exact wheels before bundling.

### win32
Preserve all pywin32 component terms. The sampled Windows wheel includes
adodbapi/license.txt (LGPL 2.1 text), Pythonwin, IDLE, Scintilla and MAPI
notices. Do not treat its top-level PSF label as blanket permission.

### vendor
Do not bundle by default. Verify the exact component, platform, notices and
allowed redistribution list under the version-specific NVIDIA agreement
before redistributing. A proprietary marker is not an open source grant.
See [NVIDIA terms](https://docs.nvidia.com/cuda/eula/index.html).

### nvtx
The inspected NVTX package contains Apache-2.0. Retain it and review any
additional native files separately. No inference about other CUDA packages.

### unresolved
cuda-toolkit 13.0.3.0 has no useful PyPI license field, no published source
archive in the inspected listing and no license-named file in the universal
wheel. Do not redistribute that wheel without further evidence. Keep the
optional environment distinct from artifacts shipped by Syngrad.
