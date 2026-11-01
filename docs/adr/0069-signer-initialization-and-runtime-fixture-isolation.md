# ADR 0069: signer initialization and native runtime fixture isolation

Status: local corrections within the unreleased runtime 51 / FL envelope 12
bundle; no Rust interface change or production activation.

## Invariants and threat model

Processes sharing a provider signing key must share its durable receipt journal.
Their simultaneous first startup must not bypass sign-once protection or fail
immediately on a transient WAL initialization lock. Contention recovery must have
one bounded budget and must not retry identity conflicts, corrupt state or other
infrastructure errors as though they were ordinary locks.

Runtime tests must isolate the import source they claim to test and retain
bounded diagnostics when a subprocess fails. A parent-process import, a missing
fixture report or an unrelated download failure cannot establish that the actual
native rank environment is correct. Infrastructure failures remain inconclusive,
not worker FAIL, computation PASS or permission to sign another receipt.

## Bounded initialization contention recovery

`ReceiptSignerJournal(..., timeout=30)` uses one monotonic contention-retry budget
covering WAL confirmation, synchronous mode, schema initialization and provider
identity binding. The budget must be finite and nonnegative and fit SQLite's
signed millisecond timeout range. Initialization connections use no implicit
SQLite busy wait; only `SQLITE_BUSY` or `SQLITE_LOCKED` result codes trigger
bounded backoff and reopen. On older bindings without result codes, only the
explicit database/table/schema lock messages are treated as contention.

Every failed initialization attempt rolls back an open transaction and closes
its connection before retrying. WAL mode must be confirmed; table creation and
identity binding commit together under `BEGIN IMMEDIATE`. A different provider
key or algorithm fails immediately rather than rebinding the journal. Successful
initialization restores the caller's busy timeout for normal signing transactions.
The existing receipt domain, durable payload intent, two-transaction signing
sequence, conflicting-payload rejection and signature replay behavior do not
change. Increasing a parent's queue timeout is not a replacement for handling
constructor contention.

## Native runtime tests isolate their actual assumptions

The wrong-installation test changes to an empty temporary working directory
before launching `python -c`. It first proves that the selected interpreter and
environment resolve the deliberately wrong package, then requires the existing
production code-origin guard to reject it. Running from `repo/fl` must not let
the real checkout shadow the negative fixture. The production guard is unchanged.

The shared-library fixture obtains CPython's compiled prefix from `CONFIG_ARGS`
when available; a relocated runtime's current prefix is not assumed to be the
compiled library string. It creates two complete private installation prefixes:
a baseline with a usable standard library but no Torch, and a selected prefix
with a usable standard library and real Torch/NumPy. Equal-length substitutions
apply only to private libpython copies; original libraries are not modified. The
launcher RPATH selects baseline by default and its controlled loader environment
selects the other copy. The baseline child must start successfully and report
the exact baseline prefix/library; the fixed child must report the exact selected
prefix/library and pass the actual dependency/NumPy bridge preflight. A failed
child is not accepted as proof of correct isolation.

Every subprocess stage saves bounded stdout/stderr before asserting success,
alongside layout details and original/private library hashes. This removes the
fixture's dependency on an original compiled toolcache directory existing after
relocation. A controlled local reproduction of that layout failure is not proof
that an unavailable historical CI stderr had the identical cause.

## Compatibility and validation boundaries

Retain runtime spec51 and FL12. No Rust code, runtime storage, call indices,
JobSpec bytes or native quote/receipt domains change. Existing journal identity
and signed intents must survive restart; ambiguous state is not reset. These
corrections do not reopen earlier closed compute findings or change production
activation policy.

Validation must synchronize real processes before first journal construction,
exercise both repository working directories for import-source isolation, and
retain failed-stage diagnostics for the shared-runtime fixture. Local training,
finite-value, RDP-accounting and audit-campaign commands are distinct from a
completed remote calibration job. Summary rebuilding should use copied evidence
or confirm that tracked report contents remain unchanged. A cancelled job is not
a completed calibration result; this ADR does not infer why it was cancelled.
A toolchain-download TLS EOF alone is not a wheel-source defect. No workflow
timeout increase or skipped correctness assertion is part of this decision.
