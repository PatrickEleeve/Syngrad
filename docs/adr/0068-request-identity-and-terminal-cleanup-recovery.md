# ADR 0068: request identity, terminal cleanup and native runtime isolation

Status: corrections within the unreleased runtime 51 / FL envelope 12 bundle;
no Rust interface change, production activation or CI acceptance claim.

## Invariants and threat model

A completed API request must always replay its original response. Two different
payloads cannot acquire the same tenant/route/request ID merely because they
address different jobs or units. A crash after control authorization drains must
not strand terminal resource, validation-service or artifact obligations. Cleanup
must retain the exact reservation and generation even after authorization is
empty or another generation becomes discoverable.

The adversary can reuse a request ID across jobs, interleave API processes, and
interrupt validation, broadcast or cleanup. Dependency imports can differ between
a parent process and the actual native-rank runtime. Unknown transaction results,
unavailable finality and dependency failures remain infrastructure conditions;
they do not authorize another broadcast, computation verification or worker FAIL.

## Global idempotency identity and logical admission

The global request identity is `(tenant, route, client_request_id)`. Logical
admission remains separately scoped to `(tenant, job, unit)`. Acquire both claims
in the same short `BEGIN IMMEDIATE` API-journal transaction. The additive
`api_request_claims` table stores the global fingerprint, owner token and phase;
a different fingerprint conflicts before external validation or reservation.

External validation still runs without a held database writer lock. Registration
rechecks the global fingerprint and token, the logical claim token and any
existing `api_requests` fingerprint/response. `INSERT OR IGNORE` cannot establish
ownership. Completing a response requires the same global ownership and can fill
only a NULL response; an already completed response remains immutable. Exact
checking retries fence former validators through both tokens. Validation or
registration failure rejects only the caller's owned checking claims.

An exact retry of `broadcast_intent` retains the original sender identity and
performs finalized reconciliation only. Legacy pending `api_requests` without a
new claim registry are also recovery-only; absence of a registry does not prove
that no transaction was sent. Unknown outcomes never authorize rebroadcast.
These rules supplement ADR0067's strict generation ordering and all-history
rights checks rather than replacing them.

## Terminal cleanup uses a durable exact scope

Before draining authorization, commit a fenced cleanup intent to
`service_terminal_cleanups`, keyed by `(reservation_id, generation)`. Its full
immutable binding/specification snapshot and fingerprint identify the work to
recover; they are not proof that financial rights ended. Intent state is
`pending` or `done`, with durable visit counts and exception-type-only errors.

Keep settlement identity selection separate from new execution selection.
`_settlement_binding()` first uses the persistent workflow scope;
`_binding_for_scope()` resolves that exact reservation/generation even when
control authorization is empty and the chain contract is terminal. The
unique-live-contract check remains mandatory for new execution. Legacy cleanup
without an intent may recover from an exact queue scope and durable admission
binding; it cannot guess the greatest generation or invent missing ownership.

`_finish_terminal_cleanup()` obtains a fresh finalized observation of the exact
binding and requires terminal, extinguished payment rights, with no pending
payment or accepted future receipt. It rechecks coordinator fencing before
acting. `drain_unit(expected_reservation_id=..., expected_generation=...)` clears
only matching authorization. Resource release, service-slot release and artifact
obligation closure are idempotent and scoped to the old reservation. A new
generation's running attempt does not block release of a distinct old resource
lease, and old cleanup cannot drain that new authorization or reset its queue.

`poll_terminal_cleanups()` runs before admission polling, revisits pending work
even when its financial queue is already settled, increments visits under the
fence before external RPC, and isolates individual failures. Artifact cleanup
returning `False` means related evidence duties remain: the intent stays
`pending`. Only completed evidence cleanup marks it `done`; financial queue
settlement may precede that point. Other obligations, retention deadlines and
safety grace remain authoritative. Interrupting any release step therefore leaves
an exact identity for subsequent recovery, rather than requiring a live contract
or repeating computation/payment.

## Native interpreter runtime-library boundary

Keep the restricted native-rank import environment, but derive the selected
interpreter's required runtime-library directories explicitly rather than copying
ambient loader variables. `native_python_runtime_library_dirs()` applies only
when the selected executable is the same file as the current interpreter. It
recognizes the loaded `INSTSONAME` libpython and accepts only its actual parent
directory inside the resolved `sys.base_prefix/lib` or
`sys.base_exec_prefix/lib` subtree, including an installed multiarch subdirectory.
An observed library outside those roots fails closed. Where loaded mappings are
unavailable, no directory is invented. A different interpreter binary needs its
own correct loader installation; it cannot inherit the current process's library.

`native_rank_environment()` removes ambient `LD_LIBRARY_PATH` and `LD_PRELOAD`,
then constructs `LD_LIBRARY_PATH` only from those verified directories. Parent
`PYTHONPATH` and user-site packages remain excluded. Native rank launches and
preflight use the same resulting environment; OCI dependencies remain inside the
pinned image and receive no host runtime-library paths.

Before importing Torch, bounded parent/child diagnostics record the executable,
prefix/base prefixes, import path, Torch/NumPy module specifications and mapped
libpython. Preflight imports both dependencies and checks the real uint8
Torch-to-NumPy byte bridge used by distributed gathering and checkpoint
serialization; a successful Torch import alone is insufficient. Successful preflight retains diagnostics in `native-python.json`;
failure includes bounded diagnostics without dumping the process environment.
A shared-Python executable can select a different runtime library and installation
prefix under a changed loader environment, so matching executable paths alone is
insufficient. The implementation's controlled local causal fixture does not
prove that a remote CI failure has that same cause. Remote CI import diagnosis
and successful CI execution remain separate evidence requirements.

CI uses fresh per-job virtual environments and `--no-user` installation;
the privacy wheel is built for and installed into that same job interpreter.
The Torch extra and CI explicitly require NumPy 2.3.5, matching the pinned CPU
image. A clean-install experiment exposed this required dependency after the
old preflight passed; installing it and exercising the actual byte bridge are
part of dependency acceptance, not an optional test skip.

## Rejected shortcuts and compatibility

A logical-unit lock cannot own a global request key. Silently ignoring a request
insert conflict and later updating by key alone can corrupt a successful response.
A NULL authorization cannot prove that terminal cleanup finished, while selecting
the largest generation would change the identity being cleaned. Copying every
parent loader or import variable would relax the execution boundary rather than
verify the selected interpreter's installation.

Retain runtime spec51 and FL12. These corrections add local journal/recovery state
and native execution checks; they do not change Rust code, runtime storage,
dispatch indices, JobSpec v1 or native quote/receipt bytes. Preserve old journals
and reservation history for reconciliation rather than resetting ambiguous state.
No production activation, deployment, migration or hardware qualification is
implied. The previously closed PR #133 findings are not reopened or expanded.

## Evidence boundaries

The `b8b2d79` normal readmission record covers one resident loop discovering and
executing an API-accepted replacement without manual preparation. It does not
cover a crash after `drain_unit()` commits, and cannot establish terminal cleanup
recovery. A dependency preflight that refuses launch establishes a diagnostic
boundary, not a successful training run or a completed pytest job. Failure to
import Torch does not by itself identify which runtime-library or installation
prefix difference caused the failure.

This ADR introduces no test-count or CI-pass claim. Relevant validation must
separately exercise competing global request identities, interruptions between
each terminal release step, exact-scope replay after a newer admission, and the
actual native interpreter/environment. Current execution evidence and coverage
are maintained separately from this decision record.
