# ADR 0083: bounded immutable checkpoint read recovery

Status: implemented; network evidence scope is recorded separately.

A transient TCP cut during a v2 checkpoint response previously aborted collection.
`HTTPResponse.read(limit)` can return a truncated body without raising, so a
transport failure also appeared as malformed JSON. This penalizes slow or
intermittent paths without improving training verification.

Retry only immutable manifest/read requests on connection failure, timeout or
proven HTTP truncation. Share three retries across the whole collection, retain
the same task/member/offset, and recheck the original lease and coordinator fence
before and after requests. Existing chunk and whole-member hashes are unchanged.
An expired lease, lost fence, bad certificate, HTTP rejection, complete malformed
response or hash mismatch must still stop collection. A partially collected
candidate is not a completed or verified checkpoint and cannot authorize payment.

Do not retry launches, settlement mutations or signed receipts with this helper.
Do not enlarge numeric tolerances, renew leases locally, accept an unreviewed
network because bandwidth fits, or give each chunk an independent retry budget.
An unlimited retry loop can consume the funded lease without converging.

There is no wire, signature, receipt, proof-domain, runtime or storage change.
No protocol/spec bump is needed. Tests cover real encrypted TCP interruption,
bounded retries and permission/expiry races. NAT/netem probes remain emulation;
real-chain tests and physical household qualifications are separate evidence.
