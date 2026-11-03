# ADR 0073 — CPU/Gloo execution and communication deadlines

An amd64 workload can run inside an emulated container on an ARM Docker daemon.
The funded OCI rank executor also checks the native daemon and image architecture.
Operators need this check before reserving resources. `--check-executor` inspects
the local Unix socket used by that executor and the installed immutable image.
A funded launch performs the same check for both nodes.

A two-step Gloo job on a WSL host and an emulated x86 Linux guest on a Mac mini
expired under a 60-second execution window. An unfunded measurement with a longer
outer window and the original 60-second communication limit took approximately
95–100 seconds and produced both ranks' checkpoint state. The original expiry
remains part of the acceptance record.

For CPU/Gloo DDP, a new manifest may include `collective_timeout_seconds` in
`distributed`. The limit is an integer from 5 seconds through the total
`timeout_seconds`. Rendezvous additionally honors the remaining lease. The
controller and OCI executor continue to supervise the full execution window.
Omitting the field gives existing workloads their previous timing behavior.
A caller cannot use the new field to extend an existing deadline or lease.

Increasing every timeout would increase how long a failed collective can hold
resources. A separate, bounded wait permits a measured cold-start allowance and
retains the chosen failure detection time. Both values participate in workload
and budget binding. Completion still requires all ranks and the checkpoint to
pass the existing collection checks. A payable verdict requires a verifier for
the exact funded workload and policy.
