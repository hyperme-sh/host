# Benchmark runtime selection

[Plane handoff](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

Plane supplies the catalog ID, model hash, backend and runtime image for
certification. The Jetson TEST channel is ghcr.io/hyperme-sh/llama-runtime:latest.
Use the resolved signed digest for a sustained job. Host has no local catalog
pack or tag lookup. Thor and Dragon Q8B are detected separately and remain
pending physical qualification.
Dragon Q8B uses the Linux ARM64 CPU profile even when Vulkan is detected.

## Runtime publication lookup

Before starting a lease or benchmark, Host retries a publication metadata GET
once after 250 ms on HTTP 502, 503 or 504 without a Retry-After header.
Cancellation stops the wait. A second failure, an explicit backoff, a denied
request or an invalid response stops admission. The same signature, digest
and rollback checks apply after a retry.

## Assignment polling

Plane can restrict a Host to recertification while no assignment is
dispatchable. Host logs this specific response at debug level and waits
for its next poll. It does not mark a heartbeat or certification successful.
Other denials remain errors. On HTTP 502 or HTTP 503 with a one-second
Retry-After (Plane database admission busy), the agent waits one second and
retries the job GET once for the same device. Cancellation stops the wait.
Both responses share one retry. Other 503 responses go back to normal polling.
This retry never repeats workload execution or result submission.

### Managed Halo reboot diagnostics

The owner status endpoint reports the running build number alongside a bounded
`reboot_reason`. Compare it with the signed release channel before attributing
a failure to the current release. A build number alone does not attest a signature.
`os_reboot_required` indicates an OS marker and requires separate maintenance
authority. A missing checkpoint can be normal before the first hold and supplies
no clearance. Invalid state, the same boot, unknown occupancy, pending work,
maintenance or unavailable Vulkan resources prevent verification.

After a changed boot, `waiting_certification` requires a fresh environment-bound
Plane verdict. Automatic native collection still needs provisioned reviewed
inputs and a matching registration. A verified checkpoint reports explicit
readiness on the next heartbeat. No diagnostic reboots a host or deletes state.

For the two synthetic TEST slots the signed machine context uses the enrolled
device as request ID. No browser journal is created. The provisioned
`native-certification.json` keeps the existing absolute model and runtime
paths. Its `registration_plan_sha256` binds the public scope by hashing the
Plane origin, tenant UUID, device UUID and lowercase host alias in that order,
joined by LF with no trailing newline. This scope digest conveys no approval.
Plane supplies the reviewed pins and checks the machine credential on every
transition. The collector rechecks occupancy, boot and hardware before reporting.

When TEST Plane explicitly reports a missing reference, the automatic machine
client can request the separate first-reference plan for its physical Halo
class. The reviewed native catalog and shape must match. The machine reports
measurements using the same device, tenant and request binding. Manual physical
qualification remains unavailable. Recording the reference does not make the machine ready.
A later pass through automatic certification must independently succeed.

Managed TEST Halos resume automatic plans only for the current software
inventory. A Host update can change the environment hash while the hardware
shape stays the same. In that case Host keeps the old journal and requests
a fresh run, including for first references. A lost response on unchanged
inventory still retries the same run ID. Plane must accept new measurements
before reboot recovery can complete.

### Halo Vulkan driver discovery

The portable image supplies the architecture-qualified RADV manifest for
existing agents. Its build checks the selected Mesa library loads. New agents
prefer the short Mesa filename, falling back to the x86_64 name. Both loader
variables select only RADV. A missing manifest stops launch before inference.
TEST qualification requires accepted signed fleet measurements on both physical
Halo classes. A successful native reference alone does not establish this.
