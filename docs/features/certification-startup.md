# Certification startup diagnostics

Host checks the exact temporary container when resolving its bridge address
and after failed readiness probes, at most once per second during retries.
An exited container ends the wait. A missing inspection during retries leaves
the normal readiness deadline in effect. Cleanup still runs.

| Fleet reason | Observation |
| --- | --- |
| `runtime_exit_N` | Docker reported exit status 0 through 255 before readiness. |
| `runtime_oom` | Docker reported an out-of-memory kill. |
| `runtime_driver_manifest_missing` | Vulkan startup returned the RADV preflight status 78 used by Host #449. |
| `runtime_device_unavailable` | No single usable AMD render node was found. |
| `model_missing` | The pinned model was unavailable before launch. |
| `runtime_not_ready` | Readiness expired without a confirmed exit. |

An exit alone cannot identify a specific library or permission problem.
The owner can compare these startup reasons with `fleet_verifier_rejected`
and `fleet_scorecard_rejected` after measurement. Host does not forward
Docker error text, environment or container output. Workload logging stays off.
