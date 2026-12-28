# Host selling

[Design overview](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

Activation records service_start or cleanup failures in its certification journal.
The installer leaves selling alone. Maintenance blocks work with maintenance.json
and advertises draining until resume. Owner pauses remain on disk.

The first posture read after upgrade migrates legacy activation guards. Heartbeats
report the resulting state to Plane. November pauses labeled owner cannot be
distinguished from a human request. Check with the owner before using
`hypermesh-host sell status` and, if the owner wants to sell,
`hypermesh-host sell resume` on the host. A restart alone preserves that pause.

Failed compact and Path B job results carry a bounded unbenchable_reason
code. Plane uses the latest result, so a successful retry clears the indicator.
The separate sustained endpoint keeps its existing wire format.
