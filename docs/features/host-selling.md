# Host selling

[Design overview](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

Enrollment records an explicit `selling` posture in `sell.json`. The agent no
longer produces or stores `sell_state` `n/a`; on read it migrates any legacy
`n/a` file to `selling` before heartbeats or job results. Owners pause or resume
through the owner socket or CLI; the installer leaves selling alone unless the
owner requests a pause. Maintenance blocks work with `maintenance.json` and
advertises `draining` until resume.

The first posture read after upgrade also migrates legacy activation guards.
Heartbeats report the resulting state to Plane. November pauses labeled owner
cannot be distinguished from a human request. Check with the owner before using
`hypermesh-host sell status` and, if the owner wants to sell,
`hypermesh-host sell resume` on the host. A restart alone preserves that pause.

Failed compact and Path B job results carry a bounded unbenchable_reason
code. Plane uses the latest result, so a successful retry clears the indicator.
The separate sustained endpoint keeps its existing wire format.

The local owner status backend matches the host image label in the heartbeat log. It describes the default backend of the installed binary. Use measured job results to identify the runtime used for a benchmark.

The optional owner status field `heartbeat` reports Plane's `accepted_at`
and `certification_state` for this device within the last two minutes.
It is omitted before a matching response, after expiry, or for an unknown
verdict. Local selling posture and endpoint reachability remain independent.
