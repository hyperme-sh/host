# Assigned editor prompt bridge

The root-owned bridge configuration may include `machine_prompt` with the existing
`bot_id`, `assignment_id`, `session_id`, `organization_id`, plus `workspace`,
`socket` (the root-private Conductor socket), `class`, `destination` and
`max_output_tokens`. This selects an already enrolled owner host and assigned
interactive bot. It does not create consent or assignment. `base` and the
Conductor executable remain protected bridge configuration.

The configured non-root UID can request `/machine-context`. The bridge gets a
current Plane fact through Conductor and returns only identity and configured
routing metadata. Visor independently checks its local active session and project.
The signed-in owner then commits the exact prompt digest to Plane's owner-prompt
endpoint. Only afterward does Visor submit those bytes to `/machine-prompt`.
The bridge refuses another identity, route or output limit and injects its private
machine credential over stdin. Conductor verifies the owner task before AIuditor
and provider dispatch. No owner token, machine credential or private key reaches
the editor. Owner authorization cannot be replaced with machine context alone.

Conductor operations are bounded to five minutes; the bridge allows brief transport overhead. Disconnect cancels the child request;
unknown outcomes are not retried. Local pause, current heartbeat, task cancellation
and assignment revocation remain enforced by their owners. These endpoints use
the existing private UID-checked socket and initially support the Linux host bridge.

Unit contracts cover peer identity, exact-byte preservation, credential containment
and configured route refusal. This adapter supports Visor #219 / hypermesh-vscode #9.

## Assigned browser grant

The configured non-root peer can POST to `/browser-grant` on the same private
socket. Use the assigned machine binding from `/machine-context` and the
committed task selectors. The body has `version` (1), `tenant_id`, `device_id`,
`bot_id`, `assignment_id`, `session_id`, `project_id`, `task_id`, `delivery_id`,
`grant_id`, and `worker_generation`.

Omit `browser_action` to inspect the assigned session. Before sending browser
input, include `browser_action` with `browser_session_id`, exact HTTPS
`origin`, and `action` (`navigate` or `read_text`). The bridge runs
Conductor's `worker-grant` command against its configured Plane origin for each
request. It checks the echoed task binding and configured workspace and passes
the browser-only reply to Visor. The machine credential stays in Host and
Conductor's private command input.

The reply echoes the selectors and adds `state` (`active`), `expires_at_ms`,
`grant_expires_at_ms`, and `browser` with its `browser_session_id`,
`allowed_origins`, and `actions`. Refusal or loss of authority stops input.
Use the short `expires_at_ms` deadline even if the original grant lasts longer.
An older Conductor binary without the command returns unavailable through Host.
