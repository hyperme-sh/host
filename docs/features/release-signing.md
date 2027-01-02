# Channel signing

[Host design](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

Main signs TEST agent and runtime builds with the TEST-only key. The production
publisher retains the original release key. Both verify the imported primary
fingerprint against the selected channel before signing. The dedicated vault
and TEST secret name come from Infra repository settings.

After publishing the production Host channel and signed assets, the signer
marks the versioned GitHub release stable and Latest. A retry can set both
flags without adding a second promotion note. TEST builds remain prereleases.

Runtime promotion targets the selected existing vX.Y.Z tag and checks its
commit against main before login. The production signer and ACR mirror both
require the tag identity and an immutable reusable workflow revision.
Infra binds each workflow SHA in the Azure credential. A main dispatch alone cannot use the production signing material.

The standalone bootstrap selects its bundled key by channel. Installed
production agents retain their current trust. Existing TEST agents need
the TEST public key and fingerprint provisioned through trusted setup before
accepting the new channel. Never obtain that trust from a release being verified.

The TEST runtime workflow signs the GHCR image identities and records its
channel checkpoint before advancing the ACR mirror. Infra pulls updates
under R20. Host requires no cross-repository dispatch credential.

## Managed TEST lab profiles

The signed updater recognizes the host-health executable at
`/usr/local/lib/host-health/hypermesh-agent-test` with a TEST enrollment under
`/var/lib/hypermesh-test/<uuid>` (also `/private/var/lib/hypermesh-test/<uuid>`
on macOS). Linux restarts `hypermesh-agent-test.service`. macOS restarts
`system/com.fyberlabs.hypermesh-agent-test`. The update and rollback paths
use the same local service selection. The standard agent remains separate.

Older managed agents that report "no restart for the installed profile"
need one signed build containing this change staged through the existing
host-health procedure. Follow the idle profile and owner checks there.
Keep the TEST signer and fingerprint configured for subsequent updates.
