# Channel signing

[Host design](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

Main signs TEST agent and runtime builds with the TEST-only key. The production
publisher retains the original release key. Both verify the imported primary
fingerprint against the selected channel before signing. The dedicated vault
and TEST secret name come from Infra repository settings.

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
