# Metal runtime publication

[Host design](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

The Llama runtime workflow builds native ARM64 llama-bench and llama-server
from the same pinned upstream revision as Linux. It embeds the Metal library,
checks each executable locally on a macOS runner and attests both files.
The channel signer verifies the build source before signing the executable
digest together with its role and channel. A rerun reuses the release files.

For the selected release, keep the binary and its matching .test.sig or
.prod.sig file together. Host checks the executable pin from Plane, the
signature with installed update trust, and the arm64 Mach-O header before
certification. Historical runtime binaries without a matching signature need
replacement and an updated Plane pin before they can run. This change does
not establish a hardware performance baseline or start a native server.
