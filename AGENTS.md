# hyperme-sh/host contributor guidance

Standing operating rules live in [FyberLabs/infra `AGENTS.md`](https://github.com/FyberLabs/infra/blob/main/AGENTS.md). Design, architecture, and the public roadmap live in [hyperme-sh/docs](https://github.com/hyperme-sh/docs). Durable feature behavior belongs in this repo under `docs/features/<slug>.md`, updated in the same PR as the code ([infra R56](https://github.com/FyberLabs/infra/blob/main/AGENTS.md)).

## Repo-local CI boundary

On pull requests, run and report unit and contract tests only. Integration and full-flow suites run in CI nightly batches against `main`, not by hand on hosts or shared VMs.

Close the issue when its PR merges with green CI. Nightly failures on closed work get a new issue.

## Host release lines

Host and visor keep a separate release cycle from hypermesh service packages. Do not advance package version lines, create or move Git tags, or publish releases without the owner's explicit authorization for that exact action.

Use immutable `sha-<revision>` registry tags and `:latest` only on the current `main` tip for container images published from this repo. The TEST runtime publisher also names the amd64 Vulkan variant `vX.Y.Z-vulkan.<workflow-run-number>` in the signed manifest. This backend tag is distinct from the base image, and retries retain the same workflow run number. Do not publish `:test` or `:prod` container aliases.

## Scope

Change only files in this repository. New Azure or cloud resource types need an approved design note before implementation; declare resources in Terraform in `FyberLabs/infra`.

## Work-item claims

Before pushing to or reworking a pull request or issue, claim it with the `claimed` label and one `<!-- agent-claim:v1 ... -->` comment ([infra R4](https://github.com/FyberLabs/infra/blob/main/AGENTS.md)).