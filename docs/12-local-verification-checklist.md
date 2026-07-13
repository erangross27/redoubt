# Local verification and no-hosted-CI checklist

This is the mandatory checklist for every Redoubt change. The repository intentionally does not
use GitHub Actions, GitHub Pages, automated release workflows, or another hosted CI provider.

## Start of work

- [ ] Read `AGENTS.md` and this checklist.
- [ ] Search MCP memory for `Redoubt no hosted CI local verification checklist` and load Redoubt
      checklist memory `6a54eca240ff9e7774f4022b`.
- [ ] Confirm that the user has not explicitly reversed the no-hosted-CI policy in this conversation.

## During implementation

- [ ] Do not create or restore `.github/workflows/`.
- [ ] Do not add CircleCI, GitLab CI, Azure Pipelines, Jenkins, Buildkite, Drone, Bitbucket Pipelines,
      or another hosted-CI manifest.
- [ ] Do not enable GitHub Actions or GitHub Pages.
- [ ] Keep verification local and extend `scripts/check-local.sh` when a new check is needed.
- [ ] Do not describe a local-only check as proof of native behavior on an untested operating system.

## Before commit

- [ ] Run `./scripts/guard-no-hosted-ci.sh --staged`.
- [ ] Run `./scripts/check-local.sh` or document the exact local check that is intentionally narrower.
- [ ] Confirm `git ls-files .github/workflows` prints nothing.
- [ ] Confirm documentation and backlog items do not instruct a future agent to recreate hosted CI.
- [ ] Confirm the repository pre-commit hook is installed with `./scripts/install-hooks.sh`.

## Policy reversal

Only an explicit user request in the current conversation can reverse this policy. If that happens,
update `AGENTS.md`, `claude-hooks/`, this checklist, and the MCP/Codex memory in the same change before
adding any automation. A stale or inferred preference is not sufficient.
