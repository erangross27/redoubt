# Redoubt agent policy

## No hosted CI or GitHub automation

This repository is intentionally local-first. Do not create, restore, or enable hosted CI,
GitHub Actions workflows, automated release workflows, or GitHub Pages.

- Never add files under `.github/workflows/` or another hosted-CI configuration path.
- Never enable GitHub Actions or GitHub Pages for this repository.
- Run `./scripts/check-local.sh` for compilation, tests, linting, policy checks, and audits.
- Before committing, run `./scripts/guard-no-hosted-ci.sh --staged` and follow
  `docs/12-local-verification-checklist.md`.
- At session start, load the MCP memory found by searching for
  `Redoubt no hosted CI local verification checklist` (ID `6a54eca240ff9e7774f4022b`).

Only an explicit user request in the current conversation may reverse this policy. If the user
does reverse it, update this file, both Claude hooks, the checklist, and the MCP/Codex memory in the
same change so the sources never contradict one another.
