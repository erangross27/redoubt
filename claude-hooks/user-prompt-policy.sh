#!/usr/bin/env bash
set -euo pipefail

cat <<'EOF'
REDOUBT STANDING POLICY — NO HOSTED CI

Before modifying this repository:
1. Search MCP memory for: "Redoubt no hosted CI local verification checklist".
2. Load checklist memory 6a54eca240ff9e7774f4022b and read
   docs/12-local-verification-checklist.md.
3. Do not create or restore .github/workflows, another hosted-CI manifest, GitHub Actions,
   automated release workflows, or GitHub Pages.
4. Use ./scripts/check-local.sh for all verification.
5. Before committing, run ./scripts/guard-no-hosted-ci.sh --staged.

Only an explicit user request in the current conversation may reverse the policy. A reversal must
update AGENTS.md, the hooks, the checklist, and both MCP/Codex memory together.
EOF
