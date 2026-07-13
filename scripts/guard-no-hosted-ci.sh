#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

mode="${1:---all}"
case "$mode" in
  --all)
    candidates="$({ git ls-files; git ls-files --others --exclude-standard; } | sort -u)"
    ;;
  --staged)
    candidates="$(git diff --cached --name-only --diff-filter=ACMR)"
    ;;
  *)
    echo "usage: $0 [--all|--staged]" >&2
    exit 2
    ;;
esac

forbidden="$(printf '%s\n' "$candidates" | grep -E \
  '^(\.github/workflows/|\.circleci/|\.buildkite/|\.gitlab-ci\.yml$|azure-pipelines\.yml$|Jenkinsfile$|\.drone\.yml$|bitbucket-pipelines\.yml$)' || true)"

if [[ -n "$forbidden" ]]; then
  {
    echo "Hosted CI is prohibited in Redoubt. Remove these files:"
    printf '  %s\n' $forbidden
    echo "Run ./scripts/check-local.sh instead."
    echo "See docs/12-local-verification-checklist.md."
  } >&2
  exit 1
fi

echo "No hosted-CI configuration found."
