#!/usr/bin/env bash
set -euo pipefail

# Run Redoubt's development checks on this machine. This script does not contact
# GitHub Actions, deploy artifacts, or require a paid service.
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

./scripts/guard-no-hosted-ci.sh --all
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
