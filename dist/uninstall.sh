#!/usr/bin/env bash
#
# Remove the Redoubt local service installed by dist/install.sh. Stops and unloads the
# LaunchAgent and deletes the installed binaries and plist. Leaves your learned baseline
# (~/.redoubt/baseline.json) in place unless you pass --purge.
#
# Usage:
#   ./dist/uninstall.sh            # stop + remove service and binaries
#   ./dist/uninstall.sh --purge    # also delete ~/.redoubt (baseline, logs, socket)
set -euo pipefail

LABEL="com.redoubt.redoubtd"
BIN_DIR="$HOME/.local/bin"
PLIST="$HOME/Library/LaunchAgents/${LABEL}.plist"
PURGE=0

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

echo "==> Stopping and unloading the service"
launchctl unload "$PLIST" 2>/dev/null || true

echo "==> Removing files"
rm -f "$PLIST" "$BIN_DIR/redoubtd" "$BIN_DIR/redoubtctl"

if [[ "$PURGE" == "1" ]]; then
  echo "==> Purging ~/.redoubt (baseline, logs, socket)"
  rm -rf "$HOME/.redoubt"
else
  echo "    Kept ~/.redoubt (learned baseline). Pass --purge to delete it."
fi

echo "==> Redoubt uninstalled."
