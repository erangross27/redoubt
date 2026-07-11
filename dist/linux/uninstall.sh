#!/usr/bin/env bash
#
# Remove the Redoubt per-user systemd service installed by dist/linux/install.sh. Stops and
# disables the unit and deletes the installed binaries and unit file. Leaves your learned baseline
# (~/.redoubt/baseline.json) in place unless you pass --purge.
#
# Usage:
#   ./dist/linux/uninstall.sh            # stop + remove service and binaries
#   ./dist/linux/uninstall.sh --purge    # also delete ~/.redoubt (baseline, logs)
set -euo pipefail

BIN_DIR="$HOME/.local/bin"
UNIT="$HOME/.config/systemd/user/redoubtd.service"
PURGE=0

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

echo "==> Stopping and disabling the service"
systemctl --user disable --now redoubtd.service 2>/dev/null || true

echo "==> Removing files"
rm -f "$UNIT" "$BIN_DIR/redoubtd" "$BIN_DIR/redoubtctl"
systemctl --user daemon-reload 2>/dev/null || true

if [[ "$PURGE" == "1" ]]; then
  echo "==> Purging ~/.redoubt (baseline, logs)"
  rm -rf "$HOME/.redoubt"
else
  echo "    Kept ~/.redoubt (learned baseline). Pass --purge to delete it."
fi

echo "==> Redoubt uninstalled."
