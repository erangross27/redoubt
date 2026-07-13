#!/usr/bin/env bash
#
# Install Redoubt as a per-user systemd service on Linux — no root, no payment. It runs under your
# own login session (a systemd *user* unit), so it needs no sudo and touches nothing outside your
# home directory. Lingering is enabled so it keeps running even when you're not logged in.
#
# Usage:
#   ./dist/linux/install.sh              # install in the safe MONITOR mode (advisory only)
#   ./dist/linux/install.sh --enforce    # install in ENFORCE mode (brain autonomously kills)
#
# Works two ways: from a release tarball (uses the prebuilt binaries beside this script) or from a
# source checkout (builds with cargo). Re-run any time to upgrade; it reloads the service in place.
set -euo pipefail

BIN_DIR="$HOME/.local/bin"
UNIT_DIR="$HOME/.config/systemd/user"
UNIT="$UNIT_DIR/redoubtd.service"
ENFORCE=0

for arg in "$@"; do
  case "$arg" in
    --enforce) ENFORCE=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Resolve the binaries: prefer prebuilt ones beside this script, else build from source.
if [[ -x "$SCRIPT_DIR/redoubtd" && -x "$SCRIPT_DIR/redoubtctl" ]]; then
  echo "==> Using prebuilt binaries from $SCRIPT_DIR"
  DAEMON_SRC="$SCRIPT_DIR/redoubtd"; CTL_SRC="$SCRIPT_DIR/redoubtctl"
elif command -v cargo >/dev/null 2>&1 && [[ -f "$SCRIPT_DIR/../../Cargo.toml" ]]; then
  echo "==> Building release binaries (cargo build --release)"
  ( cd "$SCRIPT_DIR/../.." && cargo build --release -p redoubt-daemon -p redoubtctl )
  DAEMON_SRC="$SCRIPT_DIR/../../target/release/redoubtd"
  CTL_SRC="$SCRIPT_DIR/../../target/release/redoubtctl"
else
  echo "error: no prebuilt binaries beside this script and cargo is unavailable to build them." >&2
  exit 1
fi

echo "==> Installing binaries to $BIN_DIR"
mkdir -p "$BIN_DIR" "$HOME/.redoubt" "$UNIT_DIR"
install -m 0755 "$DAEMON_SRC" "$BIN_DIR/redoubtd"
install -m 0755 "$CTL_SRC" "$BIN_DIR/redoubtctl"

echo "==> Writing systemd user unit → $UNIT"
ENFORCE_LINE=""
if [[ "$ENFORCE" == "1" ]]; then
  ENFORCE_LINE="Environment=REDOUBT_ENFORCE=1"
  echo "    mode: ENFORCE (Redoubt will autonomously kill processes it confidently denies)"
else
  echo "    mode: MONITOR (advisory only — flip later with: redoubtctl mode enforce)"
fi

cat > "$UNIT" <<UNIT_EOF
[Unit]
Description=Redoubt endpoint defense daemon
Documentation=https://github.com/erangross27/redoubt
After=network.target

[Service]
Type=simple
ExecStart=%h/.local/bin/redoubtd
Restart=always
RestartSec=2
Environment=RUST_LOG=info
${ENFORCE_LINE}

[Install]
WantedBy=default.target
UNIT_EOF

echo "==> Enabling lingering (so it runs even when you're logged out)"
loginctl enable-linger "$USER" 2>/dev/null || echo "    (could not enable lingering — the service still runs while you're logged in)"

echo "==> Loading and starting the service"
systemctl --user daemon-reload
systemctl --user enable --now redoubtd.service

sleep 1
echo "==> Running post-install health check"
"$BIN_DIR/redoubtctl" doctor
echo
echo "==> Redoubt installed and running."
echo "    Status:   $BIN_DIR/redoubtctl status"
echo "    Live log: journalctl --user -u redoubtd -f"
echo "    Enforce:  $BIN_DIR/redoubtctl mode enforce      (autonomous kill)"
echo "    Remove:   $SCRIPT_DIR/uninstall.sh"
echo
if ! echo "$PATH" | tr ':' '\n' | grep -qx "$BIN_DIR"; then
  echo "Note: $BIN_DIR is not on your PATH. Add it, or call the binaries by full path."
fi
