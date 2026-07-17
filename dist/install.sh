#!/usr/bin/env bash
#
# Install Redoubt as a local, always-on macOS background service — no Apple Developer
# account, no entitlement, no payment. It runs as a per-user LaunchAgent (your login
# session), so it needs no root and touches nothing outside your home directory.
#
# Usage:
#   ./dist/install.sh              # install in the safe MONITOR mode (advisory only)
#   ./dist/install.sh --enforce    # install in ENFORCE mode (brain autonomously kills)
#
# Re-run any time to upgrade to the current build; it reloads the service in place.
set -euo pipefail

LABEL="com.redoubt.redoubtd"
BIN_DIR="$HOME/.local/bin"
PLIST="$HOME/Library/LaunchAgents/${LABEL}.plist"
LOG="$HOME/.redoubt/redoubtd.log"
ENFORCE=0

for arg in "$@"; do
  case "$arg" in
    --enforce) ENFORCE=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Resolve the binaries: prefer prebuilt ones shipped beside this script (a release tarball),
# otherwise build from source if this is a checkout with cargo available.
if [[ -x "$SCRIPT_DIR/redoubtd" && -x "$SCRIPT_DIR/redoubtctl" ]]; then
  echo "==> Using prebuilt binaries from $SCRIPT_DIR"
  DAEMON_SRC="$SCRIPT_DIR/redoubtd"; CTL_SRC="$SCRIPT_DIR/redoubtctl"
elif command -v cargo >/dev/null 2>&1 && [[ -f "$SCRIPT_DIR/../Cargo.toml" ]]; then
  echo "==> Building release binaries (cargo build --release)"
  ( cd "$SCRIPT_DIR/.." && cargo build --release -p redoubt-daemon -p redoubtctl )
  DAEMON_SRC="$SCRIPT_DIR/../target/release/redoubtd"
  CTL_SRC="$SCRIPT_DIR/../target/release/redoubtctl"
else
  echo "error: no prebuilt binaries beside this script and cargo is unavailable to build them." >&2
  exit 1
fi

echo "==> Installing binaries to $BIN_DIR"
mkdir -p "$BIN_DIR" "$HOME/.redoubt"
install -m 0755 "$DAEMON_SRC" "$BIN_DIR/redoubtd"
install -m 0755 "$CTL_SRC" "$BIN_DIR/redoubtctl"

echo "==> Writing LaunchAgent → $PLIST"
mkdir -p "$(dirname "$PLIST")"
ENFORCE_BLOCK=""
if [[ "$ENFORCE" == "1" ]]; then
  ENFORCE_BLOCK="        <key>REDOUBT_ENFORCE</key>
        <string>1</string>"
  echo "    mode: ENFORCE (Redoubt will autonomously kill processes it confidently denies)"
else
  echo "    mode: MONITOR (advisory only — flip later with: redoubtctl mode enforce)"
fi

cat > "$PLIST" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>${BIN_DIR}/redoubtd</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>RUST_LOG</key>
        <string>info</string>
${ENFORCE_BLOCK}
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardOutPath</key>
    <string>${LOG}</string>
    <key>StandardErrorPath</key>
    <string>${LOG}</string>
</dict>
</plist>
PLIST_EOF

echo "==> Loading the service"
# Reload in place if already installed. `load -w`/`unload` is the broadly-compatible path;
# the modern equivalents are `launchctl bootstrap gui/$(id -u) "$PLIST"` / `bootout`.
launchctl unload "$PLIST" 2>/dev/null || true
launchctl load -w "$PLIST"

sleep 1
echo "==> Running post-install health check"
"$BIN_DIR/redoubtctl" doctor
echo
echo "==> Redoubt installed and running."
echo "    Status:   $BIN_DIR/redoubtctl status"
echo "    Live log: tail -f $LOG"
echo "    Enforce:  $BIN_DIR/redoubtctl mode enforce      (autonomous kill)"
echo "    Remove:   $SCRIPT_DIR/uninstall.sh"
echo
if ! echo "$PATH" | tr ':' '\n' | grep -qx "$BIN_DIR"; then
  echo "Note: $BIN_DIR is not on your PATH. Add it, or call the binaries by full path."
fi
