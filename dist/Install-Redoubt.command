#!/bin/bash
# Double-click this file in Finder to install Redoubt (macOS). It runs the per-user installer in a
# Terminal window — no admin password, no Apple account, no payment.
cd "$(dirname "$0")" || exit 1
./install.sh
echo
echo "Done. You can close this window."
read -r -p "Press Enter to close…" _
