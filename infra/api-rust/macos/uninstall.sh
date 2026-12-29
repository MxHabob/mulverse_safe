#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run this uninstaller as root, for example: sudo ./uninstall.sh" >&2
  exit 1
fi

if ! command -v launchctl >/dev/null 2>&1; then
  echo "launchd is required to remove the Safe API service." >&2
  exit 1
fi

plist="/Library/LaunchDaemons/com.safe.api.plist"
if launchctl list | awk '$NF == "com.safe.api" { found = 1 } END { exit !found }'; then
  launchctl bootout system "$plist"
fi

rm -f "$plist"
rm -f /Library/Safe/bin/safe-server /Library/Safe/VERSION

echo "Safe API service and executable removed."
echo "Configuration, logs, and license data were preserved."
