#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run this uninstaller as root, for example: sudo ./uninstall.sh" >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd is required to remove the Safe API service." >&2
  exit 1
fi

if systemctl is-active --quiet safe-api.service; then
  systemctl stop safe-api.service
fi

if systemctl is-enabled --quiet safe-api.service; then
  systemctl disable safe-api.service
fi

rm -f /etc/systemd/system/safe-api.service
rm -f /opt/safe/bin/safe-server /opt/safe/VERSION
systemctl daemon-reload

echo "Safe API service and executable removed."
echo "Configuration and license data were preserved at /etc/safe and /var/lib/safe."
