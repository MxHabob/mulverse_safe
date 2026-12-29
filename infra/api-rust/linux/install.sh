#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run this installer as root, for example: sudo ./install.sh" >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd is required to install the Safe API service." >&2
  exit 1
fi

if systemctl is-active --quiet safe-api.service; then
  systemctl stop safe-api.service
fi

package_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
binary="$package_dir/safe-server"
unit="$package_dir/safe-api.service"
version_file="$package_dir/VERSION"

for required_file in "$binary" "$unit" "$version_file"; do
  if [[ ! -f "$required_file" ]]; then
    echo "Required package file is missing: $required_file" >&2
    exit 1
  fi
done

if ! id safe >/dev/null 2>&1; then
  useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin safe
fi

install -d -o root -g root -m 0755 /opt/safe/bin
install -d -o root -g safe -m 0770 /etc/safe
install -d -o safe -g safe -m 0750 /var/lib/safe/license
install -o root -g root -m 0755 "$binary" /opt/safe/bin/safe-server
install -o root -g root -m 0644 "$version_file" /opt/safe/VERSION
install -o root -g root -m 0644 "$unit" /etc/systemd/system/safe-api.service

systemctl daemon-reload

printf 'Safe API %s installed.\n' "$(cat /opt/safe/VERSION)"
echo "The API creates /etc/safe/server.json on first start if it is missing."
echo "Set database_url in that file before starting the API again."
echo "After the database schema and migrations are ready, start the service with:"
echo "  sudo systemctl enable --now safe-api.service"
