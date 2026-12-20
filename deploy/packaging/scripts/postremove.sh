#!/bin/sh
# After removal: systemd forgets the unit. The config and secrets in
# /etc/tenant-guard and the tenant-guard user stay (`apt purge` removes the
# packaged config file).
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
