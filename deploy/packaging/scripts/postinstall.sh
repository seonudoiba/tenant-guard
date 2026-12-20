#!/bin/sh
# After install or upgrade: the config directory readable by the service's group
# only, systemd told about the unit, and a running service restarted on the new
# binary. A new install is not enabled or started: the config needs editing first.
set -e
chown root:tenant-guard /etc/tenant-guard /etc/tenant-guard/secrets
chmod 0750 /etc/tenant-guard /etc/tenant-guard/secrets
if [ -f /etc/tenant-guard/tenant-guard.toml ]; then
    chown root:tenant-guard /etc/tenant-guard/tenant-guard.toml
    chmod 0640 /etc/tenant-guard/tenant-guard.toml
fi
# An upgrade: Debian passes "configure <old version>", rpm passes 2 (or more).
upgrade=
case "${1:-}" in
    configure) [ -n "${2:-}" ] && upgrade=1 ;;
    [2-9]*) upgrade=1 ;;
esac
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [ -n "$upgrade" ]; then
        systemctl try-restart tenant-guard.service >/dev/null 2>&1 || true
    fi
fi
if [ -z "$upgrade" ]; then
    echo "tenant-guard: edit /etc/tenant-guard/tenant-guard.toml (secrets go in /etc/tenant-guard/secrets),"
    echo "  check it with: sudo -u tenant-guard tenant-guard -c /etc/tenant-guard/tenant-guard.toml check-config"
    echo "  then: systemctl enable --now tenant-guard"
fi
exit 0
