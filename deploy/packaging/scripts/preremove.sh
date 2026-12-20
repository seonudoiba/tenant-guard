#!/bin/sh
# Before the package is removed (not upgraded): stop and disable the service.
# Debian passes "remove"; rpm passes 0 on removal and 1 on upgrade.
set -e
case "${1:-}" in
    remove|0)
        if [ -d /run/systemd/system ]; then
            systemctl disable --now tenant-guard.service >/dev/null 2>&1 || true
        fi
        ;;
esac
exit 0
