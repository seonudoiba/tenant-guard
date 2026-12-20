#!/bin/sh
# Creates the tenant-guard system user and group before the files are unpacked
# (the config directory belongs to the group). The same user as
# /usr/lib/sysusers.d/tenant-guard.conf describes.
set -e
if ! getent group tenant-guard >/dev/null 2>&1; then
    groupadd --system tenant-guard
fi
if ! getent passwd tenant-guard >/dev/null 2>&1; then
    nologin=/usr/sbin/nologin
    [ -x "$nologin" ] || nologin=/sbin/nologin
    useradd --system --gid tenant-guard --no-create-home --home-dir / \
        --shell "$nologin" --comment "tenant-guard proxy" tenant-guard
fi
exit 0
