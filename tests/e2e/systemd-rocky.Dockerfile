# Test image: systemd as PID 1 on Rocky Linux 9 (RHEL 9), for packages.sh; run
# it privileged.
FROM rockylinux/rockylinux:9
RUN dnf -y -q install systemd procps-ng >/dev/null && dnf clean all >/dev/null
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
