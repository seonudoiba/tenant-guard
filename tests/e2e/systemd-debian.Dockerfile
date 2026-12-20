# Test image: systemd as PID 1 on Debian 13, with the mariadb client (for the
# socket checks). Used by systemd.sh and packages.sh; run it privileged.
FROM debian:trixie
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv mariadb-client ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
