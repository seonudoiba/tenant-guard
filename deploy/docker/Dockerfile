# syntax=docker/dockerfile:1
# The tenant-guard container image: a release build on Debian, run on distroless
# (glibc and CA certificates; no shell, no package manager) as a non-root user.
#
# Build from the repository root:
#   docker build -f deploy/docker/Dockerfile -t tenant-guard .
# Build arguments: RUST_VERSION (default 1.100), CARGO_BUILD_JOBS (default: all
# cores; set it lower if the build runs out of memory).
#
# Run with the config (and the secrets it names) mounted at /etc/tenant-guard,
# listening on 0.0.0.0 inside the container:
#   docker run -d -p 3307:3307 -p 127.0.0.1:9307:9307 \
#     -v ./tenant-guard:/etc/tenant-guard:ro tenant-guard
# Reload:  docker kill -s HUP <container>   or   docker exec <container> tenant-guard reload

ARG RUST_VERSION=1.100

FROM rust:${RUST_VERSION}-slim-trixie AS build
WORKDIR /src
COPY . .
ARG CARGO_BUILD_JOBS
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release -p tenant-guard ${CARGO_BUILD_JOBS:+--jobs $CARGO_BUILD_JOBS} \
 && cp target/release/tenant-guard /tenant-guard \
 && mkdir -p /out/etc/tenant-guard /out/run/tenant-guard

FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /tenant-guard /usr/local/bin/tenant-guard
# /run/tenant-guard holds a Unix socket, if the config names one there (share it
# with other containers through a volume).
COPY --from=build --chown=65532:65532 /out/ /
ENV TENANT_GUARD_CONFIG=/etc/tenant-guard/tenant-guard.toml
USER nonroot
EXPOSE 3307 9307
# GET /healthz on the config's admin_addr.
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/tenant-guard", "health"]
ENTRYPOINT ["/usr/local/bin/tenant-guard"]
CMD ["run"]
