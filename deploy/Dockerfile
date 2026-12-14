# syntax=docker/dockerfile:1.7
# Superfluid Defence daemon image.
#     docker build -f deploy/Dockerfile -t sfd:local .
# No secret, certificate, token or configuration is baked in: /etc/sfd is a mount.

# Node: web/package.json says engines.node ">=22"; 26 is the version this checkout was
# last built with. pnpm: the exact "packageManager" pin of web/package.json.
ARG NODE_VERSION=26
ARG PNPM_VERSION=12.23.0
# Keep RUST_VERSION at or above the rust-version of Cargo.toml.
ARG RUST_VERSION=1.98.1
ARG DEBIAN_SUITE=trixie

FROM node:${NODE_VERSION}-${DEBIAN_SUITE}-slim AS web
ARG PNPM_VERSION
WORKDIR /src/web
RUN npm install --global "pnpm@${PNPM_VERSION}"
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml web/.npmrc ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
# tsc, vite build, then scripts/check-dist.mjs (external URLs, inline script, size budget).
RUN pnpm build && test -f dist/index.html

FROM rust:${RUST_VERSION}-slim-${DEBIAN_SUITE} AS build
ARG RUST_VERSION
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION} \
    CARGO_TERM_COLOR=never
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY --from=web /src/web/dist ./web/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    test -f web/dist/index.html \
 && cargo build --release --locked -p sfd-daemon --bin sfd \
 && install -m 0755 target/release/sfd /usr/local/bin/sfd

#   https://github.com/nats-io/nats-server/releases/download/v<VERSION>/SHA256SUMS
FROM debian:${DEBIAN_SUITE}-slim AS nats
ARG TARGETARCH
ARG NATS_VERSION=2.15.3
ARG NATS_SHA256_AMD64=32e18c1e78d7ef4f86e483070eef3abb2647c3d4d67e29668077c7ad81da0797
ARG NATS_SHA256_ARM64=4a2088b3ec7103bf79d6484f55e80ab5d10204811d9ae6f7a33e8544d98dd45d
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
SHELL ["/bin/sh", "-euc"]
# hadolint ignore=DL4006
RUN case "${TARGETARCH}" in \
      amd64) sum="${NATS_SHA256_AMD64}" ;; \
      arm64) sum="${NATS_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    file="nats-server-v${NATS_VERSION}-linux-${TARGETARCH}.tar.gz"; \
    curl -fsSL -o "/tmp/${file}" \
      "https://github.com/nats-io/nats-server/releases/download/v${NATS_VERSION}/${file}"; \
    echo "${sum}  /tmp/${file}" | sha256sum -c -; \
    mkdir /tmp/nats; \
    tar -xzf "/tmp/${file}" -C /tmp/nats --strip-components=1; \
    install -m 0755 /tmp/nats/nats-server /usr/local/bin/nats-server

FROM debian:${DEBIAN_SUITE}-slim AS runtime
ARG SFD_UID=10001
ARG SFD_GID=10001
# ca-certificates: outbound TLS verifies against the platform's roots. curl: HEALTHCHECK.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid "${SFD_GID}" sfd \
 && useradd --system --uid "${SFD_UID}" --gid "${SFD_GID}" \
      --home-dir /var/lib/sfd --no-create-home --shell /usr/sbin/nologin sfd \
 && install -d -o "${SFD_UID}" -g "${SFD_GID}" -m 0700 \
      /var/lib/sfd /var/lib/sfd-backups /var/lib/sfd-anchors \
 && install -d -o root -g root -m 0755 /etc/sfd /usr/share/sfd
COPY --from=build /usr/local/bin/sfd /usr/local/bin/sfd
COPY --from=nats /usr/local/bin/nats-server /usr/local/bin/nats-server
# Intelligence packs (config: packs.directory: /usr/share/sfd/packs).
COPY packs /usr/share/sfd/packs

USER ${SFD_UID}:${SFD_GID}
WORKDIR /var/lib/sfd
VOLUME ["/var/lib/sfd", "/var/lib/sfd-backups", "/var/lib/sfd-anchors"]
# The API and dashboard listener of deploy/config/sfd.production.example.yaml (TLS).
EXPOSE 8443

ENV SFD_HEALTH_URL=https://127.0.0.1:8443/v1/health
# Shell form on purpose: the URL is read from the environment at run time.
# hadolint ignore=DL3025
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD curl -fsSk --max-time 4 -o /dev/null "${SFD_HEALTH_URL}" || exit 1

# SIGTERM: graceful stop within runtime.shutdown_drain (+5 s watchdog). Give the container
# at least that long (docker stop -t 45; compose stop_grace_period).
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/sfd"]
CMD ["run", "--config", "/etc/sfd/sfd.yaml", "--log-format", "json"]
