# syntax=docker/dockerfile:1
# Keyden broker and CLI.
#
#   docker build -t keyden .
#
# On this machine only. Plain HTTP is fine because the port is published on
# loopback. Open the console with the link the last command prints:
#
#   docker run -d --name keyden -p 127.0.0.1:8400:8400 \
#     -e KEYDEN_ALLOW_PLAINTEXT=1 -v keyden:/var/lib/keyden keyden
#   docker exec keyden keyden ui --print
#
# On a network, set KEYDEN_TLS_CERT, KEYDEN_TLS_KEY and KEYDEN_TLS_CLIENT_CA
# instead of KEYDEN_ALLOW_PLAINTEXT. The broker refuses to start otherwise.

FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
# rust-embed reads web/dist at compile time.
COPY --from=web /web/dist ./web/dist
# Cache mounts keep the registry and target dir across rebuilds. Copy the
# finished binaries out of the mount so the runtime stage can use them.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p keyden-cli -p keyden-server \
    && mkdir -p /out \
    && cp target/release/keyden target/release/keyden-server /out/

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/keyden keyden \
    && mkdir -p /var/lib/keyden && chown keyden:keyden /var/lib/keyden
COPY --from=build /out/keyden-server /usr/local/bin/keyden-server
COPY --from=build /out/keyden /usr/local/bin/keyden
COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
ENV KEYDEN_HOME=/var/lib/keyden KEYDEN_BIND=0.0.0.0
USER keyden
WORKDIR /var/lib/keyden
EXPOSE 8400
# Credentials, signing key, policies, and state. Mount a volume to keep them.
VOLUME ["/var/lib/keyden"]
ENTRYPOINT ["docker-entrypoint.sh"]
