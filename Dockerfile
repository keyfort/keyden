# syntax=docker/dockerfile:1
# Keyden broker + CLI. Build: docker build -t keyden .
# Run (dev):   docker run -p 8400:8400 -e KEYDEN_STATIC_DEV_TEST=1 keyden
# Run (prod):  mount policies/, set KEYDEN_TLS_* + KEYDEN_SIGNING_KEY
#              (see README "Production checklist").

FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm AS build
WORKDIR /src
# Dependency layer cache: manifests first, sources second.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
# rust-embed reads web/dist at compile time.
COPY --from=web /web/dist ./web/dist
RUN cargo build --release --locked -p keyden-cli \
    && cargo build --release --locked -p keyden-server --features aws-sm,hashicorp-vault

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/keyden keyden \
    && mkdir -p /var/lib/keyden && chown keyden:keyden /var/lib/keyden
COPY --from=build /src/target/release/keyden-server /usr/local/bin/keyden-server
COPY --from=build /src/target/release/keyden /usr/local/bin/keyden
USER keyden
WORKDIR /var/lib/keyden
EXPOSE 8400
# State files (audit.jsonl, approvals.json, webhooks.json,
# disabled.json, revocations.json, policies/) live under WORKDIR —
# mount a volume for persistence.
VOLUME ["/var/lib/keyden"]
ENTRYPOINT ["keyden-server"]
