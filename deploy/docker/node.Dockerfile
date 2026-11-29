FROM rust:1-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY services/node services/node
COPY services/connect services/connect
COPY apps/connect/src-tauri apps/connect/src-tauri
COPY packages/contracts packages/contracts
RUN cargo build --release --locked -p linklet-node

# Bookworm's nftables 1.0.6 omits table comments from JSON, breaking the
# Node's fail-closed firewall ownership checks. Trixie exposes this metadata.
FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates wireguard-tools iproute2 nftables procps \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/linklet-node \
    && chmod 700 /var/lib/linklet-node
COPY --from=build /app/target/release/linklet-node /usr/local/bin/linklet-node
ENTRYPOINT ["/usr/local/bin/linklet-node"]
STOPSIGNAL SIGINT
CMD ["run"]
