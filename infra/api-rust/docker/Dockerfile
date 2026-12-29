FROM rust:1.97-bookworm AS builder

RUN apt-get update \
    && apt-get install --yes --no-install-recommends libdbus-1-dev libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY apps/api-rust/ apps/api-rust/
RUN cargo build --manifest-path apps/api-rust/Cargo.toml --locked --release \
    -p safe-server --bin safe-server

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl libdbus-1-3 libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent \
        --no-create-home --shell /usr/sbin/nologin safe \
    && install -d -o 10001 -g 10001 -m 0750 /etc/safe \
    && install -d -o 10001 -g 10001 -m 0750 /var/lib/safe/license

COPY --from=builder /workspace/apps/api-rust/target/release/safe-server /usr/local/bin/safe-server

ENV BIND_HOST=0.0.0.0 \
    PORT=3000 \
    SAFE_SERVER_CONFIG_FILE=/etc/safe/server.json \
    SAFE_LICENSE_DATA_DIR=/var/lib/safe/license

USER 10001:10001
EXPOSE 3000
VOLUME ["/etc/safe", "/var/lib/safe/license"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD curl --fail --silent --show-error http://127.0.0.1:3000/api/v1/health

ENTRYPOINT ["/usr/local/bin/safe-server"]
