FROM rust:1-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM oven/bun:1-slim AS bun_bin

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=bun_bin /usr/local/bin/bun /usr/local/bin/bun
COPY --from=builder /app/target/release/opencode2api-rs /usr/local/bin/opencode2api-rs
COPY bun_tls_relay.js /usr/local/lib/bun_tls_relay.js
COPY config.example.json /etc/opencode2api/config.example.json

RUN printf '#!/bin/sh\nset -e\nbun /usr/local/lib/bun_tls_relay.js &\nexec /usr/local/bin/opencode2api-rs --config "${CONFIG_PATH:-/etc/opencode2api/config.rs.json}"\n' > /usr/local/bin/entrypoint.sh \
    && chmod 755 /usr/local/bin/entrypoint.sh

EXPOSE 20129
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
