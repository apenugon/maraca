FROM rust:1.85-slim AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/maraca /usr/local/bin/maraca
ENTRYPOINT ["maraca", "mcp", "--read-only"]
