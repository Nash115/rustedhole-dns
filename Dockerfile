FROM rust:1-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock* ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM debian:bookworm-slim
RUN useradd -r -u 10001 -s /usr/sbin/nologin dnsproxy
WORKDIR /app
COPY --from=builder /app/target/release/rustedhole-dns /usr/local/bin/rustedhole-dns
USER dnsproxy

EXPOSE 5353/udp
CMD ["rustedhole-dns"]
