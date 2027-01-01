FROM rust:1.90-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
RUN cargo build --release --bin nordgrid

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 nordgrid \
    && mkdir -p /data \
    && chown nordgrid:nordgrid /data \
    && chmod 700 /data

USER nordgrid
WORKDIR /app
COPY --from=builder /src/target/release/nordgrid /usr/local/bin/nordgrid
COPY LICENSE /usr/share/doc/nordgrid/LICENSE

EXPOSE 8080 10080 2222 6619
ENV NORDGRID_DATA_DIR=/data
ENV NORDGRID_HTTP_ADDR=0.0.0.0:8080
ENV NORDGRID_AS2_ADDR=0.0.0.0:10080
ENV NORDGRID_SFTP_ADDR=0.0.0.0:2222
ENV NORDGRID_OFTP2_ADDR=0.0.0.0:6619
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/readyz || exit 1

ENTRYPOINT ["nordgrid", "serve"]
