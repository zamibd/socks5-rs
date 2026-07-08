# syntax=docker/dockerfile:1

########################################
# Build stage: produce a fully static (musl) binary so the runtime image needs
# no glibc, OpenSSL, or GCC runtime — eliminating the entire class of Debian
# base-image CVEs flagged by scanners.
########################################
FROM rust:1.96.1-slim AS builder

# musl toolchain for a static build; pkg-config for the build scripts.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        pkg-config musl-tools musl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Target the musl triple for the current architecture (works for both amd64 and
# arm64 under buildx emulation, where uname reflects the target arch).
RUN rustup target add "$(uname -m)-unknown-linux-musl"

WORKDIR /app

# Cache dependencies: copy manifests, create dummy sources, prebuild.
COPY Cargo.toml Cargo.lock ./
RUN target="$(uname -m)-unknown-linux-musl" \
    && mkdir -p src benches \
    && echo "fn main() {}" > src/main.rs \
    && echo "" > src/lib.rs \
    && echo "fn main() {}" > benches/protocol_bench.rs \
    && cargo build --release --target "$target" || true \
    && rm -rf src benches

# Build the real sources and stage the static binary at a fixed path.
COPY src ./src
COPY benches ./benches
RUN target="$(uname -m)-unknown-linux-musl" \
    && touch src/main.rs src/lib.rs \
    && cargo build --release --locked --target "$target" \
    && cp "target/$target/release/socks5-rs" /socks5-rs \
    && install -d -o 65532 -g 65532 /out/var/lib/socks5

########################################
# Dashboard stage: build the Vue admin SPA for embedding in the API server.
########################################
FROM node:24-alpine AS dashboard-builder

WORKDIR /app/dashboard

COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci

COPY dashboard/ ./
RUN npm run build

########################################
# Runtime stage: distroless "static". Ships only CA certs and base files — no
# glibc, OpenSSL, GCC runtime, shell, or package manager.
########################################
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

COPY --from=builder /socks5-rs /usr/local/bin/socks5-rs
COPY deploy/config.docker.yaml /etc/socks5/config.yaml
COPY --from=dashboard-builder /app/dashboard/dist /usr/share/socks5/dashboard
COPY --from=builder --chown=65532:65532 /out/var/lib/socks5 /var/lib/socks5

# Data directory for the SQLite database / logs (mount a volume here).
VOLUME ["/var/lib/socks5"]

USER 65532:65532
WORKDIR /var/lib/socks5

# SOCKS5, REST API, and metrics ports.
EXPOSE 1080 8080 9090

# Healthcheck uses the binary's built-in probe (no curl/wget in distroless).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/socks5-rs", "--config", "/etc/socks5/config.yaml", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/socks5-rs", "--config", "/etc/socks5/config.yaml"]
CMD ["start", "--pid-file", "/var/lib/socks5/socks5.pid"]
