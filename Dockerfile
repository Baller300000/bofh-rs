FROM rust:1-alpine AS builder
WORKDIR /build
RUN apk add --no-cache musl-dev
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY excuses.json ./excuses.json
RUN cargo build --release

FROM alpine:3.21
RUN addgroup -S app && adduser -S app -G app
WORKDIR /app
COPY --from=builder --chown=app:app /build/target/release/bofh-api ./bofh-api
COPY --from=builder --chown=app:app /build/excuses.json ./excuses.json
USER app
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O - http://127.0.0.1:3000/health >/dev/null
CMD ["./bofh-api"]
