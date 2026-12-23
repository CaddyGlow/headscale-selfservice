# syntax=docker/dockerfile:1.7
FROM rust:1.99.1-alpine@sha256:44819b27be4c97b0e4d7203bd2e02c4820f97700211b6a37fb4c246a2de59383 AS builder

# build-base and cmake build aws-lc (the TLS crypto provider) for musl;
# ca-certificates supplies the trust store copied into the final image.
RUN apk add --no-cache build-base cmake perl ca-certificates
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates
COPY assets ./assets

RUN --mount=type=cache,id=hss-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=hss-cargo-target,target=/src/target \
    cargo build --locked --release && \
    cp target/release/headscale-selfservice /headscale-selfservice

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /headscale-selfservice /headscale-selfservice
USER 65532:65532
EXPOSE 8090
ENTRYPOINT ["/headscale-selfservice"]
