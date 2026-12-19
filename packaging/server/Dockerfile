# syntax=docker/dockerfile:1
# Build from the repository root: docker build -f packaging/server/Dockerfile .

FROM node:22-trixie-slim AS console
WORKDIR /console
COPY console/package.json console/package-lock.json ./
RUN npm ci
COPY console ./
RUN npm run build

FROM rust:1.96-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p nightjar-server \
 && install -D -m 0755 target/release/nightjar-server /out/nightjar-server \
 && install -d -m 0700 -o 65532 -g 65532 /out/data

FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /out/nightjar-server /usr/local/bin/nightjar-server
COPY --from=build --chown=65532:65532 /out/data /var/lib/nightjar
COPY rules /etc/nightjar/rules
COPY --from=console /console/dist /usr/local/share/nightjar/console
USER 65532:65532
EXPOSE 8740
VOLUME ["/var/lib/nightjar"]
ENTRYPOINT ["/usr/local/bin/nightjar-server"]
CMD ["--listen", "0.0.0.0:8740", "--db", "/var/lib/nightjar/nightjar.db", "--rules", "/etc/nightjar/rules", "--console", "/usr/local/share/nightjar/console"]
