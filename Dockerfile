# Builds the `chord` program, linked statically against musl, so the one file
# runs on any Linux of the processor it was built for:
#
#   docker buildx build --output type=local,dest=bin .     # writes bin/chord
#
# Alpine's own Rust is used rather than rustup's: it links build scripts
# dynamically, which bindgen needs to load libclang while BoringSSL is built,
# and only the program, built for the named target, links statically.
# BoringSSL also needs cmake and clang, its build applies patches with git,
# and the control protocol's generated code needs protoc.
FROM alpine:3.23 AS build

RUN apk add --no-cache rust cargo build-base cmake clang clang-dev linux-headers perl protobuf-dev git

WORKDIR /src
COPY . .
# The build `chord version` names, after the `+`. .dockerignore keeps .git
# out, so without this it says `unknown`.
ARG CHORD_BUILD_VERSION
ARG TARGETARCH
RUN --mount=type=cache,id=chord-cargo-registry-alpine,target=/root/.cargo/registry \
    --mount=type=cache,id=chord-cargo-target-musl-${TARGETARCH},target=/src/target \
    host=$(rustc -vV | sed -n 's/^host: //p') \
    && export "CARGO_TARGET_$(echo "$host" | tr 'a-z-' 'A-Z_')_RUSTFLAGS=-C target-feature=+crt-static" \
    && CHORD_BUILD_VERSION=${CHORD_BUILD_VERSION} cargo build --release --target "$host" -p chord \
    && cp "target/$host/release/chord" /usr/local/bin/chord

FROM scratch AS binary

COPY --from=build /usr/local/bin/chord /chord
