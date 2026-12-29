# Build Chord from source

You need only Docker. From the top of this repository:

```bash
docker buildx build --output type=local,dest=bin .
```

The first build takes several minutes. It writes one file, `bin/chord`, which
runs on any Linux with the same kind of processor as yours. It needs nothing else
installed.

## Try what you built

Put it in an image of its own:

```bash
printf 'FROM debian:12-slim\nCOPY chord /usr/local/bin/chord\nENTRYPOINT ["chord"]\n' | docker build -t chord:mine -f - bin
```

Then follow [Try it with Docker](try-it.md), with one change: make its first
line `IMAGE=chord:mine`.

## Work on the code

You need Rust, `protoc` and `cmake`. The version of Rust is picked for you by
`rust-toolchain.toml`. Before you open a pull request, run what our checks run:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Start with [How Chord is built](public/architecture.md).
[CONTRIBUTING.md](../CONTRIBUTING.md) says how to send a change.
