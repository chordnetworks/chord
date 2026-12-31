# Build Chord from source

You need only Docker. From the top of this repository:

```bash
docker buildx build --output type=local,dest=bin .
```

The first build takes several minutes. It writes one file, `bin/chord`, which
runs on any Linux with the same kind of processor as yours. It needs nothing else
installed.

What you build is not a release, and its number does not say so. Releases take
their number from their tag. A build of your own says the number in `Cargo.toml`,
which can be an older one, then what it was built from: `chord version` prints
`chord 0.1.1+unknown` from Docker, and `chord 0.1.1+` and your commit from
`cargo build`. The commit is the part to trust.

## On a Mac

Docker builds the Linux program, even on a Mac. For one that runs on the Mac
itself, you need Rust, `cmake` and `protoc`. The install line has no program for
Intel Macs yet, so this is how to get one there:

```bash
cargo build --release --locked -p chord
sudo mkdir -p /usr/local/bin
sudo cp target/release/chord /usr/local/bin/chord
```

On an Intel Mac, take `cmake` from [its own site](https://cmake.org/download/) and
`protoc` from [its releases](https://github.com/protocolbuffers/protobuf/releases).
Homebrew has neither ready-made for Intel, and spends a long time building them.

## Try what you built

Put it in an image of its own:

```bash
docker buildx build --target image --load --tag chord:mine .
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
