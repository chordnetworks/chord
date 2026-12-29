# Contributing to Chord

Thank you for being here. A clear bug report helps as much as code.

## Tell us something

- **Something broke, or confused you?**
  [Open an issue](https://github.com/chordnetworks/chord/issues/new/choose). If
  the docs lost you, that is a bug too.
- **You want Chord to do something?** Open an issue and tell us what you are
  trying to get done.
- **A security problem?** Not in an issue, please. [SECURITY.md](SECURITY.md)
  says how to tell us privately.

## Send a change

For anything bigger than a small fix, open an issue first, so that nobody writes
code we cannot take.

1. Fork the repository and make your change. One change per pull request.
2. Run what our checks run. You need Rust, `protoc` and `cmake`.

   ```bash
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```

3. Commit with `git commit -s`. See below.
4. Open a pull request, and say what is different for someone using Chord.

[How Chord is built](docs/public/architecture.md) is the best place to start
reading. [Build from source](docs/building.md) says how to try what you built.

## Sign off your commits

`git commit -s` adds a line with your name and email:

```text
Signed-off-by: Your Name <you@example.com>
```

It says that you wrote the change, or otherwise have the right to submit it
under this repository's licence. Those are the terms of the
[Developer Certificate of Origin](https://developercertificate.org). Every commit
needs it.

Forgot? `git commit --amend -s` adds it to your last commit.

## What happens to your change

This repository is a copy of the open part of a larger one, made by a script. We
make your change there, and it comes back here with the next copy. So your pull
request may be closed rather than merged, even though your change is in.

## Be kind

[Our code of conduct](CODE_OF_CONDUCT.md) is short. Please read it.
