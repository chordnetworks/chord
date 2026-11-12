# datagram-socket 0.8.0, patched for musl

A copy of Cloudflare's `datagram-socket` 0.8.0 (BSD-2-Clause, see
`COPYING`), which tokio-quiche depends on. The root `Cargo.toml` uses it in
place of the published crate through `[patch.crates-io]`.

**Why it exists.** The `chord` binary is linked statically against musl so
one download runs on any Linux. The published crate builds `libc::msghdr`
with a struct literal; on 64-bit musl that struct carries private padding
fields, so the literal cannot compile there. `musl-msghdr.patch` is the
whole change: the struct is zeroed and then each field is set, which means
the same thing on glibc and macOS.

**When to remove it.** As soon as a published `datagram-socket` builds on
musl: delete this folder and the `[patch.crates-io]` entry, then run the
static build of `chord` (the `build` stage of the Dockerfile that makes it). When
tokio-quiche is upgraded to a release that needs a newer `datagram-socket`,
Cargo warns that the patch is unused; reapply `musl-msghdr.patch` to that
version, or remove the copy if upstream has fixed it.
