# shellcheck shell=sh disable=SC2034 # what it sets is used by the scripts that source it
#
# Shared by the scripts in scripts/release/: sourced by them, never run.
#
# It holds what they must agree on: what the release is called, and where its
# files are put together.

# The repository's root, whichever directory a script was started from.
REPO=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)

# What build.sh writes and the others read: the programs, under the names they
# are published by, and an image for each processor.
BUILT=$REPO/target/public-release/built

PUBLIC_REPOSITORY=chordnetworks/chord
PUBLIC_IMAGE=ghcr.io/$PUBLIC_REPOSITORY

# A step's heading, so the output reads in the same steps as the script.
step() {
    printf '\n==> %s\n' "$*"
}

fail() {
    printf '\nerror: %s\n' "$*" >&2
    exit 1
}

require_tools() {
    for tool in "$@"; do
        command -v "$tool" >/dev/null 2>&1 || fail "$tool is needed, and is not installed"
    done
}

# Reads the release's name from its tag $1, such as v0.1.2, into NUMBER
# (0.1.2) and VERSION (0.1.2+3f9c2ab1c4de), which is what `chord version`
# says. The tag alone decides the number. Without one, as when a push to main
# is checked, the number is the one in Cargo.toml, and nothing is published.
name_release() {
    if [ -n "${1:-}" ]; then
        printf '%s\n' "$1" | grep -qxE 'v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' ||
            fail "a release's tag is v and three numbers, such as v0.1.2, or v0.1.2-rc.1 for a trial: $1 is neither"
        NUMBER=${1#v}
    else
        # [workspace.package]'s version, the first `version =` after that heading.
        NUMBER=$(awk '
            /^\[/ { in_package = ($0 == "[workspace.package]") }
            in_package && /^version *=/ { gsub(/.*= *"|".*/, ""); print; exit }
        ' "$REPO/Cargo.toml")
        [ -n "$NUMBER" ] || fail "Cargo.toml's [workspace.package] names no version"
    fi
    VERSION=$NUMBER+$(git -C "$REPO" rev-parse --short=12 HEAD)
    [ -z "$(git -C "$REPO" status --porcelain)" ] || VERSION=$VERSION-uncommitted
}

# Puts the release's files in the folder $1/v<number>, as they are published:
# the programs built so far, their checksums and the install script.
assemble_release() {
    rm -rf "$1"
    mkdir -p "$1/v$NUMBER"
    cp "$BUILT"/chord_* "$REPO/install.sh" "$1/v$NUMBER/"
    # A Mac has shasum in place of sha256sum. Both write the same lines.
    (cd "$1/v$NUMBER" &&
        if command -v sha256sum >/dev/null 2>&1; then sha256sum chord_*; else shasum -a 256 chord_*; fi >SHA256SUMS)
}
