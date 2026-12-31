#!/usr/bin/env sh
# =============================================================================
#  build.sh: build one system's part of a release, for the processor of the
#             machine it runs on
# =============================================================================
#
#   scripts/release/build.sh linux v0.1.2     # chord for Linux, and the image
#   scripts/release/build.sh macos v0.1.2     # chord for macOS, on a Mac
#
# Without a tag the number is the one in Cargo.toml, as for a push to main.
#
# A release is made of three programs, for Linux on both processors and for a Mac
# with Apple silicon, so this runs on three machines. Nothing is built for a processor other than the
# machine's own. It writes to target/public-release/built/:
#
#   chord_linux_<processor>       with image_linux_<processor>.tar, or
#   chord_macos_arm64
#
# Needs: for Linux, Docker with buildx, on Linux or a Mac. For macOS, a Mac
# with Rust (rustup), cmake and protoc. Apple does not sign the program. That
# does not stop the install line, since macOS holds back only what a browser
# downloaded.

set -eu
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname -- "$0")/lib.sh"

# The oldest macOS the program starts on. Unsaid, the C parts are built for
# the version of the Mac that builds them.
MACOS=11.0

[ $# -ge 1 ] && [ $# -le 2 ] || { echo "usage: scripts/release/build.sh linux|macos [tag]    such as: linux v0.1.2" >&2; exit 2; }
system=$1
name_release "${2:-}"
mkdir -p "$BUILT"
cd "$REPO"


# =============================================================================
#  STEP 1 OF 2: Build it
# =============================================================================

step "1/2  Building chord $VERSION for $system"
case $system in
    linux)
        require_tools git docker
        # Docker's own processor, which on a Mac is that of its Linux.
        processor=$(docker version --format '{{.Server.Arch}}')
        docker buildx build --target binary \
            --build-arg CHORD_BUILD_VERSION="$VERSION" \
            --output "type=local,dest=$BUILT/linux" .
        mv "$BUILT/linux/chord" "$BUILT/chord_linux_$processor"
        rmdir "$BUILT/linux"
        # The same program, from Docker's cache, in the image people run. The
        # source label is how GitHub knows which repository an image is from.
        docker buildx build --target image --load --provenance=false \
            --build-arg CHORD_BUILD_VERSION="$VERSION" \
            --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" \
            --label "org.opencontainers.image.version=$NUMBER" \
            --label "org.opencontainers.image.source=https://github.com/$PUBLIC_REPOSITORY" \
            --tag "chord:$NUMBER" .
        docker save --output "$BUILT/image_linux_$processor.tar" "chord:$NUMBER"
        ;;
    macos)
        [ "$(uname -s)" = Darwin ] || fail "chord for macOS is built on a Mac, whose own tools link it"
        require_tools git cargo rustup cmake protoc
        [ "$(uname -m)" = arm64 ] || fail "a release has no chord for Intel Macs. docs/building.md says how to build one for yourself."
        processor=arm64
        MACOSX_DEPLOYMENT_TARGET=$MACOS CHORD_BUILD_VERSION=$VERSION cargo build --release --locked -p chord
        cp target/release/chord "$BUILT/chord_macos_$processor"
        ;;
    *) fail "chord is built for linux and macos, not $system" ;;
esac


# =============================================================================
#  STEP 2 OF 2: Run it: it must say it is this release
# =============================================================================

step "2/2  Asking it which version it is"
case $system in
    linux) said=$(docker run --rm "chord:$NUMBER" version) ;;
    *) said=$("$BUILT/chord_macos_$processor" version) ;;
esac
[ "$said" = "chord $VERSION" ] || fail "it should say it is chord $VERSION, and said: $said"
echo "$said"
ls -l "$BUILT"
