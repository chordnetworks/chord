#!/usr/bin/env sh
# =============================================================================
#  publish.sh: publish a release: all of it, or nothing
# =============================================================================
#
#   scripts/release/publish.sh --dry-run          # everything but publishing
#   scripts/release/publish.sh v0.1.2
#
# .github/workflows/release.yml runs this when a tag is pushed, once build.sh
# and check.sh have passed on every machine. It reads what they left in
# target/public-release/built/, and publishes:
#
#   on GitHub, as the release v0.1.2
#     chord_linux_amd64, chord_linux_arm64, chord_macos_amd64,
#     chord_macos_arm64, SHA256SUMS and install.sh
#   on ghcr.io
#     chordnetworks/chord:0.1.2 and :latest, each for both processors
#
# A number with a hyphen, such as 0.1.2-rc.1, is a trial. GitHub marks it a
# pre-release, nothing called "latest" moves, and the install line never picks
# it up unless asked for it by number.
#
# The order is what makes it all or nothing. The slow parts, which can fail,
# come first, where nobody outside can see them: the files go into a draft,
# and an image has no name until all of it has arrived. A release that
# is out already is refused, never replaced. If this stops part way, running
# it again starts it afresh.
#
# Needs: Docker with buildx, and curl. To publish, also gh, signed in with leave to write
# releases and packages: in the workflow that is the run's own token.

set -eu
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname -- "$0")/lib.sh"

# Copies an image from one registry to another without changing it. Pinned, so a
# release never changes because it did.
SKOPEO_IMAGE=quay.io/skopeo/stable:v1.22.3
REGISTRY_IMAGE=registry:2.8.3
STAGE=$REPO/target/public-release/stage

usage() {
    echo "usage: scripts/release/publish.sh <tag>        such as: v0.1.2" >&2
    echo "       scripts/release/publish.sh --dry-run    publishes nothing" >&2
    exit 2
}
[ $# -eq 1 ] || usage
case $1 in
    --dry-run) tag="" ;;
    -* | "") usage ;;
    *) tag=$1 ;;
esac
name_release "$tag"


# =============================================================================
#  STEP 1 OF 5: Gather the release, and refuse one that cannot be made
# =============================================================================

step "1/5  Gathering chord $VERSION"
require_tools git docker curl
for file in chord_linux_amd64 chord_linux_arm64 chord_macos_amd64 chord_macos_arm64 \
    image_linux_amd64.tar image_linux_arm64.tar; do
    [ -f "$BUILT/$file" ] || fail "$BUILT/$file is missing: scripts/release/build.sh makes it, on a machine of its kind"
done
assemble_release "$STAGE"
cat "$STAGE/v$NUMBER/SHA256SUMS"

if [ -n "$tag" ]; then
    case $VERSION in
        *-uncommitted) fail "this checkout has uncommitted changes, and a release is made only from a commit" ;;
    esac
    require_tools gh
    # Asked first, so that a failed sign-in is not taken for "no such release".
    gh repo view "$PUBLIC_REPOSITORY" --json name >/dev/null ||
        fail "cannot read github.com/$PUBLIC_REPOSITORY"
    case $(gh release view "$tag" --repo "$PUBLIC_REPOSITORY" --json isDraft --jq .isDraft 2>/dev/null || true) in
        "") ;;
        # Left by a run that stopped part way. Nobody outside can see it.
        true) gh release delete "$tag" --repo "$PUBLIC_REPOSITORY" --yes ;;
        *) fail "$NUMBER is published already, as $tag on github.com/$PUBLIC_REPOSITORY. A release is never replaced: push a new tag." ;;
    esac
fi


# =============================================================================
#  STEP 2 OF 5: Join the two processors' images into one
# =============================================================================
#
# In a registry on this machine, so the image is whole before any of it leaves.

step "2/5  Making one image of the two processors'"
registry=$(docker run --detach --rm --publish 127.0.0.1::5000 "$REGISTRY_IMAGE")
trap 'docker stop "$registry" >/dev/null 2>&1 || true' EXIT
local_registry=$(docker port "$registry" 5000/tcp | head -n 1)
curl --silent --fail --retry 30 --retry-delay 1 --retry-all-errors "http://$local_registry/v2/" >/dev/null ||
    fail "the registry on this machine did not start"
local_image=$local_registry/chord
for processor in amd64 arm64; do
    docker run --rm --network "container:$registry" --volume "$BUILT:/built:ro" "$SKOPEO_IMAGE" \
        copy --quiet --dest-tls-verify=false \
        "docker-archive:/built/image_linux_$processor.tar" "docker://localhost:5000/chord:$processor"
done
docker buildx imagetools create --tag "$local_image:$NUMBER" "$local_image:amd64" "$local_image:arm64"
joined=$(docker buildx imagetools inspect "$local_image:$NUMBER")
echo "$joined"
for processor in amd64 arm64; do
    case $joined in
        *"linux/$processor"*) ;;
        *) fail "the joined image has nothing for linux/$processor" ;;
    esac
done

if [ -z "$tag" ]; then
    printf '\nNothing was published. Everything before publishing works.\n'
    exit 0
fi


# =============================================================================
#  STEP 3 OF 5: Upload the files, as a draft nobody outside can see
# =============================================================================

step "3/5  Uploading the files as a draft"
install_line="curl -fsSL https://raw.githubusercontent.com/$PUBLIC_REPOSITORY/main/install.sh"
case $NUMBER in
    *-*)
        kind=--prerelease
        latest=--latest=false
        notes="A trial, which the install line does not pick up by itself. To install it, on Linux or a Mac: \`$install_line | CHORD_VERSION=$NUMBER sh\`"
        ;;
    *)
        kind=--prerelease=false
        latest=--latest
        notes="Install or update, on Linux or a Mac: \`$install_line | sh\`"
        ;;
esac
gh release create "$tag" --repo "$PUBLIC_REPOSITORY" --verify-tag --draft "$kind" \
    --title "chord $NUMBER" --notes "$notes" "$STAGE/v$NUMBER"/*


# =============================================================================
#  STEP 4 OF 5: Publish: the image under its number, then the release
# =============================================================================

# Copies the joined image to ghcr.io, as $1. skopeo names it only once all of it
# is there. The token reaches it through a pipe, so no list of running programs
# shows it, and is kept in the container's memory (--tmpfs), so no file holds it.
publish_image() {
    # shellcheck disable=SC2016 # expanded by the container's shell, not this one
    gh auth token | docker run --rm --interactive --network "container:$registry" --tmpfs /sign-in \
        --entrypoint sh "$SKOPEO_IMAGE" -euc '
            skopeo login --authfile /sign-in/auth.json --username "$1" --password-stdin "${4%%/*}"
            skopeo copy --all --preserve-digests --retry-times 3 \
                --src-tls-verify=false --dest-authfile /sign-in/auth.json \
                "docker://localhost:5000/chord:$2" "docker://$4:$3"
        ' sh "$username" "$NUMBER" "$1" "$PUBLIC_IMAGE"
}

step "4/5  Publishing chord $NUMBER"
# A workflow's token has no user to ask about, and GitHub names who started it.
username=${GITHUB_ACTOR:-$(gh api user --jq .login)}
publish_image "$NUMBER" ||
    fail "the image did not reach $PUBLIC_IMAGE, so nothing was published. Can this sign-in, or this repository's workflows, write to that package? Then run this again."
gh release edit "$tag" --repo "$PUBLIC_REPOSITORY" --draft=false "$latest" ||
    fail "GitHub did not publish the release, which is still a draft. $PUBLIC_IMAGE:$NUMBER is there, and nothing points to it. Run this again."


# =============================================================================
#  STEP 5 OF 5: Move the image called latest, and say how to get it
# =============================================================================
#
# Last, so that it can only ever name a release that is out.

step "5/5  Published chord $NUMBER"
case $NUMBER in
    *-*) ;;
    *)
        publish_image latest ||
            fail "chord $NUMBER is published, but $PUBLIC_IMAGE:latest still names the release before. Move it, signed in to ghcr.io, with: docker buildx imagetools create --tag $PUBLIC_IMAGE:latest $PUBLIC_IMAGE:$NUMBER"
        ;;
esac
echo "$notes"
echo "The image is $PUBLIC_IMAGE:$NUMBER"
