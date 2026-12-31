#!/usr/bin/env bash
# =============================================================================
#  try-it-check.sh — run the public "try it with Docker" page as it is written,
#                    against a released image, and fail if it does not do what
#                    the page says
# =============================================================================
#
#   scripts/try-it-check.sh localhost:5050/chord:0.1.0
#   scripts/try-it-check.sh ghcr.io/chordnetworks/chord:0.1.0
#
# The page, docs/try-it.md, is the test. Its ```bash blocks run in
# order in one shell, unchanged but for the IMAGE= line, which takes the image
# given. A ```text block is what the page says the block before it prints, and
# each of its lines must be in what that block really printed. So a command
# that stops working, or a sentence chord no longer says, fails here, and the
# fix is to the page or to chord. Nothing about the page is repeated below.
#
# self-hosted-check.sh proves the program; this proves the image and the page.
#
# Needs: Docker. Takes under a minute once the images are pulled.

set -euo pipefail

[ $# -eq 1 ] || { echo "usage: scripts/try-it-check.sh <image>    such as: localhost:5050/chord:0.1.0" >&2; exit 2; }
image=$1
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
page=$repo/docs/try-it.md
# Where the page is kept in the repository the public one is copied from.
[ -f "$page" ] || page=$repo/dist/oss/docs/try-it.md
work=$(mktemp -d)

# The page's names are plain ones, and its last block removes them, so stop
# if any is already someone's.
for name in web-1 db-1 relay web-1-chord db-1-chord; do
    if docker container inspect "$name" >/dev/null 2>&1; then
        echo "a container called $name is here already, and the page makes its own: remove or rename yours first" >&2
        exit 1
    fi
done

# Fails unless the last block printed the line $1.
printed() {
    grep -qF -- "$1" "$work/said" && return
    printf '\nFAILED: the page says this is printed, and it was not:\n  %s\n' "$1" >&2
    exit 1
}

# The page as a shell script. A block may fail, as the refusals do on purpose:
# what it printed is what counts.
awk -v image="$image" -v quote="'" '
    /^```bash$/ { kind = "bash"; print "{"; next }
    /^```text$/ { kind = "text"; next }
    /^```$/ {
        if (kind == "bash") print "} >\"$work/said\" 2>&1 || true\ncat \"$work/said\""
        kind = ""; next
    }
    kind == "bash" { if (/^IMAGE=/) $0 = "IMAGE=" image; print }
    kind == "text" && NF { gsub(quote, quote "\\" quote quote); print "printed " quote $0 quote }
' "$page" >"$work/page.sh"
grep -q "^IMAGE=$image\$" "$work/page.sh" || { echo "the page has no IMAGE= line to give the image to" >&2; exit 1; }

# However it ends, the page's own last block clears up.
awk '$0 == "{" { block = ""; next } /^[}] >/ { last = block; next } { block = block $0 "\n" } END { printf "%s", last }' \
    "$work/page.sh" >"$work/clean-up.sh"
trap 'bash "$work/clean-up.sh" >/dev/null 2>&1 || true; rm -r "$work"' EXIT

# shellcheck disable=SC1091 # written just above
. "$work/page.sh"
printf '\nPASSED: the page does what it says, with %s\n' "$image"
