#!/usr/bin/env sh
# =============================================================================
#  check.sh: prove what build.sh made for Linux before anybody can get it
# =============================================================================
#
#   scripts/release/check.sh v0.1.2       # after scripts/release/build.sh linux v0.1.2
#
# Two checks, each on the files that would be published:
#
#   scripts/self-hosted-check.sh   the install line, run on a fresh machine, and
#                                  then the whole of hosting Chord yourself
#   scripts/try-it-check.sh        the image, by following docs/try-it.md
#
# Needs: Docker. Takes a few minutes.

set -eu
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname -- "$0")/lib.sh"

[ $# -le 1 ] || { echo "usage: scripts/release/check.sh [tag]    such as: v0.1.2" >&2; exit 2; }
name_release "${1:-}"
CHECKED=$REPO/target/public-release/checked

step "1/2  The program, with scripts/self-hosted-check.sh"
assemble_release "$CHECKED"
RELEASE=$CHECKED/v$NUMBER "$REPO/scripts/self-hosted-check.sh"

step "2/2  The image, with scripts/try-it-check.sh"
"$REPO/scripts/try-it-check.sh" "chord:$NUMBER"
