#!/bin/sh
# Installs chord, the one Chord program, in /usr/local/bin:
#
#   curl -fsSL https://raw.githubusercontent.com/chordnetworks/chord/main/install.sh | sh
#
# It works on Linux, and on a Mac with Apple silicon, which runs no connector
# itself but sets them up on Linux machines over SSH.
#
# It is short so you can read it before you run it. It works out this
# machine's system and processor, downloads chord and the release's checksum
# file as you, checks one against the other, and only then asks for sudo, to
# move chord into place in one rename. A failure anywhere leaves the chord
# you had, if any, as it was. CHORD_VERSION=0.1.0 before sh installs that
# release instead of the latest. The releases are at
# https://github.com/chordnetworks/chord/releases.

set -eu

target=/usr/local/bin

say() { printf 'chord install: %s\n' "$*"; }
refuse() {
	printf 'chord install: %s\n' "$*" >&2
	exit 1
}

downloads=${CHORD_DOWNLOADS:-https://github.com/chordnetworks/chord/releases/download}

os=$(uname -s)
case $os in
Linux) system=linux ;;
Darwin)
	os=macOS
	system=macos
	;;
*) refuse "Chord is built for Linux and macOS only; this is $os. Nothing was changed." ;;
esac

machine=$(uname -m)
if [ "$system" = macos ] && [ "$machine" = x86_64 ]; then
	# A terminal under Rosetta says x86_64 on Apple silicon too, so ask the Mac.
	[ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] ||
		refuse "Chord has no ready-made program for Intel Macs yet, but you can build it from source, as https://github.com/chordnetworks/chord/blob/main/docs/building.md#on-a-mac says. Nothing was changed."
	machine=arm64
fi
case $machine in
x86_64 | amd64) processor=amd64 ;;
aarch64 | arm64) processor=arm64 ;;
*) refuse "Chord is built for x86_64 and arm64 only; this processor is $machine. Nothing was changed." ;;
esac

if command -v curl >/dev/null 2>&1; then
	fetch() { curl -fsSL -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
	fetch() { wget -qO "$2" "$1"; }
else
	refuse "downloading needs curl or wget, and this machine has neither. Nothing was changed."
fi
# A Mac has shasum in place of sha256sum; both read the same file.
if command -v sha256sum >/dev/null 2>&1; then
	check() { sha256sum -c "$1"; }
elif command -v shasum >/dev/null 2>&1; then
	check() { shasum -a 256 -c "$1"; }
else
	refuse "checking the download needs sha256sum or shasum, and this machine has neither. Nothing was changed."
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM

# GitHub serves a numbered release from releases/download/v<number>/, and
# the latest from releases/latest/download/.
if [ -n "${CHORD_VERSION:-}" ]; then
	release="version $CHORD_VERSION"
	files=$downloads/v$CHORD_VERSION
else
	release="the latest release"
	files=${downloads%/download}/latest/download
fi
say "this is $os on $machine, so chord for $processor, $release"

program=chord_${system}_$processor
fetch "$files/$program" "$work/$program" ||
	refuse "cannot download $files/$program. Nothing was changed."
fetch "$files/SHA256SUMS" "$work/SHA256SUMS" ||
	refuse "cannot download $files/SHA256SUMS. Nothing was changed."

# The checksum file covers every program; only this machine's was downloaded.
grep " $program\$" "$work/SHA256SUMS" >"$work/this" ||
	refuse "$files/SHA256SUMS names no $program. Nothing was changed."
(cd "$work" && check this >/dev/null 2>&1) ||
	refuse "the download does not match its checksum, so it was not installed. Nothing was changed."
say "checksum matched"

if [ "$(id -u)" -eq 0 ]; then
	root() { "$@"; }
elif command -v sudo >/dev/null 2>&1; then
	root() { sudo "$@"; }
	say "sudo may ask for your password, to put chord in $target"
else
	refuse "putting chord in $target needs root, and sudo is not here. Run this as root. Nothing was changed."
fi

old=""
if [ -x "$target/chord" ]; then
	old=$("$target/chord" version 2>/dev/null || true)
fi

# A copy beside the old file, then one rename over it, so chord is never
# half written.
if ! {
	root mkdir -p "$target" &&
		root cp "$work/$program" "$target/.chord.new" &&
		root chmod 0755 "$target/.chord.new" &&
		root mv -f "$target/.chord.new" "$target/chord"
}; then
	root rm -f "$target/.chord.new" || true
	refuse "could not put chord in $target; the chord there, if any, is as it was."
fi

new=$("$target/chord" version 2>/dev/null || echo "chord, $release,")
if [ -n "$old" ]; then
	say "replaced $old with $new"
fi
say "$new is in $target/chord"
echo
echo "Next, to put a machine you can SSH to on Chord, as a connector:"
echo "  chord connector join <token> --ssh user@machine"
# A connector runs on Linux only, and a Chord server belongs on a machine
# that stays on, so a Mac is offered neither.
if [ "$system" = linux ]; then
	echo "Or this machine:"
	echo "  sudo chord connector join <the file or token you were given>"
	echo "Or, to host Chord yourself:"
	echo "  sudo chord server init --address <name your connectors will dial>"
fi
