#!/bin/sh
# Installs chord, the one Chord program, in /usr/local/bin:
#
#   curl -fsSL <downloads>/install.sh | sh
#
# It is short so you can read it before you run it. It works out this
# machine's processor, downloads chord and the release's checksum file as
# you, checks one against the other, and only then asks for sudo, to move
# chord into place in one rename. A failure anywhere leaves the chord you
# had, if any, as it was. CHORD_VERSION=0.1.0 before sh installs that
# release instead of the latest.

set -eu

target=/usr/local/bin

say() { printf 'chord install: %s\n' "$*"; }
refuse() {
	printf 'chord install: %s\n' "$*" >&2
	exit 1
}

downloads=${CHORD_DOWNLOADS:-@DOWNLOADS@}
# Written in two halves, so the release's replacement of the placeholder
# above leaves this check as it is.
if [ "$downloads" = "@""DOWNLOADS@" ]; then
	refuse "this copy was not published by a release; set CHORD_DOWNLOADS"
fi

os=$(uname -s)
[ "$os" = Linux ] || refuse "Chord runs only on Linux; this is $os. Nothing was changed."

machine=$(uname -m)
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
command -v sha256sum >/dev/null 2>&1 ||
	refuse "checking the download needs sha256sum, which this machine lacks. Nothing was changed."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM

if [ -n "${CHORD_VERSION:-}" ]; then
	version=$CHORD_VERSION
else
	fetch "$downloads/latest" "$work/latest" ||
		refuse "cannot find the latest release at $downloads/latest. Nothing was changed."
	version=$(tr -d ' \r\n' <"$work/latest")
fi
[ -n "$version" ] || refuse "$downloads/latest names no release. Nothing was changed."
say "this is $machine, so chord for $processor, version $version"

program="linux_$processor/chord"
mkdir "$work/linux_$processor"
fetch "$downloads/$version/$program" "$work/$program" ||
	refuse "cannot download chord $version for $processor from $downloads. Nothing was changed."
fetch "$downloads/$version/SHA256SUMS" "$work/SHA256SUMS" ||
	refuse "cannot download the checksums for chord $version. Nothing was changed."

# The checksum file covers both processors; only this one's was downloaded.
grep " $program\$" "$work/SHA256SUMS" >"$work/this" ||
	refuse "the checksums for chord $version name no $program. Nothing was changed."
(cd "$work" && sha256sum -c this >/dev/null 2>&1) ||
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

new=$("$target/chord" version 2>/dev/null || echo "chord $version")
if [ -n "$old" ]; then
	say "replaced $old with $new"
fi
say "$new is in $target/chord"
echo
echo "Next, to host Chord yourself:"
echo "  sudo chord server init --address <name your connectors will dial>"
echo "Or, to put this machine on Chord as a connector:"
echo "  sudo chord connector join <the file or token you were given>"
