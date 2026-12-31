#!/usr/bin/env sh
# =============================================================================
#  self-hosted-check.sh — run the quickstart for hosting Chord yourself, in
#                         containers, and fail if any step of it does
# =============================================================================
#
#   scripts/self-hosted-check.sh
#   BIN=target/file-mode/bin/chord scripts/self-hosted-check.sh   # skip the build
#   RELEASE=target/public-release/checked/v0.1.0 scripts/self-hosted-check.sh   # the install line
#
# Its journey is the one in docs/try-it.md, with the program from the install
# line (RELEASE set) instead of the released image. RELEASE is a folder named
# v<number>, holding the files of one public release: scripts/release/check.sh
# makes it.
#
# What it proves, in the order someone hosting Chord meets it:
#
#   0. With RELEASE set, the install line puts `chord` in place in a fresh
#      container, saying the checksum matched, and `chord version` names the
#      release's number: once asking for the latest release, and once for
#      this one by its number. A release that does not exist is refused, and
#      the `chord` already there is untouched.
#   1. `chord server init --address relay` sets up the folder, and running it
#      again is refused and changes nothing.
#   2. `chord server run`, given no paths, starts the relay, which says it
#      serves no connectors yet. It is never restarted: it takes each file
#      `add` and `allow` sign by reading it again as soon as it changes.
#   3. `chord server add web-1` and `chord server add db-1` take the next
#      addresses, and adding web-1 again is refused and changes nothing. Each
#      connector joins with `chord connector join` and the one file `add`
#      wrote for it. web-1, joined before db-1 was added, keeps running on
#      its own copy of the signed file. Joining web-1 again, with db-1's
#      file, is refused and changes nothing.
#   4. One permission, added with `chord server allow`, lets web-1 reach
#      db-1, and only that way; a mistyped name is refused and changes
#      nothing, and allowing it again changes nothing. With the new signed
#      file copied where `allow` says, `chord connector run` alone starts
#      each connector again.
#   5. What web-1 sends db-1 cannot be read by the relay. Started with
#      `chord server run --print-traffic`, it prints everything it carries:
#      what web-1 sends the relay itself is there to read, and what it sends
#      db-1 is not. `chord status` on both says the traffic is encrypted.
#   6. `chord status` says nothing is about to expire. With the relay's
#      certificate made to last an hour, it ends that line with "run `sudo
#      chord server renew`"; `chord server renew` gives the relay a new certificate
#      and says to start it again; `chord status` is then quiet; and with the
#      relay restarted, web-1 still reaches db-1.
#
# The signing machine's folder is target/self-hosted-check/chord, mounted at
# /var/lib/chord in the relay's container, so `init`, `run` and `add` use
# the default folder as on a real machine. Each connector is a machine of
# its own, with target/self-hosted-check/<name> as its /var/lib/chord, into
# which its file is copied and `join` writes. The commands are the
# quickstart's in README.md; change one, change the other.
#
# Needs: Docker with buildx. The first build takes several minutes.

set -eu

fail() {
    printf '\nFAILED: %s\n' "$*" >&2
    exit 1
}
step() {
    printf '\n=============================================================================\n'
    printf '  %s\n' "$*"
    printf '=============================================================================\n'
}

REPO=$(cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$REPO/target/self-hosted-check
NETWORK=chord-self-hosted-check
IMAGE=alpine:3.23
# Alpine's busybox has no httpd applet; busybox's own image has.
INSTALL_IMAGE=busybox:1.37.0
CONTAINERS="chord-check-relay chord-check-web-1 chord-check-db-1"

command -v docker >/dev/null 2>&1 || fail "docker is needed, and is not installed"
docker info >/dev/null 2>&1 || fail "Docker is not running"

# Containers write as root into the mounted folders, so they are emptied by a
# container too, or a Linux host could not remove them.
empty_work() {
    [ -d "$WORK" ] || return 0
    docker run --rm -v "$WORK:/w" "$IMAGE" sh -c 'rm -rf /w/chord /w/web-1 /w/db-1'
}
clean_up() {
    # shellcheck disable=SC2086 # a list, split on purpose
    docker rm -f $CONTAINERS >/dev/null 2>&1 || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
}
trap clean_up EXIT

# One `chord` command, run once, as the quickstart's `c` does.
c() {
    docker run --rm -v "$WORK:/work" -v "$WORK/chord:/var/lib/chord" -w /work "$IMAGE" /work/bin/chord "$@"
}

# How many times $2 is in container $1's log so far.
count_log() {
    docker logs "$1" 2>&1 | grep -c "$2" || true
}

# Waits up to 60 seconds for $2 to appear in container $1's log more than
# $3 times (default 0), so a line logged before a restart does not count.
wait_for_log() {
    tries=0
    until [ "$(count_log "$1" "$2")" -gt "${3:-0}" ]; do
        tries=$((tries + 1))
        [ "$tries" -lt 60 ] || { docker logs "$1" 2>&1 | tail -20; fail "$1 never logged: $2"; }
        sleep 1
    done
}

# Copies file $1 from the signing machine's folder to $2 on connector $3's
# machine. The files are root's, written by containers, so a container
# copies them.
copy_to() {
    docker run --rm -v "$WORK:/w" "$IMAGE" sh -c "mkdir -p \"\$(dirname /w/$3/$2)\" && cp /w/chord/$1 /w/$3/$2"
}

# The files $1 in the signing machine's folder, as one checksum. Read by a
# container too: on a Linux host only root may read the keys.
sum_of() {
    docker run --rm -v "$WORK/chord:/chord:ro" -w /chord "$IMAGE" sh -c "cat $1 | cksum"
}

# Starts the relay's machine with `chord server run` and the words $1.
start_relay() {
    # shellcheck disable=SC2086 # the words, split on purpose
    docker run -d --name chord-check-relay --network "$NETWORK" --network-alias relay \
        -v "$WORK:/work" -v "$WORK/chord:/var/lib/chord" "$IMAGE" \
        /work/bin/chord server run ${1:-} >/dev/null
}

# Stopped first, so that the relay tells the connectors it is going and they
# look for it again at once.
stop_relay() {
    docker stop chord-check-relay >/dev/null
    docker rm chord-check-relay >/dev/null
}

# Pings $1 from web-1 until answered, up to 30 times, with every byte of what
# is sent the one written $2 in hexadecimal.
ping_from_web_1() {
    tries=0
    until docker exec chord-check-web-1 ping -c 2 -W 2 -p "$2" "$1"; do
        tries=$((tries + 1))
        [ "$tries" -lt 30 ] || { docker logs chord-check-web-1 2>&1 | tail -10; fail "web-1 could not reach $1"; }
        sleep 1
    done
}

# Starts connector $1's machine with `chord connector run` and the words $2.
start_machine() {
    # shellcheck disable=SC2086 # the words, split on purpose
    docker run -d --name "chord-check-$1" --network "$NETWORK" --cap-add NET_ADMIN --device /dev/net/tun \
        -v "$WORK:/work" -v "$WORK/$1:/var/lib/chord" -w /work "$IMAGE" \
        /work/bin/chord connector $2 >/dev/null
}

# Joins connector $1 as `chord server add` said to, from $WORK/add-$1.log:
# its one file copied to its machine, and `chord connector join` run there.
join_connector() {
    grep -q "^  sudo chord connector join $1.join\$" "$WORK/add-$1.log" || fail "chord server add $1 did not say to join with $1.join"
    copy_to "connectors/$1.join" "$1.join" "$1"
    start_machine "$1" "join /var/lib/chord/$1.join"
    wait_for_log "chord-check-$1" "forwarding packets"
    docker logs "chord-check-$1" 2>&1 | grep -q "$1 has joined, and is kept in /var/lib/chord/identity" || fail "join did not say where $1 is kept"
    docker logs "chord-check-$1" 2>&1 | grep -qx "$1 is connected." || fail "join did not say $1 is connected"
    docker logs "chord-check-$1" 2>&1 | grep -q "sudo chord connector run\$" || fail "join did not say to start $1 with chord connector run"
    docker exec "chord-check-$1" rm "/var/lib/chord/$1.join"
}

# What connector $1's machine keeps of its identity, as one checksum.
identity_of() {
    docker exec "chord-check-$1" sh -c 'cd /var/lib/chord/identity && cat connector.key connector.crt connector.name trust-bundle.pem permissions.signed | cksum'
}


# The install line, in a fresh machine whose /usr/local/bin is $WORK/bin, with
# CHORD_VERSION=$1 (empty for the latest). The machine serves the release's
# files to itself, at the paths GitHub gives a release and the latest one, so
# nothing outside the container is asked. It has busybox's wget, and no curl.
install_line() {
    # shellcheck disable=SC2016 # expanded by the container's sh
    docker run --rm -v "$WORK/bin:/usr/local/bin" \
        -v "$RELEASE:/srv/releases/download/v$NUMBER:ro" \
        -v "$RELEASE:/srv/releases/latest/download:ro" "$INSTALL_IMAGE" \
        sh -c 'httpd -p 127.0.0.1:80 -h /srv
            wget -qO- http://127.0.0.1/releases/latest/download/install.sh |
                CHORD_DOWNLOADS=http://127.0.0.1/releases/download CHORD_VERSION="$1" sh' sh "$1"
}

# Runs the install line for CHORD_VERSION=$1 on a machine with no chord yet,
# and fails unless it checked the download and installed this release.
install_release() {
    # Removed by a container, as root wrote it.
    docker run --rm -v "$WORK:/w" "$IMAGE" rm -f /w/bin/chord
    install_line "$1" >"$WORK/install.log" 2>&1 || { cat "$WORK/install.log"; fail "the install line failed"; }
    cat "$WORK/install.log"
    grep -q "checksum matched" "$WORK/install.log" || fail "the install line did not say the checksum matched"
    c version | grep -qE "^chord $NUMBER(\+|\$)" || fail "chord version does not name $NUMBER, the release installed"
}


# =============================================================================
step "1/8  The Linux binary"
# =============================================================================

clean_up
empty_work
mkdir -p "$WORK/bin" "$WORK/chord"
if [ -n "${RELEASE:-}" ]; then
    RELEASE=$(CDPATH='' cd -- "$RELEASE" && pwd)
    NUMBER=${RELEASE##*/v}
    install_release ""
    install_release "$NUMBER"

    before=$(cksum <"$WORK/bin/chord")
    if install_line 0.0.0 >"$WORK/missing-install.log" 2>&1; then
        cat "$WORK/missing-install.log"
        fail "installing a release that does not exist, 0.0.0, was not refused"
    fi
    cat "$WORK/missing-install.log"
    grep -q "Nothing was changed" "$WORK/missing-install.log" || fail "the refusal does not say nothing was changed"
    [ "$(cksum <"$WORK/bin/chord")" = "$before" ] || fail "the refused install changed the chord already installed"
elif [ -n "${BIN:-}" ]; then
    cp "$BIN" "$WORK/bin/chord"
else
    # The public repository builds chord from the Dockerfile at its root, and
    # the one it is copied from has a Dockerfile for each of its images.
    dockerfile=$REPO/Dockerfile
    [ -f "$dockerfile" ] || dockerfile=$REPO/deploy/Dockerfile.connector
    docker buildx build -f "$dockerfile" --target binary \
        --output "type=local,dest=$WORK/bin" "$REPO"
fi
c version


# =============================================================================
step "2/8  chord server init, twice"
# =============================================================================

c server init --address relay
before=$(sum_of "*")
if c server init --address relay >"$WORK/second-init.log" 2>&1; then
    fail "a second chord server init was not refused"
fi
cat "$WORK/second-init.log"
grep -q "already set up" "$WORK/second-init.log" || fail "the refusal does not say the folder is already set up"
[ "$(sum_of "*")" = "$before" ] || fail "the refused chord server init changed the folder"


# =============================================================================
step "3/8  chord server run, with no paths"
# =============================================================================

docker network create "$NETWORK" >/dev/null
start_relay
wait_for_log chord-check-relay "serving no connectors yet"
docker logs chord-check-relay 2>&1 | tail -2


# =============================================================================
step "4/8  chord server add web-1, and web-1 connects"
# =============================================================================

taken=$(count_log chord-check-relay "took the signed file again")
c server add web-1 | tee "$WORK/add-web-1.log"
grep -q "is at 100.96.0.2 inside Chord" "$WORK/add-web-1.log" || fail "web-1 was not given 100.96.0.2"
grep -q "The relay admits web-1 within a couple of seconds" "$WORK/add-web-1.log" || fail "chord server add did not say the relay admits web-1 by itself"
wait_for_log chord-check-relay "took the signed file again" "$taken"
join_connector web-1


# =============================================================================
step "5/8  chord server add db-1, add web-1 again, and both connect"
# =============================================================================

taken=$(count_log chord-check-relay "took the signed file again")
c server add db-1 | tee "$WORK/add-db-1.log"
grep -q "is at 100.96.0.3 inside Chord" "$WORK/add-db-1.log" || fail "db-1 was not given the next address, 100.96.0.3"

before=$(sum_of permissions.toml)
if c server add web-1 >"$WORK/second-add.log" 2>&1; then
    fail "a second chord server add web-1 was not refused"
fi
cat "$WORK/second-add.log"
grep -q "already exists" "$WORK/second-add.log" || fail "the refusal does not say web-1 already exists"
[ "$(sum_of permissions.toml)" = "$before" ] || fail "the refused chord server add changed permissions.toml"

# web-1 keeps its older copy of the signed file: adding db-1 changed nothing
# web-1 runs on, and the relay takes the new file without dropping it.
wait_for_log chord-check-relay "took the signed file again" "$taken"
join_connector db-1

# By mistake, db-1's file on web-1: refused, and web-1 is as it was.
before=$(identity_of web-1)
copy_to connectors/db-1.join db-1.join web-1
if docker exec chord-check-web-1 /work/bin/chord connector join /var/lib/chord/db-1.join >"$WORK/second-join.log" 2>&1; then
    fail "joining web-1 again with db-1's file was not refused"
fi
cat "$WORK/second-join.log"
grep -q "already joined as web-1" "$WORK/second-join.log" || fail "the refusal does not say web-1 has joined already"
[ "$(identity_of web-1)" = "$before" ] || fail "the refused join changed web-1's identity"
docker exec chord-check-web-1 rm /var/lib/chord/db-1.join


# =============================================================================
step "6/8  One permission with chord server allow, and traffic crosses only where permitted"
# =============================================================================

before=$(sum_of permissions.toml)
if c server allow web-1 db-2 --icmp >"$WORK/mistyped-allow.log" 2>&1; then
    fail "chord server allow to a connector nobody added was not refused"
fi
cat "$WORK/mistyped-allow.log"
grep -q "chord server add db-2" "$WORK/mistyped-allow.log" || fail "the refusal does not say how to add db-2"
[ "$(sum_of permissions.toml)" = "$before" ] || fail "the refused chord server allow changed permissions.toml"

taken=$(count_log chord-check-relay "took the signed file again")
c server allow web-1 db-1 --icmp | tee "$WORK/allow.log"
grep -q "web-1 may now reach db-1 by ping" "$WORK/allow.log" || fail "chord server allow did not say what it allowed"
grep -q "^  /var/lib/chord/identity/permissions.signed$" "$WORK/allow.log" || fail "chord server allow did not say where each end's new file goes"
grep -q "relay" "$WORK/allow.log" && fail "chord server allow still says to restart the relay"
wait_for_log chord-check-relay "took the signed file again" "$taken"

before=$(sum_of permissions.toml)
c server allow web-1 db-1 --icmp | tee "$WORK/second-allow.log"
grep -q "already" "$WORK/second-allow.log" || fail "allowing it again did not say it was already allowed"
[ "$(sum_of permissions.toml)" = "$before" ] || fail "allowing it again changed permissions.toml"
for name in web-1 db-1; do
    copy_to permissions.signed identity/permissions.signed "$name"
done

# Each connector's machine starts again with `chord connector run` alone,
# as after a reboot: its container is replaced, since the old one would run
# `join` again, and so its log starts empty.
docker rm -f chord-check-web-1 chord-check-db-1 >/dev/null
start_machine web-1 run
start_machine db-1 run
wait_for_log chord-check-web-1 "forwarding packets"
wait_for_log chord-check-db-1 "forwarding packets"

# A few tries: once, on a busy machine, the first pings after both
# connectors said they were forwarding went unanswered, and it was never
# seen again. The refusal below needs no retry: it must never be answered.
tries=0
until docker exec chord-check-web-1 ping -c 2 -W 2 100.96.0.3; do
    tries=$((tries + 1))
    [ "$tries" -lt 5 ] || fail "web-1 could not reach db-1, which the permission allows"
    sleep 1
done
if docker exec chord-check-db-1 ping -c 2 -W 2 100.96.0.2 >/dev/null 2>&1; then
    fail "db-1 reached web-1, which no permission allows"
fi
echo "db-1 could not reach web-1: no permission allows it"
[ "$(count_log chord-check-relay "relay started")" -eq 1 ] || fail "the relay was restarted"


# =============================================================================
step "7/8  Nothing readable in the middle"
# =============================================================================

stop_relay
start_relay --print-traffic
wait_for_log chord-check-relay "PRINTING EVERY PACKET"

# 0x59 is Y and 0x5a is Z. The relay reads what is sent to itself, which
# shows that a phrase it can read does turn up in what it prints.
ping_from_web_1 100.96.0.1 59
ping_from_web_1 100.96.0.3 5a
docker logs chord-check-relay >"$WORK/printed.log" 2>&1
grep -q "YYYYYYYY" "$WORK/printed.log" || fail "the relay did not print what web-1 sent it"
grep -q "100.96.0.2 to 100.96.0.3, icmp, .* encrypted by the connectors" "$WORK/printed.log" || fail "the relay did not print web-1's packets to db-1 as encrypted"
if grep -q "ZZZZZZZZ" "$WORK/printed.log"; then
    fail "the relay could read what web-1 sent db-1"
fi
echo "the relay printed every packet, and what web-1 sent db-1 was not in it"
for name in web-1 db-1; do
    docker exec "chord-check-$name" /work/bin/chord status | tee "$WORK/status-$name.log"
    grep -q "is encrypted between the two, since" "$WORK/status-$name.log" || fail "chord status on $name does not say its traffic is encrypted"
done

stop_relay
start_relay
wait_for_log chord-check-relay "relay started"


# =============================================================================
step "8/8  chord status and chord server renew"
# =============================================================================

RENEW_WORDS='run `sudo chord server renew`'

c status | tee "$WORK/status-fresh.log"
grep -qF "$RENEW_WORDS" "$WORK/status-fresh.log" && fail "chord status told a fresh folder to renew"

# The relay's certificate made near, with the address init was given. RELAY_NAME
# is crates/chord/src/server.rs's.
c ca issue relay --dir /var/lib/chord --name file-1 --dns-name relay --lifetime 1h
c status | tee "$WORK/status-near.log"
grep -F "the relay's certificate" "$WORK/status-near.log" | grep -qF "$RENEW_WORDS" || fail "chord status did not say the relay's certificate needs renewing"

c server renew | tee "$WORK/renew.log"
grep -qF "the relay has a new certificate; stop \`sudo chord server run\` and start it again" "$WORK/renew.log" || fail "chord server renew did not say the relay has a new certificate"
c status | tee "$WORK/status-renewed.log"
grep -qF "$RENEW_WORDS" "$WORK/status-renewed.log" && fail "chord status still says to renew after chord server renew"

# The relay takes its new certificate by being started again; the connectors
# reconnect by themselves.
docker restart chord-check-relay >/dev/null
wait_for_log chord-check-relay "relay started" 1
tries=0
until docker exec chord-check-web-1 ping -c 2 -W 2 100.96.0.3; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || { docker logs chord-check-web-1 2>&1 | tail -10; fail "web-1 could not reach db-1 after the relay restarted with its new certificate"; }
    sleep 2
done

empty_work
printf '\nPASSED: the quickstart for hosting Chord yourself works, in containers\n'
