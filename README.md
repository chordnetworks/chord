# Chord

Chord connects machines on different private networks so each reaches the
others by a private address. Every machine only dials out, so none accepts
inbound connections, and traffic flows only where a signed permission allows
it, enforced by the relay on every packet. This repository is that network:
the connector, which joins a machine to Chord; the relay, which connectors
dial out to and which enforces every permission; and `chord ca`, the
certificate tool. Chord's hosted service is built on it, and adds what one
party running it alone cannot: private connectivity into your customers'
networks, with a neutral place where you ask and your customers approve or
revoke.

All three are one program, `chord`: `chord connector`, `chord relay` and
`chord ca`. They run on Linux. `chord server` sets up and runs the
certificate tool and the relay together, on the one machine that signs and
relays when you host Chord yourself.

Before reading the code, read [How Chord is built](docs/public/architecture.md):
the parts, the certificates, where permissions are enforced, and what a relay
can and cannot see.

## Quickstart: self-hosted

With no Chord service at all: one command sets up the machine that signs and
relays, a second starts the relay, and then you add two connectors and say
what may reach what. Everything runs in containers on one machine with
Docker, Linux or macOS alike, and takes a few minutes once the first build
is done.

**1. Build `chord`.** It is linked statically, so the one file runs on any
Linux of your machine's processor. `c` runs it once in a throwaway Alpine
container with the folder `quickstart` as its working directory, and
`quickstart/chord` as `/var/lib/chord`, the folder Chord keeps its
certificates and permissions in.

```bash
docker buildx build --output type=local,dest=quickstart/bin .   # several minutes the first time
cd quickstart
mkdir chord
c() { docker run --rm -v "$PWD:/work" -v "$PWD/chord:/var/lib/chord" -w /work alpine:3.23 /work/bin/chord "$@"; }
c version
```

**2. Set up the machine that signs and relays.** Tell it the one thing it
cannot know: the name or address your connectors will dial. Here that is
`relay`, the name its container will have.

```bash
c server init --address relay
#  /var/lib/chord is ready to host Chord:
#    a certificate authority, so this machine can sign (lasts a year)
#    a certificate for the relay at relay
#    addresses for connectors from 100.96.0.0/24
#    permissions.toml, naming no connectors yet, signed into permissions.signed (lasts a year)
#
#  Start the relay with:
#    chord server run
```

Run it again and it says the folder is already set up, and changes nothing.

**3. Start the relay.** It needs no paths: everything is in the folder.

```bash
docker network create chord-quickstart
docker run -d --name relay --network chord-quickstart \
  -v "$PWD:/work" -v "$PWD/chord:/var/lib/chord" alpine:3.23 /work/bin/chord server run
docker logs relay      # serving no connectors yet
```

**4. Two connectors.** `chord server add` gives a connector its own
identity and the next free address, adds it to `chord/permissions.toml`
and signs the file again. It writes one file for the connector's machine,
`<name>.join`, and says what to run there.

```bash
c server add web-1
#  web-1 is added: it has its own identity, and is at 100.96.0.2 inside Chord.
#  permissions.toml names it, and is signed again into permissions.signed (lasts a year).
#
#  Everything web-1 needs to join is in this one file. It holds web-1's private key, so copy it to web-1 only by a way you trust:
#    /var/lib/chord/connectors/web-1.join
#
#  Restart the relay, so it admits web-1. Then, on web-1, wherever you copied the file to:
#    sudo chord connector join web-1.join
#
#  Once web-1 has joined, delete the file on both machines.
#
#  web-1 can reach nothing, and nothing can reach it, until a permission in permissions.toml says so.
c server add db-1      # 100.96.0.3
docker restart relay
```

Run `c server add web-1` again and it says web-1 already exists, and
changes nothing.

Each connector here is a machine of its own: a container with its own
folder, `web-1/` or `db-1/`, as its `/var/lib/chord`. `copy` copies a file
from the signing machine's folder to one of theirs (in a container, since
the files are root's), and `machine` starts one running `chord connector`.

```bash
copy() { docker run --rm -v "$PWD:/w" alpine:3.23 sh -c "mkdir -p \"\$(dirname /w/$2)\" && cp /w/chord/$1 /w/$2"; }
machine() { docker run -d --name "$1" --network chord-quickstart --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$PWD:/work" -v "$PWD/$1:/var/lib/chord" -w /work alpine:3.23 /work/bin/chord connector "${@:2}"; }

for n in web-1 db-1; do
  copy connectors/$n.join $n/$n.join
  machine $n join /var/lib/chord/$n.join
done
sleep 3
docker logs web-1 2>&1 | head -6
#  web-1 has joined, and is kept in /var/lib/chord/identity.
#  Delete /var/lib/chord/web-1.join now: it holds web-1's private key.
#
#  From now on, start web-1 with:
#    sudo chord connector run
docker exec web-1 rm /var/lib/chord/web-1.join
docker exec db-1 rm /var/lib/chord/db-1.join
```

Run `join` on web-1 again, even with db-1's file, and it says web-1 has
joined already, and changes nothing.

**5. What may reach what.** `chord server allow` lets one connector reach
another, one way. This one lets `web-1` ping `db-1`, and nothing else. It
adds the permission to `chord/permissions.toml`, signs the file again, and
says where the new signed file goes on the two machines. Copy it there,
restart the relay so it reads the file again, and start the two machines
again: from now on with `chord connector run` alone. (A container would run
`join` again if restarted, so each is replaced, as a machine is rebooted.)

```bash
c server allow web-1 db-1 --icmp
#  web-1 may now reach db-1 by ping (ICMP).
#  This is one way: db-1 cannot reach web-1 by it.
#  permissions.toml has it, and is signed again into permissions.signed (lasts a year).
#
#  web-1 and db-1 each need the new signed file. Copy
#    /var/lib/chord/permissions.signed
#  to this place on each of their machines:
#    /var/lib/chord/identity/permissions.signed
#
#  Then restart the relay, and then web-1 and db-1.
restart() {
  for n in web-1 db-1; do copy permissions.signed $n/identity/permissions.signed; done
  docker rm -f web-1 db-1 >/dev/null
  docker restart relay
  for n in web-1 db-1; do machine $n run; done
}
restart
```

`allow` also takes `--tcp 5432,8000-8099` or `--udp 53` (with no ports,
every port), `--any` for every protocol and port, and `--behind
10.0.5.0/24` for a range of machines behind the destination connector that
run nothing themselves. Allowing the same two connectors on the same
protocol again adds the new ports to that permission. A mistyped name or
port is refused before anything changes.

Traffic crosses, and only where permitted:

```bash
docker exec web-1 ping -c 2 100.96.0.3        # answered: web-1 may reach db-1
docker exec db-1 ping -c 2 -W 2 100.96.0.2    # 100% packet loss: nothing lets db-1 reach web-1
docker logs db-1 2>&1 | grep refused          # the connector says why
docker exec web-1 /work/bin/chord status --identity-dir /var/lib/chord/identity
```

**6. Changing it.** Allow the other way, then copy the file, restart the
relay and the two connectors, as `allow` says. Nothing changes until you
do.

```bash
c server allow db-1 web-1 --icmp
restart
sleep 5
docker exec db-1 ping -c 2 100.96.0.2         # answered now
```

**7. Cleaning up.**

```bash
docker rm -f relay web-1 db-1
docker network rm chord-quickstart
docker run --rm -v "$PWD:/w" alpine:3.23 rm -rf /w/chord /w/web-1 /w/db-1   # root's files
cd .. && rm -rf quickstart
```

On real machines the commands are the same without the containers. On the
machine your connectors can reach, `sudo chord server init --address
relay.example.com`, then `sudo chord server run`; the relay listens on UDP
port 443. Add each connector there with `sudo chord server add <name>`,
copy the one file it prints to the connector's machine, with `chord`, and
run `sudo chord connector join <name>.join` there, as root, since the
connector creates a network interface; then delete the file on both
machines. After a reboot, `sudo chord connector run` starts it again. Let
one reach another with `sudo chord server allow <from> <to> --tcp <port>`,
copy `/var/lib/chord/permissions.signed` to
`/var/lib/chord/identity/permissions.signed` on each of the two machines,
and restart as it says.

## Quickstart: hosted

With Chord's cloud, you create a connector in the Console instead of
writing a permissions file, and the connector gets its certificate itself,
by trading a one-time token for it. Its private key is made on the machine
and never leaves it, and the cloud renews its certificate before it
expires.

Build `chord` as in step 1 (`docker buildx build --output type=local,dest=bin .`
writes `bin/chord`), copy it to the Linux machine that is to join, and
there:

```bash
# The Console shows this command, with the token, when you create a connector.
sudo ./chord connector join chord_join_…
```

It joins, says so, and runs. The token works once; from then on, and after
a reboot, start it with:

```bash
sudo ./chord connector run
```

`chord status --identity-dir /var/lib/chord/identity` says which connector
the machine is, when its certificate expires, and its address.

## Licence and trademark

The code in this repository is licensed under the
[Apache License, Version 2.0](LICENSE). The name Chord is not: the licence
grants no permission to use it (section 6). You may fork, change and
redistribute the code under the licence, but a fork may not call itself
Chord or present itself as Chord's.

## Contributing

Issues and pull requests are welcome. Every commit must be signed off, which
certifies the [Developer Certificate of Origin](https://developercertificate.org):
that you wrote the change, or otherwise have the right to submit it under
this repository's licence. Sign off with `git commit -s`, which adds a
`Signed-off-by:` line with your name and email.

Before opening a pull request, run what the CI runs:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Building needs `protoc` and `cmake`, besides Rust.

## Reporting a security problem

Please do not open a public issue. [SECURITY.md](SECURITY.md) says how to
report it privately and what happens next.
