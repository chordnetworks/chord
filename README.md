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

**4. Two connectors, and what may reach what.** Each connector gets a
certificate, written straight into its own folder. Then
`chord/permissions.toml`, whose comments say all of this, names each
connector with its address and relay, and the permissions between them,
each one way. This one lets `web-1` ping `db-1`, and nothing else. Sign it,
and restart the relay so it reads the signed file again.

```bash
c ca issue connector --dir /var/lib/chord --connector 00000000-0000-4000-8000-000000000001 --identity-dir web-1
c ca issue connector --dir /var/lib/chord --connector 00000000-0000-4000-8000-000000000002 --identity-dir db-1
cat >> chord/permissions.toml <<'TOML'

[[connectors]]
name = "web-1"
id = "00000000-0000-4000-8000-000000000001"
address = "100.96.0.2"
relays = ["https://relay:443"]

[[connectors]]
name = "db-1"
id = "00000000-0000-4000-8000-000000000002"
address = "100.96.0.3"
relays = ["https://relay:443"]

[[permissions]]
from = "web-1"
to = "db-1"
protocol = "icmp"
TOML
c ca sign --dir /var/lib/chord /var/lib/chord/permissions.toml --out /var/lib/chord/permissions.signed --lifetime 365d
docker restart relay
for n in web-1 db-1; do
  docker run -d --name $n --network chord-quickstart --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$PWD:/work" -v "$PWD/chord:/var/lib/chord" -w /work alpine:3.23 \
    /work/bin/chord connector run --configuration /var/lib/chord/permissions.signed \
    --identity-dir $n --ca /var/lib/chord/root.crt
done
```

A permission also takes `protocol = "tcp"` or `"udp"` with
`ports = ["5432", "8000-8099"]`, `protocol = "any"`, and
`behind = "10.0.5.0/24"` for a range of machines behind the destination
connector that run nothing themselves.

**5. Traffic crosses, and only where permitted.**

```bash
docker exec web-1 ping -c 2 100.96.0.3        # answered: web-1 may reach db-1
docker exec db-1 ping -c 2 -W 2 100.96.0.2    # 100% packet loss: nothing lets db-1 reach web-1
docker logs db-1 2>&1 | grep refused          # the connector says why
docker exec web-1 /work/bin/chord status --identity-dir web-1
```

**6. Changing it.** Edit the file, sign it again, and restart the relay and
the connectors. Nothing changes until you do.

```bash
cat >> chord/permissions.toml <<'TOML'

[[permissions]]
from = "db-1"
to = "web-1"
protocol = "icmp"
TOML
c ca sign --dir /var/lib/chord /var/lib/chord/permissions.toml --out /var/lib/chord/permissions.signed --lifetime 365d
docker restart relay web-1 db-1
sleep 5
docker exec db-1 ping -c 2 100.96.0.2         # answered now
```

**7. Cleaning up.**

```bash
docker rm -f relay web-1 db-1
docker network rm chord-quickstart
cd .. && rm -rf quickstart
```

On real machines the commands are the same without the containers. On the
machine your connectors can reach, `sudo chord server init --address
relay.example.com`, then `sudo chord server run`; the relay listens on UDP
port 443. Give each connector's machine `chord`, its own identity folder,
`permissions.signed` and `root.crt`, and run the connector as root, since it
creates a network interface.

## Quickstart: hosted

With Chord's cloud, you create a connector in the Console instead of
writing a permissions file, and the connector gets its certificate itself,
by trading a one-time token for it. Its private key never leaves the
machine, and the cloud renews its certificate before it expires.

Build `chord` as in step 1 (`docker buildx build --output type=local,dest=bin .`
writes `bin/chord`), copy it to the Linux machine that is to join, and
there:

```bash
# The Console shows these four when you create a connector.
export CHORD_CONTROL_URL=…
export CHORD_ENROLL_URL=…
export CHORD_CONNECTOR=…
export CHORD_ENROLLMENT_TOKEN=…
sudo -E ./chord connector run --identity-dir /var/lib/chord/identity
```

The first run enrolls and then joins; the token works once, and later runs
use the identity in `/var/lib/chord/identity`. `chord status
--identity-dir /var/lib/chord/identity` says which connector the machine
is, when its certificate expires, and its address.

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
