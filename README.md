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
`chord ca`. They run on Linux.

Before reading the code, read [How Chord is built](docs/public/architecture.md):
the parts, the certificates, where permissions are enforced, and what a relay
can and cannot see.

## Quickstart: hosting it yourself

With no Chord service at all: make a certificate authority, give a relay and
two connectors certificates from it, write down what may reach what, sign
it, and run them. Everything runs in containers on one machine with Docker,
Linux or macOS alike, and takes a few minutes once the first build is done.

**1. Build `chord`.** It is linked statically, so the one file runs on any
Linux of your machine's processor. `c` runs it once in a throwaway Alpine
container with the folder `quickstart` as its working directory.

```bash
docker buildx build --output type=local,dest=quickstart/bin .   # several minutes the first time
cd quickstart
c() { docker run --rm -v "$PWD:/work" -w /work alpine:3.23 /work/bin/chord "$@"; }
c version
```

**2. A certificate authority, and a certificate for each of three
machines:** a relay, and two connectors called `web-1` and `db-1`.

```bash
c ca init --dir pki
c ca issue relay --dir pki --name file-1 --dns-name relay
c ca issue connector --dir pki --connector 00000000-0000-4000-8000-000000000001 --identity-dir web-1 --lifetime 30d
c ca issue connector --dir pki --connector 00000000-0000-4000-8000-000000000002 --identity-dir db-1 --lifetime 30d
```

The relay's certificate is valid for the name `relay`, the container name
the connectors will dial. Each connector's identity is written straight into
its own folder.

**3. What may reach what, signed.** The permissions file names the network,
each connector with its address and relay, and the permissions between
them, each one way. This one lets `web-1` ping `db-1`, and nothing else.

```bash
cat > chord.toml <<'TOML'
[network]
id = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20"
range = "100.96.0.0/24"

[[connectors]]
name = "web-1"
id = "00000000-0000-4000-8000-000000000001"
address = "100.96.0.2"
relays = ["https://relay:4433"]

[[connectors]]
name = "db-1"
id = "00000000-0000-4000-8000-000000000002"
address = "100.96.0.3"
relays = ["https://relay:4433"]

[[permissions]]
from = "web-1"
to = "db-1"
protocol = "icmp"
TOML
c ca sign --dir pki chord.toml --out chord.signed --lifetime 7d
```

A permission also takes `protocol = "tcp"` or `"udp"` with
`ports = ["5432", "8000-8099"]`, `protocol = "any"`, and
`behind = "10.0.5.0/24"` for a range of machines behind the destination
connector that run nothing themselves.

**4. The relay and two connectors**, each reading the signed file once, at
start.

```bash
docker network create chord-quickstart
docker run -d --name relay --network chord-quickstart -v "$PWD:/work" -w /work alpine:3.23 \
  /work/bin/chord relay run --listen 0.0.0.0:4433 \
  --cert pki/relay-file-1.crt --key pki/relay-file-1.key --connector-ca pki/connector-ca.crt \
  --configuration chord.signed --ca pki/root.crt
for n in web-1 db-1; do
  docker run -d --name $n --network chord-quickstart --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$PWD:/work" -w /work alpine:3.23 \
    /work/bin/chord connector run --configuration chord.signed --identity-dir $n --ca pki/root.crt
done
```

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
cat >> chord.toml <<'TOML'

[[permissions]]
from = "db-1"
to = "web-1"
protocol = "icmp"
TOML
c ca sign --dir pki chord.toml --out chord.signed --lifetime 7d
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

On real machines the commands are the same without the containers: copy
`chord`, the signed file and each machine's own certificate to it, and run
the connector as root, since it creates a network interface.

## Quickstart: with Chord's cloud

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

## Licence, and the name Chord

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
