# How Chord is built

This page is for someone reviewing Chord's security before reading its code.
It says what the parts are, how each proves who it is, where permissions are
decided and enforced, what a relay can see, and what this repository does not
contain. Everything here describes the code as it is today.

## Components

Chord connects machines on different private networks so that each reaches
the others by a private address, without any of them accepting inbound
connections. Three parts do it, all in one program, `chord`:

- **The connector** (`chord connector`) runs on each machine that joins, on
  Linux. It creates a virtual network interface (`chord0`), reads the IP
  packets the machine sends into it, and carries them to a relay over one
  outbound connection: QUIC, with the packets inside HTTP/3 datagrams, as
  CONNECT-IP (RFC 9484) describes. A connector can also stand in for machines
  on its local network that run nothing, such as a database, passing traffic
  to them and their answers back. Joined with `--mode proxy`, where root or a
  privileged container is refused, a connector makes no interface and asks
  the machine for nothing: it builds and answers its packets itself, inside
  the process, and is the same connector to the relay in every other way.
- **The relay** (`chord relay`) runs somewhere every connector can reach, such
  as a public server. It accepts connectors' connections, checks each packet,
  and passes it to the connector it is addressed to. Relays can run as a
  cluster sharing a directory in etcd, and pass packets to each other when
  two connectors are on different relays.
- **The certificate tool** (`chord ca`) runs wherever its operator keeps the
  keys. It makes a certificate authority, issues connector and relay
  certificates from it, and signs the file of permissions that relays and
  connectors run from. It never talks to the network.

Chord is run in one of two ways. **Chord Cloud** is Chord run by us: the
relays, the Console where permissions are set, and the keys that sign them.
Or you host Chord yourself.

When you host Chord yourself, one machine usually does both the signing and
the relaying, and `chord server` sets it up: `chord server init --address
<name>` makes, in `/var/lib/chord`, the certificate authority, the relay's
certificate for the name connectors will dial, and a permissions file for
the range 100.96.0.0/24 naming no connectors yet, signed. `chord server
run` then starts the relay from that folder, with no paths to give. `chord
server add <name>` adds a connector: it gives it its own identity and the
next free address, appends it to the permissions file without touching
anything else in it, signs the file again, and writes one file, readable
only by its owner, to copy to the connector's machine: the connector's
private key and certificate, the root certificate and the signed file.
There `chord connector join <file>` checks that the certificate in it
chains to the root in it and that the machine has not joined already,
keeps what it holds in `/var/lib/chord/identity`, and starts the
connector; after that, `chord connector run` alone starts it. The file is
the connector's identity, so it is deleted on both machines once used. With
`--ssh`, `add` does this for you: it sends the same file over your own SSH
connection, joins there, starts the connector as a service, and deletes the
file.
`chord server allow <from> <to> --tcp 5432` lets one connector reach
another, one way: it adds the permission to the file (or the new ports to
one already there) and signs the file again. The relay takes the new signed
file by itself. Each of the two connectors needs it too, and a restart: for a
connector added with `--ssh`, `allow` does both, and for one added by hand it
says what to copy and what to restart. All of these are the certificate tool,
the relay and the connector as they are.

No packet passes through anything but connectors and relays.

## Identities

Every connector and every relay holds a certificate, and every connection
between them is mutually authenticated with TLS 1.3 inside QUIC. There are no
passwords, shared secrets or flags that turn checking off.

`chord ca init` makes a root CA and three intermediate CAs under it, each
signing one kind of certificate:

| CA | Signs | Lifetime |
|---|---|---|
| Connector CA | Connector certificates | 7 days when a control plane issues them, renewed half way through; a year from `chord server add`, and by default from `chord ca issue connector` |
| Relay CA | Relay certificates | A year from `chord server init`, and by default from `chord ca issue relay` |
| Configuration signing CA | The certificates that sign configuration | A day, on Chord Cloud; whatever `chord ca sign --lifetime` is given, when hosting it yourself; a year each time `chord server` signs |

The root and the three CAs that `chord ca init` makes last ten years. Their keys
are files on disk, which suits one person hosting Chord, not a large
deployment.

A connector certificate names exactly one thing, its connector's identifier,
as `spiffe://<trust domain>/connector/<uuid>`. It carries no address,
organization or permission, so changing what a connector may reach never
needs a new certificate. A relay certificate names the relay
(`spiffe://<trust domain>/relay/<name>`) and the addresses connectors dial it
at. A relay accepts a connector's certificate only through the connector CA,
so no other certificate in the PKI, a relay's included, passes as a
connector's. A connector checks that a relay's certificate chains to the
root and, when it dials the relay by a DNS name, that the certificate
carries that name; a relay dialled by IP address is checked against the
root alone.

On Chord Cloud, a connector makes its own private key, which never leaves it,
and trades a one-time token and a signing request for its first certificate.
It renews over its connection to Chord Cloud's control plane half way through
each certificate's life; a connector can renew only itself.

When you host Chord yourself, there is no control plane, and the signing
machine makes each connector's private key: `chord ca issue connector` or
`chord server add` generates it there. `add` hands the identity over in the
one file `chord connector join` reads, so the key crosses to the connector's
machine in whatever way the person copies that file, or over SSH with
`--ssh`.

Nothing renews a certificate by itself when you host Chord yourself.
`chord server renew`, which a person runs, gives another year to each
connector's certificate, the relay's and the signed file, if it has 30 days or
less left. A connector's new certificate comes with a new private key, which
reaches it in the same way as the first.

## Permissions

A connector reaches only what a permission lets it reach. Nothing is
reachable by default, and there is no setting that opens a network.

**Where they come from.** Each connector's permissions arrive in a
configuration document signed with ES256 (as COSE, RFC 9052) by a
certificate from the configuration signing CA. A document names the one
connector it is for and a generation number, so it cannot be replayed at
another connector, or in place of a newer one that a connector or a running
relay holds. There are two sources, and both are verified the same way, by the
same code:

- **Hosting it yourself:** a person writes a permissions file, and
  `chord ca sign` turns it into one signed document per connector, in one
  file that the relay and every connector read at start. To change anything,
  sign again. The relay looks for a new file every two seconds and takes it
  without a restart; a connector reads its copy only when it starts.
- **Chord Cloud:** its control plane compiles what customers set in the
  Console into the same signed documents, and sends them over each relay's
  and connector's authenticated connection to it.

A relay or connector verifies every document's signature, that its signing
certificate chains to the root through the configuration signing CA and
says it signs configuration and nothing else, and that it is unexpired. A
connector or relay certificate cannot sign a document, and a document saved
on disk is verified again each time it is read.

**Where they are enforced.** The relay enforces them, on every packet. For
each packet a connector sends, encrypted or not, the relay reads its headers.
It first checks the source address is that connector's own, or one behind it
that its document says it stands in for, then checks the packet against the
sending connector's document (destination, protocol and port), then looks the destination up
only in that connector's network, or in another network a permission of its
names. A packet no permission covers is dropped. A
permission to be reached lets through only answers, not new connections the
other way. The connector checks what it sends against its own copy of the
same document, but the relay's check is the one that decides.

## Relay visibility

A relay cannot read what one connector sends another. The sending connector
puts each packet, whole, in an envelope that only the receiving connector can
open, and copies onto the outside the few facts the relay enforces
permissions on. The relay reads the outside and passes the envelope on.

```text
what the relay sees                                  what only the two connectors see
[ addresses, protocol, ports, flags ] [ envelope:    the original packet, whole ]
```

**What a relay still sees.** For every packet, its size and when it crossed,
and these headers: the IPv4 header; for TCP the ports, sequence number and
flags; for UDP the ports and length; for a ping its type, code, identifier
and sequence number. For any other protocol, and for the later pieces of a
split packet, only the IPv4 header. So a relay knows which connector talks to
which, over what, how much and when, and not what is said. If it changes any
of those headers, the receiving connector drops the packet.

**How it is encrypted.** With WireGuard's own design, unchanged, from a
maintained library, `gotatun-noise` by Mullvad. Each connector makes a
WireGuard key in memory when it starts, and sends it to each connector it
shares a permission with, signed with the private key of its certificate. The
other side checks that the certificate comes from Chord's root through the
connector CA, that it names the connector the signed permissions put at that
address, and the signature. So a relay cannot stand in for either connector.
Keys are replaced every two minutes while there is traffic.

**What is not encrypted between connectors:**

- **Traffic with a connector that is too old to encrypt,** or that has not
  answered within two seconds. It is carried as it was before, readable by
  the relay, so that connectors can be updated one at a time. `chord status`
  names each such connector. When you host Chord yourself, it is the same with
  permissions last signed by a `chord` older than 0.1.2, which do not say which
  connector is at each address. Once a pair of connectors has encrypted, neither
  ever sends the other anything readable again, or accepts it. Each remembers
  this in its identity folder, under `state/`. If that is deleted, the
  connector starts again as if the two had never encrypted. A relay that
  drops the first messages can keep a pair that has never encrypted from
  starting, and `chord status` shows that too. If it drops them one way only,
  one connector stops sending readable and the other does not know to;
  `chord status` on the first says that traffic is stopped.
- **Traffic with the relay's own address.** A connector takes only two things
  from there: the answer to a ping, and the notice that the relay refused a
  packet. It drops anything else that says it is from the relay.
- **The last step inside a network,** from a connector to a machine behind
  it. That is as it is on the network it crosses.

When two connectors are on different relays of one cluster, a packet crosses
between the relays in a plain UDP datagram, neither encrypted nor
authenticated again, so that link shows what a relay sees. Any machine that
can send to a relay's peer port can put packets onto it; the relays of a
cluster must share a private network that nothing else can reach.

A relay can also, if it is compromised, deliver packets that no permission
allows between two connectors that share one: a connector checks what it
sends, not what it is given. Once the two have encrypted, it cannot make up
the contents of one, because an envelope opens only if the other connector
sealed it. Permissions are as strong as the relay enforcing them.

You can look for yourself: `chord server run --print-traffic` prints every
packet a relay of your own carries. Turn it off afterwards, because whatever
is not encrypted is printed readable.

What else a relay cannot do depends on who hosts it:

- **Chord Cloud:** a relay cannot see a connector's private key, which
  never leaves the connector. It cannot sign or alter a configuration
  document, so it cannot give a connector permissions or an address the
  signer did not. Chord holds the signing keys, away from its relays, so Chord
  itself could sign any permission or issue a certificate for any connector,
  a false one to read traffic with included.
- **Hosting it yourself with `chord server`:** the relay runs on the machine
  that holds every signing key and that made each connector's private key. So
  whoever takes over that machine can sign any permission, and can make a
  certificate for any connector, and so could read what crosses. Guard it as
  you would guard those keys. A relay run with `chord relay` on a machine of
  its own needs none of them, and there it can do neither.

## Other people's code

`gotatun-noise`, `gotatun-crypto` and `gotatun-packet`, which do the
encryption between connectors, are under the Mozilla Public License 2.0. They
are used unchanged, and their source is at
<https://github.com/mullvad/gotatun>. Everything else `chord` is built with is
listed in `Cargo.lock`.

## Not in this repository

- **Chord Cloud's control plane** turns customers' settings into signed
  documents, issues and renews connector certificates, and tells each relay
  what its connectors may do. The relays Chord Cloud runs are the ones in this
  repository; its control plane is closed.
- **The Console and the Management API** are where Chord's customers sign in
  and set up their networks, connectors and permissions; they are closed
  too, and nothing in this repository needs them.

The protocol detail is in [masque.md](../masque.md), and what the relay does
with a connection and each packet in
[session-forwarding.md](../session-forwarding.md).
