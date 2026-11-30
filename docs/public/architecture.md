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
the connector's identity, so it is deleted on both machines once used.
`chord server allow <from> <to> --tcp 5432` lets one connector reach
another, one way: it adds the permission to the file (or the new ports to
one already there), signs the file again, and says to copy the new signed
file to the two machines and what to restart. All of these are the
certificate tool, the relay and the connector as they are.

No packet passes through anything but connectors and relays.

## Identities

Every connector and every relay holds a certificate, and every connection
between them is mutually authenticated with TLS 1.3 inside QUIC. There are no
passwords, shared secrets or flags that turn checking off.

`chord ca init` makes a root CA and three intermediate CAs under it, each
signing one kind of certificate:

| CA | Signs | Lifetime |
|---|---|---|
| Connector CA | Connector certificates | 7 days when a control plane issues them, renewed half way through; a year by default from `chord ca issue connector` |
| Relay CA | Relay certificates | A year by default (`chord ca issue relay`) |
| Configuration signing CA | The certificates that sign configuration | A day, from the hosted control plane; whatever `chord ca sign --lifetime` is given, when hosting it yourself; a year from `chord server init`, as long as the certificate authority |

The root and the three CAs that `chord ca init` makes last a year. Their keys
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

With the hosted control plane, a connector makes its own private key, which
never leaves it, and trades a one-time token and a signing request for its
first certificate. It renews over its connection to the control plane half
way through each certificate's life; a connector can renew only itself. When
hosting without a control plane, `chord ca issue connector` or `chord
server add` generates the key on the signing machine instead, and nothing
renews it; `add` hands the identity over in the one file `chord connector
join` reads, so the key crosses to the connector's machine in whatever way
the person copies that file.

## Permissions

A connector reaches only what a permission lets it reach. Nothing is
reachable by default, and there is no setting that opens a network.

**Where they come from.** Each connector's permissions arrive in a
configuration document signed with ES256 (as COSE, RFC 9052) by a
certificate from the configuration signing CA. A document names the one
connector it is for and a generation number, so it cannot be replayed at
another connector or in place of a newer one. There are two sources, and
both are verified the same way, by the same code:

- **Hosting it yourself:** a person writes a permissions file, and
  `chord ca sign` turns it into one signed document per connector, in one
  file that the relay and every connector read at start. To change anything,
  sign again and restart them.
- **The hosted service:** Chord's control plane compiles what its customers
  set in the Console into the same signed documents, and sends them over
  each relay's and connector's authenticated connection to it.

A relay or connector verifies every document's signature, that its signing
certificate chains to the root through the configuration signing CA and
says it signs configuration and nothing else, and that it is unexpired. A
connector or relay certificate cannot sign a document, and a document saved
on disk is verified again each time it is read.

**Where they are enforced.** The relay enforces them, on every packet. For
each packet a connector sends, the relay first checks the source address is
that connector's own, then checks the packet against the sending connector's
document (destination, protocol and port), then looks the destination up
only in that connector's network, or in another network a permission of its
names. A packet no permission covers is dropped. A
permission to be reached lets through only answers, not new connections the
other way. The connector checks what it sends against its own copy of the
same document, but the relay's check is the one that decides.

## Relay visibility

A relay decrypts each hop. The QUIC connection from a connector ends at the
relay, which has to read each packet to enforce permissions on it, and then
encrypts it again on the connection to the destination connector.

So a relay sees, in the clear, every IP packet that crosses it: addresses,
ports and contents. Whatever the applications on either end do not encrypt
themselves (plain HTTP, an unencrypted database protocol) the relay can read.
When two connectors are on different relays of one cluster, the packet
crosses between the relays as a plain UDP datagram, neither encrypted nor
authenticated, so any machine that can send to a relay's peer port can put
packets onto it; the relays of a cluster must share a private network that
nothing else can reach.

A relay can also, if it is compromised, deliver packets that no permission
allows: a connector checks what it sends, not what it is given. Permissions
are as strong as the relay enforcing them, so run your relays where you
would run anything else that sees your traffic. With the hosted service, the
relays are Chord's.

A relay cannot see a connector's private key, which never leaves the
connector. It cannot read what applications encrypt end to end, such as TLS
between a browser and a server. It cannot sign or alter a configuration
document, so it cannot give a connector permissions or an address the
signer did not.

## Not in this repository

- **The hosted control plane** is the service that turns customers' settings
  into signed documents, issues and renews connector certificates, and tells
  each relay what its connectors may do; it is Chord's hosted product, not
  part of this repository.
- **The Console and the Management API** are where Chord's customers sign in
  and set up their networks, connectors and permissions; they are closed
  too, and nothing in this repository needs them.

The protocol detail is in [masque.md](../masque.md), and what the relay does
with a connection and each packet in
[session-forwarding.md](../session-forwarding.md).
