# Chord's docs

**Start here**

- [Try it with Docker](try-it.md): all of Chord on your laptop, in two minutes.
- [Host Chord yourself](self-hosting.md): one server, and the machines you add.
- [Use Chord Cloud](hosted.md): we run the server, you add the machines.

**When you need it**

- [Permissions](permissions.md): ports, ranges, and machines that cannot run
  Chord.
- [Renewing](renewing.md): the one command to run each year when you host it
  yourself.
- [Build from source](building.md)

**How it works inside**

- [How Chord is built](public/architecture.md): the parts, the certificates,
  where permissions are enforced, and what a relay can see. Read this before the
  code, or before you trust it.

Two working notes, written while Chord was being built. They help if you are
reading the code, and use some older words for things:

- [The protocol](masque.md): how packets travel inside QUIC.
- [Sessions and forwarding](session-forwarding.md): what a relay does with each
  packet.

Found a security problem? [Tell us privately](../SECURITY.md).
