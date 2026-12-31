<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img alt="Chord" src="docs/assets/logo-light.svg" height="52">
  </picture>
</p>

<h3 align="center">Trustless private connectivity between you and your customers.</h3>

<p align="center">And between your own clouds, servers and on-prem machines.<br>One command to join. Open source.</p>

<p align="center">
  <a href="https://github.com/chordnetworks/chord/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/chordnetworks/chord?label=release&color=5b45e0"></a>
  <a href="https://github.com/chordnetworks/chord/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/chordnetworks/chord/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licence: Apache 2.0" src="https://img.shields.io/badge/licence-Apache_2.0-5b45e0"></a>
</p>

<p align="center">
  <a href="#try-it">Try it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-it-is-good-for">What it is good for</a> ·
  <a href="docs/README.md">Docs</a>
</p>

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/splash-dark.svg">
  <img alt="One command, typed on a Linux machine called web-1, puts it on Chord. The machine dials out through its own firewall, which opens no port, to a Chord relay." src="docs/assets/splash-light.svg" width="100%">
</picture>
</p>

Your product needs a database inside your customer's network. On
[Chord Cloud](docs/hosted.md) you ask for just that, and your request lets nothing
through until they approve it. By *trustless* we mean that neither side opens its
network to the other: a permission names what may be reached, and they can take back
what they approved whenever they like.

What your programs send is encrypted from one machine on Chord to the other. The
relay in the middle passes it on, and cannot read it.

Or join up your own: a server in one cloud, a database in another, a machine under a
desk. Each gets a private address, as if they were all on one network, and nothing
reaches anything until you say it may.

## Try it

**Just looking?** [Run all of Chord on your laptop with Docker](docs/try-it.md).
Two minutes, no account, and one block of commands clears it all up.

**For real,** a machine joins Chord by running one command on itself. On a Linux
machine, install `chord`, then join:

```bash
curl -fsSL https://raw.githubusercontent.com/chordnetworks/chord/main/install.sh | sh
sudo chord connector join <token>
```

When it says it `is connected`, that's it: the machine is on Chord. It runs in that
terminal. To keep it running after you close it, or after a reboot,
[make it a service](docs/self-hosting.md#keep-a-connector-running).

What you join with comes from the server in the middle. We can run that server, or
you can.

### We run it

Chord Cloud is Chord, run by us. It is [open by invitation](docs/hosted.md) for
now. Create a connector on our website, the Console, and it gives you the token.

**A shortcut:** if you can SSH to the machine, you can set it up without leaving
your own computer: Linux, or a Mac with Apple silicon. Install `chord` on your
computer with the same `curl` line, then:

```bash
chord connector join <token> --ssh ubuntu@web-1
```

This runs the same join on `web-1` for you. It installs `chord` there first, and
sets it to start again after every reboot.

### You run it

You need one Linux machine the others can reach, with UDP port 443 open. That is
your server. Install `chord` on it with the same `curl` line, then start it:

```bash
sudo chord server init --address relay.example.com
sudo chord server run
```

Leave that running. In a second terminal on the same server, add two machines,
and let one reach the other:

```bash
sudo chord server add web-1 --ssh ubuntu@web-1
sudo chord server add db-1 --ssh ubuntu@db-1
sudo chord server allow web-1 db-1 --tcp 80
```

Your own server makes a small file for each machine, in place of a token. Here
`--ssh` is the same shortcut: it takes the file to the machine and runs the join
there for you.

If your server cannot SSH to a machine, such as one at home, [add it by
hand](docs/self-hosting.md#add-a-machine-by-hand). You carry one file to it to join,
and one more each time you change what it may reach.

Each `add` tells you the machine's new address. Here `db-1` got `100.96.0.3`, so
if it has a web page, `web-1` can now open `http://100.96.0.3`. The other way
round is refused, because you did not allow it. There is no account, and nothing contacts
us. The [full guide](docs/self-hosting.md) also keeps your server running after a
reboot.

## How it works

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.svg">
  <img alt="web-1 is in one private network and db-1 in another. Each dials out to a relay between them. The relay checks every packet: web-1 may reach db-1 on TCP port 80, and everything else is refused." src="docs/assets/how-it-works-light.svg" width="100%">
</picture>
</p>

1. **Each machine dials out.** A small program on it, the *connector*, connects
   to a *relay*. Nothing on the machine listens for connections from the
   internet, so there is no port to open and no firewall rule to add for
   traffic coming in.
2. **The relay sits in the middle.** It is a server every machine can reach. It
   passes traffic from one to the other.
3. **You decide what gets through.** A *permission* says "`web-1` may reach
   `db-1` on TCP port 80". The relay checks every packet against your
   permissions, and drops the rest.
4. **The relay cannot read what it carries.** Each connector encrypts what your
   programs send, with WireGuard's design, so that only the connector at the other
   end can open it. The relay still sees what it needs for its check, such as the
   addresses, the protocol and the ports, and how much is sent and when. This is so
   on Chord Cloud and on a server of your own, with nothing to switch on.

Your programs do not change. They use the private address, as they would on a
local network.

## What it is good for

**Your own machines, wherever they are.** A Raspberry Pi at home, a rented
server, a GPU you pay for by the hour. Put them on Chord and SSH between them.

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/homelab-dark.svg">
  <img alt="Raspberry Pis at home, a rented server and a rented GPU machine, in three different places, all joined through one Chord server that you run, on a machine of its own." src="docs/assets/homelab-light.svg" width="100%">
</picture>
</p>

**An app in one cloud, its database in another.** Allow one port, one way. The
database stays off the internet.

**Things that cannot run Chord.** A printer, a managed database, an old server.
Put a connector on one machine beside it, and
[reach it through there](docs/permissions.md#reach-a-machine-that-cannot-run-chord).

**Your customers' networks.** Your product needs a database inside your
customer's network. With Chord Cloud you ask, they approve exactly that,
and they can take it back whenever they like. With a server of your own there is no
page for them to approve on: whoever runs the server decides. The approval page is
part of Chord Cloud, and is not in this repository.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/customers-dark.svg">
    <img alt="Your product reaches one approved host in each customer's network. Acme and Globex have approved. Initech has not answered yet, so nothing reaches it." src="docs/assets/customers-light.svg" width="640">
  </picture>
</p>

## Good to know

- **The machines you connect open no ports, unless you add one.** If you join a
  machine in *proxy mode*, for where you cannot be root, you can give it a
  [local port](docs/permissions.md#give-a-far-away-host-a-local-port) with `chord
  server port`. That port listens on every address of the machine, so block it in
  the firewall if the machine is on the internet.
- **Machines that join are Linux.** Your own computer can be a Mac, and set the
  others up over SSH. There is no ready-made program for Intel Macs yet, but you
  can [build one](docs/building.md#on-a-mac).
- **All traffic goes through the relay.** Machines do not connect to each other
  directly.
- **Encryption between machines came with Chord 0.1.2.** An older one still works,
  and the relay can read what its programs do not encrypt themselves. `sudo chord
  status` on a machine says which it is, for each machine it shares a permission
  with. Once two have encrypted, they never go back. Here is how to update [with a
  server of your own](docs/self-hosting.md#update-chord) and [on Chord
  Cloud](docs/hosted.md#update-chord).
- **You reach a machine by its address,** not yet by its name.
- **Hosting it yourself means a file, not a web page.** Your permissions live in
  one readable file on your server, and `chord` writes it for you.

[How Chord is built](docs/public/architecture.md) says exactly what each part can
see and do. Read it before you trust us.

## Docs

| | |
|---|---|
| [Try it with Docker](docs/try-it.md) | All of Chord on your laptop, in two minutes |
| [Host Chord yourself](docs/self-hosting.md) | One server, and the machines you add |
| [Use Chord Cloud](docs/hosted.md) | We run the server, you add the machines |
| [Permissions](docs/permissions.md) | Ports, ranges, and machines that cannot run Chord |
| [Renewing](docs/renewing.md) | The one command to run each year |
| [Build from source](docs/building.md) | All you need is Docker |

`chord --help` explains every command too.

## Join in

Bug reports, ideas and pull requests are welcome.
[CONTRIBUTING.md](CONTRIBUTING.md) says how, and it is short. Be kind:
[we mean it](CODE_OF_CONDUCT.md).

Found a security problem? Please don't open an issue.
[Tell us privately](SECURITY.md).

## Licence

This code is open source under the [Apache License, Version 2.0](LICENSE). Use
it, change it, share it. The name Chord is not part of that (section 6), so a
fork needs a name of its own, and may not present itself as Chord's.
