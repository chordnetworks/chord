# Permissions

Nothing on Chord reaches anything until you say so. A **permission** is you
saying so. It reads like a sentence:

> `web-1` may reach `db-1` on TCP port 5432.

It is always one way. `db-1` can answer `web-1`, and cannot start a connection
of its own. The relay checks every packet against your permissions and drops
what they do not cover.

This page is for people [hosting Chord themselves](self-hosting.md). On Chord
Cloud you set permissions in the Console. All of these run on your server.

## Allow something

```bash
sudo chord server allow web-1 db-1 --tcp 5432
```

First the machine that asks, then the machine that answers, then what for:

| Say | To allow |
|---|---|
| `--tcp 5432` | one TCP port |
| `--tcp 5432,8000-8099` | several, and ranges |
| `--tcp` | every TCP port |
| `--udp 53` | UDP, in the same ways |
| `--icmp` | ping |
| `--any` | everything |

Allow the same pair again and the new ports are added to the ones already there.
Mistype a name or a port and it is refused, before anything changes.

## Reach a machine that cannot run Chord

A printer, a managed database, an old server: put a connector on one Linux
machine beside it, and let that machine pass traffic on.

```bash
sudo chord server allow app-1 db-1 --tcp 5432 --behind 10.0.5.0/24
```

```text
app-1 may now reach 10.0.5.0/24 behind db-1 on TCP port 5432.
```

`app-1` now reaches port 5432 on anything in `10.0.5.0/24`, by its usual
address, through `db-1`. Those machines install nothing. To them, the calls come
from `db-1`'s machine. Chord encrypts the way from `app-1` to `db-1`. The last step,
from `db-1` to the machine beside it, is as your programs send it.

The machine in the middle, here `db-1`, needs `nft`, Linux's firewall tool, from
the `nftables` package. If you install it after `db-1` joined, restart the
connector there. It also has to join the usual way, not in
[proxy mode](self-hosting.md#where-you-cannot-be-root).

## Give a far-away host a local port

This is for a connector in [proxy mode](self-hosting.md#where-you-cannot-be-root),
and only that. A connector there makes no network interface, so programs on its
machine cannot dial the others by address. Instead, give the connector a port
that stands for the host:

```bash
sudo chord server port app-1 15432 10.0.5.20:5432
```

```text
app-1 has the port 15432, which stands for 10.0.5.20:5432.
```

Then copy the new signed file to `app-1` and restart its connector. Put it in the
folder that connector reads, `~/.chord` if you followed our pages. The folder
`chord` prints is only for a connector that joined as root.
[The commands are here](self-hosting.md#give-a-machine-the-new-permissions-by-hand).

Now port 15432 on `app-1` is port 5432 on `10.0.5.20`. A run of ports works too,
and each reaches the same port on the host:

```bash
sudo chord server port app-1 9000-9009 10.0.5.30
```

**Any machine that can reach `app-1` can use the port,** not only programs on
`app-1`. If `app-1` is on the internet, block the port in its firewall.

A port is only a shortcut. It carries nothing until a permission from `app-1`
covers that host, and `chord` tells you if none does. A connector that is not in
proxy mode ignores its ports: programs there use the host's own address.

## Take a permission away

There is no command for this yet. Your permissions are in one plain file,
`/var/lib/chord/permissions.toml`, and each looks like this:

```toml
[[permissions]]
from = "web-1"
to = "db-1"
protocol = "tcp"
ports = ["80"]
```

Delete the block, or take one port out of its list. Then sign the file again:

```bash
sudo chord ca sign --dir /var/lib/chord /var/lib/chord/permissions.toml --out /var/lib/chord/permissions.signed --lifetime 365d
```

The relay reads the new file by itself, and that traffic stops within a second or
two. Then [give both machines the new
file](self-hosting.md#give-a-machine-the-new-permissions-by-hand), so that they
know too. You do this by hand here, even for machines you added with `--ssh`.

## Remove a machine

First [take it off Chord](self-hosting.md#take-a-machine-off-chord), on the
machine itself. Then, on your server, delete its `[[connectors]]` block from
`permissions.toml`, and every `[[permissions]]` and `[[ports]]` block that names
it. Sign the file again, with the command above.

The relay stops letting it in within a second or two, even if you never got to the
machine. The other machines need nothing.

## How a change takes effect

`allow` and `port` write to `permissions.toml`, then sign it into
`permissions.signed`. That signed file is what the relay and the connectors
obey, and they check the signature before they do. The relay notices a new one
without a restart. Editing `permissions.toml` changes nothing until it is signed,
and only your server can sign. So guard your server: whoever controls it decides
who reaches what.

[How Chord is built](public/architecture.md#permissions) has the detail.
