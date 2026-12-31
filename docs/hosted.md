# Use Chord Cloud

Chord Cloud is Chord, run by us. We run the relay and the permissions. You put
your machines on Chord and say what may reach what, on our website, the Console.
Chord Cloud adds one thing you cannot do alone: reaching a machine in **your
customer's** network, where your customer approves each permission, and can take it
back at any time.

> Chord Cloud is open by invitation for now. To ask for an invitation, email
> [colin@chordnetworks.io](mailto:colin@chordnetworks.io). You need no invitation
> to [host Chord yourself](self-hosting.md).

## Put a machine on Chord

You need a Linux machine. **Create a connector in the Console** and it gives you a
token, which works once. Then, on the machine, install `chord` and join:

```bash
curl -fsSL https://raw.githubusercontent.com/chordnetworks/chord/main/install.sh | sh
sudo chord connector join <token>
```

The machine dials out, and it is on Chord. The connector runs in that terminal,
and says `web-1 is connected.` among its log lines, with your machine's name. To start it again later, such as after a reboot:

```bash
sudo chord connector run
```

To have the machine do that by itself, use the shortcut below, or
[make it a service](self-hosting.md#keep-a-connector-running).

`sudo chord status` shows the connector's id, its address, when its certificate ends,
and whether its traffic with each other machine is encrypted.

## Or set it up from your own computer

If you can SSH to the machine, there is a shortcut. It runs the same join there for
you, installs `chord` first if it is missing, and makes the connector a service
that comes back after a reboot. The machine needs systemd, and your login there
must be root or able to use `sudo`.

Install `chord` on your own computer, Linux or a Mac with Apple silicon, with the
same line as above. Then:

```bash
chord connector join <token> --ssh ubuntu@web-1
```

It says what it will do and asks before it does it. Nothing on your own computer
joins anything.

```text
On ubuntu@web-1 this will:
  1. install chord
  2. join Chord as web-1
  3. start web-1 as a service, now and after every reboot
It uses your own ssh. sudo there may ask for your password, more than once.
Continue? [y/N] y
```

And it ends with:

```text
web-1 runs on ubuntu@web-1 as the chord-connector service, and starts again after a reboot. There is nothing to delete.
web-1 is connected.
```

If a step fails, run the same command again. It carries on from where it
stopped.

## Without root

Join in proxy mode, which makes no network interface, so joining and running need
no root. Only the install line does, to put `chord` in `/usr/local/bin`.

```bash
chord connector join <token> --mode proxy --identity-dir ~/.chord
chord connector run --identity-dir ~/.chord
```

The second line starts it every time after, and `chord status --identity-dir
~/.chord` says what it is.

## Our relay cannot read what it carries

What one machine sends another is encrypted between the two, with nothing to switch
on. The relay sees which machine sends to which, on what port, how much and when, and
not what is said. [How Chord is built](public/architecture.md#relay-visibility) has
the detail.

## Update Chord

On the machine, run the install line again, then restart its connector:

```bash
curl -fsSL https://raw.githubusercontent.com/chordnetworks/chord/main/install.sh | sh
sudo systemctl restart chord-connector
```

If the connector runs in a terminal, press Ctrl-C there and start it again, in place
of the second line.

Encryption between machines came with 0.1.2, and two machines encrypt once both have
it. Until then they still reach each other, and the relay can read what their programs
do not encrypt themselves. Once two have encrypted, neither takes anything readable
from the other again. So do not put one back to 0.1.1: the two would stop reaching
each other.

## Take a machine off Chord

On that machine, or over SSH:

```bash
sudo chord connector uninstall
```

This stops the service, if there is one, removes it, and undoes what the connector
set up. A connector running in a terminal is not stopped, so press Ctrl-C there
first.

Then, in the Console, delete the permissions that name the connector, and after
them the connector.

The `chord` program stays, and so does the machine's identity: delete
`/var/lib/chord/identity` if you will put the machine on Chord again.

## If your firewall limits what goes out

A connector only ever dials out. Let it reach:

| Port | What for |
|---|---|
| UDP 443 | the relay, which carries your traffic |
| TCP 8443 | once, to swap its token for a certificate |
| TCP 8445 | to hear what it may reach, and when that changes |

Nothing needs to come in.

## Keys

The machine makes its own private key, and the key never leaves it. Its
certificate is renewed for you before it ends.
