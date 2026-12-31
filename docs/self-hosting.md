# Host Chord yourself

You need one Linux machine to be your **server**. It does two jobs: it decides
who may reach what, and it runs the **relay**, which every other machine dials.
Then you add as many **connectors** as you like. A connector is a machine that
is on Chord.

```text
1. Set up the server      chord server init, then chord server run
2. Add your machines      chord server add
3. Say who reaches whom   chord server allow
```

Nothing here talks to Chord the company. There is no account.

New to Chord? [Try it with Docker](try-it.md) first. It is the same journey on
one computer, in two minutes.

## Before you start

- **The server** needs Linux, and a name or IPv4 address the other machines can
  dial, such as `relay.example.com`. Let it accept **UDP port 443**. That is the only
  port you will open anywhere.
- **The machines you add** need Linux. They must be able to send to UDP port 443
  on your server. They open no port.
- To add a machine over SSH, your server must be able to SSH to it. The machine
  needs systemd, and a login that is root or may use `sudo`. Otherwise, add it by
  hand.

## 1. Set up the server

On the server, install `chord`:

```bash
curl -fsSL https://raw.githubusercontent.com/chordnetworks/chord/main/install.sh | sh
```

It checks the download before it installs anything, and puts `chord` in
`/usr/local/bin`. Then tell it the name your machines will dial:

```bash
sudo chord server init --address relay.example.com
```

```text
/var/lib/chord is ready to host Chord:
  a certificate authority, so this machine can sign (lasts ten years)
  a certificate for the relay at relay.example.com
  addresses for connectors from 100.96.0.0/24
  permissions.toml, naming no connectors yet, signed into permissions.signed (lasts a year)

Start the relay with:
  sudo chord server run
```

Everything your server knows is in that one folder, `/var/lib/chord`. It holds
private keys, so back it up somewhere safe. Run `init` again and it says the
folder is already set up, and changes nothing.

`sudo chord server run` starts the relay in your terminal. To keep it running,
and bring it back after a reboot, make it a service instead. If you have one
running already, stop it first with Ctrl-C.

```bash
sudo tee /etc/systemd/system/chord-server.service >/dev/null <<'EOF'
[Unit]
Description=Chord server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/chord server run
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl enable --now chord-server
```

To see what it is doing: `sudo journalctl -u chord-server`. Until you add a
machine, it says it is `serving no connectors yet`.

## 2. Add your machines

A machine joins by running `sudo chord connector join` on itself, with a file from
your server. If the server can SSH to the machine, one command does all of that
for you: it installs `chord` there, takes the file across, and runs the join.

```bash
sudo chord server add web-1 --ssh ubuntu@web-1
```

It tells you what it will do, and asks first. The outputs on this page are
shortened to the lines that matter:

```text
On ubuntu@web-1 this will:
  1. install chord
  2. join Chord as web-1
  3. start web-1 as a service, now and after every reboot
It uses your own ssh. sudo there may ask for your password, more than once.
```

Say yes, and it ends like this:

```text
web-1 is added: it has its own identity, and is at 100.96.0.2 inside Chord.
web-1 runs on ubuntu@web-1 as the chord-connector service, and starts again after a reboot. There is nothing to delete.
web-1 can reach nothing, and nothing can reach it, until a permission in permissions.toml says so.
web-1 is connected.
```

The machine's private key travels inside your own SSH connection, in a temporary
file that only you can read, and that file is deleted as soon as it is used.

Add a second one. `-y` skips the question, which is handy in a script:

```bash
sudo chord server add db-1 --ssh ubuntu@db-1 -y
```

If a step fails, it says which one and why, and puts your permissions back as
they were. Fix it and run the same command again. If the machine had already
joined, it also says what to remove there first.

No SSH from the server, or want to see each step?
[Add a machine by hand](#add-a-machine-by-hand).

## 3. Say who reaches whom

Nothing reaches anything yet. Let `web-1` reach `db-1` on TCP port 80:

```bash
sudo chord server allow web-1 db-1 --tcp 80
```

```text
web-1 may now reach db-1 on TCP port 80.
This is one way: db-1 cannot reach web-1 by it.
```

It then hands the new permissions to both machines and restarts their
connectors. Give them a second to come back. If `db-1` is serving something on
port 80, `web-1` can now get it:

```bash
ssh ubuntu@web-1 curl -s http://100.96.0.3
```

There is more you can say: ranges of ports, UDP, ping, and machines that cannot
run Chord at all. See [Permissions](permissions.md).

## Looking after it

| To | Run |
|---|---|
| See when each machine's certificate ends | `sudo chord status` on the server |
| See one machine's address and relay, and whether its traffic is encrypted | `sudo chord status` on that machine |
| See what one machine is doing | `sudo journalctl -u chord-connector` on that machine |
| Take a machine off Chord | `sudo chord connector uninstall` on that machine. See [below](#take-a-machine-off-chord) |
| Renew what is about to expire | `sudo chord server renew`, in the last month before it does. See [Renewing](renewing.md) |
| Move to a newer Chord | See [Update Chord](#update-chord) |

When traffic is refused, the machine that sent it says so in its log, with the
address it was trying to reach.

## Your relay cannot read what it carries

What one machine sends another is encrypted between the two. There is nothing to
switch on. On `web-1`:

```bash
sudo chord status
```

```text
traffic with 100.96.0.3 is encrypted between the two, since 31 December 2026
```

If a line says `is not encrypted`, it also says why. A Chord older than 0.1.2 is one
reason: [update it](#update-chord).

Want to see for yourself? Your relay can print every packet it carries. On the
server:

```bash
sudo systemctl stop chord-server
sudo chord server run --print-traffic
```

Give the machines half a minute to come back, then send something from `web-1` to
`db-1`. Each packet gets a line like this one, then its bytes, then any text in them:

```text
carried 100.96.0.2 to 100.96.0.3, tcp, 200 bytes, encrypted by the connectors
```

What you sent is not there to read. When you have looked, press Ctrl-C and run `sudo
systemctl start chord-server`. Do not leave the printing on: anything that is not
encrypted is printed readable.

## Update Chord

The server goes first, then each machine. On the server:

```bash
curl -fsSL https://raw.githubusercontent.com/chordnetworks/chord/main/install.sh | sh
sudo chord ca sign --dir /var/lib/chord /var/lib/chord/permissions.toml --out /var/lib/chord/permissions.signed --lifetime 365d
sudo systemctl restart chord-server
```

The second line signs the same permissions again. Do not skip it when you come from
0.1.1: a file that 0.1.1 signed does not say enough for two machines to encrypt. The
machines reconnect by themselves, which can take half a minute.

Then, for each machine, run the same `curl` line on it, and [give it the new
file](#give-a-machine-the-new-permissions-by-hand), which also restarts its connector.
You do this by hand here, even for machines you added with `--ssh`.

Machines you have updated and machines you have not still reach each other. Until both
are done, the relay can read what their programs do not encrypt themselves. Once two
machines have encrypted, neither takes anything readable from the other again. So do
not put one back to 0.1.1: the two would stop reaching each other.

## Add a machine by hand

Without `--ssh`, `add` writes one file for you to carry across. On the server:

```bash
sudo chord server add app-1
```

```text
app-1 is added: it has its own identity, and is at 100.96.0.4 inside Chord.
Everything app-1 needs to join is in this one file. It holds app-1's private key, so copy it to app-1 only by a way you trust:
  /var/lib/chord/connectors/app-1.join
```

Copy that file to `app-1`. If you have never used SSH from your server to `app-1`,
do it once first, with `ssh ubuntu@app-1`, and say yes to its question. Then, on
the server:

```bash
sudo cat /var/lib/chord/connectors/app-1.join | ssh ubuntu@app-1 'umask 077; cat > app-1.join'
```

It works where `sudo` asks for a password, and keeps the file readable only by you.

If your server cannot SSH to `app-1`, go through a computer that can SSH to both.
First, on the server, make a copy that you can read without `sudo`:

```bash
sudo install -m 600 -o $(id -un) /var/lib/chord/connectors/app-1.join .
```

Then, on that computer, once you have used SSH to each of them:

```bash
ssh ubuntu@relay.example.com cat app-1.join | ssh ubuntu@app-1 'umask 077; cat > app-1.join'
```

Delete that copy too, with `rm app-1.join` on the server.

On `app-1`, install `chord` with the same line as above, then join:

```bash
sudo chord connector join app-1.join
```

It joins and starts running, in your terminal. Among its log lines is the one you
want: `app-1 is connected.` Now delete the file on both machines, because it holds
the private key: `rm app-1.join` on `app-1`, and
`sudo rm /var/lib/chord/connectors/app-1.join` on the server. To start the
connector again later:

```bash
sudo chord connector run
```

### Keep a connector running

To have the machine start it by itself, now and after every reboot, stop the one
in your terminal with Ctrl-C and make it a service. `add --ssh` does this for you.

```bash
sudo tee /etc/systemd/system/chord-connector.service >/dev/null <<'EOF'
[Unit]
Description=Chord connector
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/chord connector run
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl enable --now chord-connector
```

### Give a machine the new permissions by hand

A machine added by hand is updated by hand, after each `chord server allow` or
`chord server port` that names it. `chord` reminds you, and says which machines.
Copy one file from the server, `/var/lib/chord/permissions.signed`, to
`/var/lib/chord/identity/` on the machine, and restart its connector.

If the server can SSH to the machine, and the connector is a service there, that
is:

```bash
scp /var/lib/chord/permissions.signed ubuntu@app-1:
ssh -t ubuntu@app-1 "sudo install -m 644 permissions.signed /var/lib/chord/identity/ && sudo systemctl restart chord-connector"
```

A connector that joined [without root](#where-you-cannot-be-root) reads the folder
it was given, `~/.chord` on this page. The folder `chord` prints,
`/var/lib/chord/identity/`, is only for a connector that joined as root. On the server:

```bash
scp /var/lib/chord/permissions.signed ubuntu@app-1:.chord/
```

Then, on `app-1`, stop the connector with Ctrl-C and start it again with
`chord connector run --identity-dir ~/.chord`.

Adding a name twice, or joining a machine twice, is refused, and changes
nothing.

## Take a machine off Chord

On that machine:

```bash
sudo chord connector uninstall
```

This stops the service, removes it, and undoes what the connector set up on the
machine. A connector running in a terminal is not stopped, so press Ctrl-C there
first. Or do it from somewhere that can SSH there:

```bash
ssh -t ubuntu@web-1 sudo chord connector uninstall
```

Two things stay behind. The `chord` program does, and so does the machine's
identity, in `/var/lib/chord/identity`. If you will add the machine again, under
any name, delete that folder first:

```bash
sudo rm -r /var/lib/chord/identity
```

Your server still knows the machine, and would let it back in. To stop that,
[remove it from your permissions](permissions.md#remove-a-machine).

It removes the `chord-connector` service that `--ssh` makes, or the
[one on this page](#keep-a-connector-running). If you wrote a different one, stop
and remove it yourself. A connector in proxy mode set nothing up, so stop it and
delete its folder, `~/.chord`.

## Where you cannot be root

A connector normally makes a network interface, which needs root. Where you
cannot have that, join in **proxy mode**. It makes no interface, so joining and
running need no root. Only the install line does, to put `chord` in
`/usr/local/bin`.

```bash
chord connector join app-1.join --mode proxy --identity-dir ~/.chord
chord connector run --identity-dir ~/.chord
```

The second line starts it every time after, and `chord status --identity-dir
~/.chord` says what it is. Programs on that machine reach the
others through [ports](permissions.md#give-a-far-away-host-a-local-port). A
connector in proxy mode cannot pass traffic on to a range of machines behind it.

## In containers

The released image holds the same program, and running it is the same as typing
`chord`. A connector in a container needs the `NET_ADMIN` capability and the
device `/dev/net/tun`, or proxy mode. Keep `/var/lib/chord` in a volume. Join
once with `--no-start`, then run the container with `connector run`, so that a
restart does not try to join again. [Try it with Docker](try-it.md) does exactly
this.
