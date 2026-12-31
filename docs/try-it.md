# Try Chord on your laptop, with Docker

You will run all of Chord on one computer: a relay, and two machines called
`web-1` and `db-1`, each on a private network of its own. `db-1` has a web
page. `web-1` cannot see it, until you allow it with one command.

It takes about two minutes. You need Docker, on Linux or a Mac. There is no
account to make, and nothing contacts Chord.

> This page makes containers called `web-1`, `db-1` and `relay`, and removes them
> at the end. If you already have a container with one of those names, rename it
> first, or it would be removed too.

## 1. Set up

Paste this into a terminal, and use the same terminal to the end.

```bash
IMAGE=ghcr.io/chordnetworks/chord:latest

chord() { docker run --rm -v chord-try-server:/var/lib/chord "$IMAGE" "$@"; }

connect() {
  docker run --rm --entrypoint sh -v chord-try-server:/server:ro -v "chord-try-$1:/var/lib/chord" "$IMAGE" -c "
    test -d /var/lib/chord/identity || chord connector join /server/connectors/$1.join --no-start
    cp /server/permissions.signed /var/lib/chord/identity/" >/dev/null
  docker rm -f "$1-chord" >/dev/null 2>&1
  docker run -d --name "$1-chord" --network "container:$1" --cap-add NET_ADMIN --device /dev/net/tun \
    -v "chord-try-$1:/var/lib/chord" "$IMAGE" connector run >/dev/null
  sleep 3
}

chord version
```

`latest` is the newest release. If you have tried Chord before, run
`docker pull "$IMAGE"` to be sure you have it. To stay on one release, put its
number in place of `latest`, as in `chord:0.1.1`. They are all on the
[releases page](https://github.com/chordnetworks/chord/releases).

You now have two commands. `chord` is the real program, run in a container that
stands for your server. `connect` puts a machine on Chord and, run again, gives
it the newest permissions. On a real machine, `chord server add --ssh` does
that for you.

Now two machines, on two networks that cannot reach each other. `db-1` gets a
page that says hello.

```bash
docker network create chord-try-a
docker network create chord-try-b
docker run -d --name web-1 --network chord-try-a nginx:alpine
docker run -d --name db-1 --network chord-try-b nginx:alpine
docker exec db-1 sh -c 'echo "Hello from db-1" > /usr/share/nginx/html/index.html'
```

## 2. Start your server

Tell it the name your machines will dial. Here that is `relay`.

```bash
chord server init --address relay
docker run -d --name relay --network chord-try-a -v chord-try-server:/var/lib/chord "$IMAGE" server run
docker network connect chord-try-b relay
```

```text
/var/lib/chord is ready to host Chord:
  a certificate authority, so this machine can sign (lasts ten years)
  a certificate for the relay at relay
  addresses for connectors from 100.96.0.0/24
  permissions.toml, naming no connectors yet, signed into permissions.signed (lasts a year)
```

The relay is the one place both machines can dial.

## 3. Put both machines on Chord

```bash
chord server add web-1
chord server add db-1
connect web-1
connect db-1
```

```text
web-1 is added: it has its own identity, and is at 100.96.0.2 inside Chord.
db-1 is added: it has its own identity, and is at 100.96.0.3 inside Chord.
```

Each machine now has a private address inside Chord. Each opened one
connection, outwards, to the relay. Neither opened a port. (`add` says more
than this: it explains how to copy the file to a real machine by hand.)

## 4. Ask for the page

```bash
docker exec web-1 wget -qO- http://100.96.0.3
```

```text
wget: can't connect to remote host (100.96.0.3): Host is unreachable
```

That is Chord working. Both machines are on it, and `web-1` still cannot reach
`db-1`, because nobody has said it may.

## 5. Allow it, and ask again

```bash
chord server allow web-1 db-1 --tcp 80
connect web-1
connect db-1
docker exec web-1 wget -qO- http://100.96.0.3
```

```text
web-1 may now reach db-1 on TCP port 80.
This is one way: db-1 cannot reach web-1 by it.
Hello from db-1
```

`allow` also says where the new permissions file has to go. The two `connect`
lines take it there. On real machines added with `--ssh`, `allow` does that part
for you.

## 6. Try the other way

You let `web-1` reach `db-1`, not the reverse. `web-1` is serving a page too,
so ask for it from `db-1`:

```bash
docker exec db-1 wget -qO- http://100.96.0.2
```

```text
wget: can't connect to remote host (100.96.0.2): Host is unreachable
```

Refused at once, because you never allowed it.

## 7. Clean up

This removes everything this page made, and nothing else.

```bash
docker rm -f web-1-chord db-1-chord web-1 db-1 relay
docker volume rm chord-try-server chord-try-web-1 chord-try-db-1
docker network rm chord-try-a chord-try-b
```

## Next

- [Host Chord yourself](self-hosting.md) on real machines, with the same
  commands and no Docker.
- [Say what may reach what](permissions.md): ports, ranges, and machines that
  cannot run Chord.
