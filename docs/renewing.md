# Renewing

If you host Chord yourself, some things on your server last a year, then need
renewing. It takes one command. On Chord Cloud you can skip this page:
certificates renew themselves.

| What | Lasts |
|---|---|
| Your certificate authority, which signs the rest | ten years |
| The relay's certificate | a year |
| Each connector's certificate | a year |
| The signed permissions file | a year, starting again each time you `add`, `allow` or `port` |

## See what is due

On the server:

```bash
sudo chord status
```

```text
the authority expires 26 December 2036 (3649 days)
the relay's certificate expires 29 December 2027 (364 days)
web-1's certificate expires 29 December 2027 (364 days)
db-1's certificate expires 29 December 2027 (364 days)
the signed file expires 29 December 2027 (364 days)
```

From 30 days out, a line ends with the command to run. The relay and the
connectors also say so in their logs, once a day.

On a connector's own machine, `sudo chord status` shows that connector's
certificate and signed file.

## Renew it

```bash
sudo chord server renew
```

It gives another year to everything with 30 days or less to go, and leaves the
rest alone. If nothing is due, it says so and changes nothing. Then:

- **The relay's certificate:** restart the relay to pick it up, with `sudo
  systemctl restart chord-server` if you made it a service. Connectors reconnect
  by themselves, which can take half a minute.
- **The signed file:** the relay reads it by itself. No restart.
- **A machine added with `--ssh`:** nothing to do. `renew` puts the new files in
  place and restarts its connector.
- **A machine added by hand:** `renew` writes a new `connectors/<name>.join`.
  Copy it to the machine, stop the connector, and run `sudo chord connector join
  <name>.join`, which starts it again. Then delete the file on both machines. If it
  joined [without root](self-hosting.md#where-you-cannot-be-root), run `chord
  connector join <name>.join --identity-dir ~/.chord` instead.
