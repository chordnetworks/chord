# MASQUE, CONNECT-IP, and what quiche gives us

Protocol-level detail for the tunnel between agent and relay. Read
[How Chord is built](public/architecture.md) first.

## The standards involved

| RFC | What it defines | How we use it |
|-----|-----------------|---------------|
| 9000 / 9114 | QUIC and HTTP/3 | Provided by quiche. |
| 8441 / 9220 | Extended CONNECT: a CONNECT request with a `:protocol` pseudo-header | Our CONNECT-IP request. |
| 9297 | HTTP Datagrams and the Capsule Protocol | Datagrams carry IP packets; capsules carry control messages. |
| 9484 | Proxying IP in HTTP (CONNECT-IP) | The tunnel itself. |

## The CONNECT-IP request

The agent opens one HTTP/3 request stream per tunnel:

```text
:method = CONNECT
:protocol = connect-ip
:scheme = https
:authority = relay.example.com
:path = /
capsule-protocol = ?1
```

The relay answers:

```text
:status = 200
capsule-protocol = ?1
```

The stream stays open for the life of the tunnel. Its body is a sequence of
capsules in each direction. Closing the stream ends the tunnel.

Authentication is not part of RFC 9484, and the request carries none. The
connector has already proved who it is in the QUIC handshake, by presenting a
client certificate the relay verifies (see
[How Chord is built](public/architecture.md#identities)); the relay admits the connector
that certificate names, and no header can change that.

## What is standard and what is ours

| Behaviour | Source |
|-----------|--------|
| `CONNECT` + `:protocol: connect-ip` + `capsule-protocol: ?1` request; 2xx response with `capsule-protocol: ?1` | RFC 9484 §4.1, §4.2 |
| Datagram payload = quarter stream id, then context id 0, then the IP packet | RFC 9297 §2.1, RFC 9484 §6 |
| Capsule framing `type | length | value` and the three capsule types | RFC 9297 §3, RFC 9484 §4.7 |
| Unknown capsules skipped; unknown context ids dropped | RFC 9297 §3.2, RFC 9484 §6 |
| Closing the request stream ends the tunnel | RFC 9484 §4.1 |
| A TLS client certificate is required in the QUIC handshake, and names the connector | Ours |
| `403` for a certified connector the relay has no address for | Ours |
| `409` when the connector's address is already live in another session | Ours |
| Each node's address is chosen by the relay's node table and told to the agent over `ADDRESS_ASSIGN` | Policy ours; transport RFC 9484 §4.7.1 |
| The relay assigns unprompted, before the agent asks | RFC 9484 §4.7.1 permits it |
| The gateway address `100.96.0.1` answers ICMP echo requests | Ours |
| Source-address enforcement: a packet whose source is not the session's address is dropped | RFC 9484 §4.7.1 allows it; the relay requires it |
| Overlay MTU of 1280 bytes | Ours; RFC 9484 §6 notes datagrams must fit the QUIC datagram limit |

## Liveness

QUIC closes a connection that hears nothing from its peer for the idle
timeout. The agent sets its idle timeout to 20 seconds and sends a QUIC PING
every 5 seconds while the tunnel is open, so an idle but healthy tunnel
stays up, and a relay that dies without sending a close frame is detected
within about 20 seconds, after which the agent reconnects. The relay keeps
tokio-quiche's default idle timeout and relies on the agent's pings.

## Session lifecycle on the relay

```text
NewFlow event            driver announces the datagram flow for a CONNECT request
Headers event            CONNECT-IP request arrives
  validate headers       protocol::validate_connect_ip_request   (400 on failure)
  Overlay::admit         authenticate, claim address, register, route   (401 / 409)
  200 + capsule-protocol ConnectIpSession::accept
  ADDRESS_ASSIGN         the node's address, unprompted (see below)
  ROUTE_ADVERTISEMENT    the ranges this relay will carry (see below)
  SessionForwarder::run  packets flow until the stream or connection ends
  Overlay::evict         route removed, address released
  stream FIN             ConnectIpSession::close
```

## IP packets: HTTP Datagrams

Each IP packet is one QUIC DATAGRAM frame with this payload:

```text
┌──────────────────────┬──────────────────┬───────────────────┐
│ Quarter Stream ID    │ Context ID       │ IP packet         │
│ (QUIC varint)        │ (QUIC varint)    │ (raw IPv4 bytes)  │
│ RFC 9297             │ RFC 9484, = 0    │                   │
└──────────────────────┴──────────────────┴───────────────────┘
```

- The **quarter stream id** is `request stream id / 4` and ties the datagram
  to the CONNECT-IP request stream. tokio-quiche adds and strips this for us.
- The **context id** is always `0` for IP packets in RFC 9484. Other ids are
  reserved for future extensions; we reject them. We add and strip this.
- Datagrams are unreliable and unordered, like UDP. That is the correct
  semantics for tunnelling IP packets: retransmitting a lost ping would only
  delay TCP's own recovery.

## Control messages: capsules

Capsules travel on the request stream body:

```text
┌──────────────────┬──────────────────┬───────────────┐
│ Capsule Type     │ Capsule Length   │ Capsule Value │
│ (QUIC varint)    │ (QUIC varint)    │               │
└──────────────────┴──────────────────┴───────────────┘
```

RFC 9484 capsule types we support (all IPv4-only here):

| Type | Name | Direction | Purpose |
|------|------|-----------|---------|
| 0x01 | `ADDRESS_ASSIGN` | relay → agent | "Your address is 100.96.0.2/32." |
| 0x02 | `ADDRESS_REQUEST` | agent → relay | "Please give me an address." |
| 0x03 | `ROUTE_ADVERTISEMENT` | relay → agent | "Send me traffic for 100.96.0.0/16." |

Unknown capsule types must be skipped, not treated as errors (RFC 9297 §3.2).

### The address exchange

From Milestone 5 the node's address travels over the wire rather than being
repeated in the agent's own configuration:

```text
relay                                            agent
  |  200 + capsule-protocol: ?1                     |
  | ----------------------------------------------> |
  |  ADDRESS_ASSIGN  id=0  100.96.0.2/32            |   unprompted
  | ----------------------------------------------> |
  |                        ADDRESS_REQUEST  id=1    |   0.0.0.0/0: "any IPv4"
  | <---------------------------------------------- |
  |  ADDRESS_ASSIGN  id=1  100.96.0.2/32            |   answering the request
  | ----------------------------------------------> |
```

The relay assigns unprompted, which RFC 9484 §4.7.1 permits, so the agent does
not pay a round trip before it can create `chord0`. It still sends an
`ADDRESS_REQUEST` so it also works against a relay that only assigns on
demand; the second, identical assignment is a no-op.

Rules the Request ID field imposes:

- In `ADDRESS_ASSIGN` it "SHALL contain the value of the corresponding field in
  the request. Otherwise, this field SHALL be zero" (§4.7.1) — hence `id=0`
  for the unprompted one and `id=1` echoed for the answer.
- In `ADDRESS_REQUEST` ids "MUST NOT be reused by an endpoint and MUST NOT be
  zero" (§4.7.2). Each tunnel is a fresh request stream and asks exactly once,
  so the agent always uses `1`.
- An `ADDRESS_ASSIGN` carries the *full* list of prefixes currently assigned,
  so a later capsule replaces an earlier one rather than adding to it.
- A request that cannot be satisfied is answered with the all-zero address and
  the maximum prefix length, not with an error. The agent treats that as "no
  address" and fails the attempt.

The relay's addresses still come from its static node table: Milestone 5
changed how an address reaches a node, not who decides it.

### The route advertisement

From Milestone 6 the relay also says which addresses it will carry, straight
behind the assignment and before any packet can flow:

```text
relay                                            agent
  |  ADDRESS_ASSIGN  id=0  100.96.0.2/32            |
  | ----------------------------------------------> |
  |  ROUTE_ADVERTISEMENT  100.96.0.0-100.96.255.255 |   protocol 0: any
  | ----------------------------------------------> |
```

- Each advertisement is the *complete* list (§4.7.3), so a later one replaces
  an earlier one. The agent diffs the two and adds or removes kernel routes to
  match; repeating the same list changes nothing, which is what a reconnect
  does.
- Ranges are advertised as a start and end address, not as prefixes, so a
  range that is not a clean CIDR block is split into several before it can
  become a kernel route (`common::ip::range_to_prefixes`).
- Protocol `0` means "any protocol". A route naming a real protocol cannot
  become a kernel route, which matches on destination alone, so the agent
  reports and skips it.
- The advertisement is optional in the RFC. An agent that hears none within
  two seconds warns and falls back to the overlay it was built expecting.
- Nodes may advertise routes too — that is how a subnet connector offers to
  carry traffic for a network behind it. This relay's router is keyed by host
  address, so it declines such an offer by ignoring it.

## What quiche and tokio-quiche already provide

Findings from reading quiche 0.29.3 and tokio-quiche 0.19.1.

### quiche (`quiche::h3`)

- `h3::Config::enable_extended_connect(true)` advertises
  `SETTINGS_ENABLE_CONNECT_PROTOCOL`; `extended_connect_enabled_by_peer()`
  checks the peer did too.
- `SETTINGS_H3_DATAGRAM` is advertised automatically when the QUIC config
  has `enable_dgram(true, ..)`; `dgram_enabled_by_peer()` checks the peer.
- Raw QUIC DATAGRAM send and receive.
- Request headers are arbitrary, so `:protocol` and `capsule-protocol` are
  ordinary headers to it.
- **No capsule parsing at all.** The stream body is opaque bytes.

### tokio-quiche

- The tokio I/O loop, a `listen(...)` accept stream for servers, and
  `quic::connect_with_config(...)` for clients (one connection per socket).
- `ServerH3Driver` / `ClientH3Driver` with an `H3Controller` that exposes
  events and commands over channels.
- `Http3Settings.enable_extended_connect` and `QuicSettings.enable_dgram`.
- **MASQUE datagram flows.** For any request whose method is `CONNECT` and
  which carries a `:protocol` header, the driver computes the quarter stream
  id, prepends/strips it on the wire, and emits
  `H3Event::NewFlow { flow_id, send, recv }`. On the server this event
  arrives *before* the `IncomingHeaders` event for the request. Outbound
  datagrams are `OutboundFrame::Datagram(DgramBuffer, flow_id)`; inbound ones
  arrive on the flow's `recv` as `InboundFrame::Datagram(DgramBuffer)`.
- Inbound flow delivery is best-effort: if the flow's channel is full the
  datagram is dropped. That matches IP semantics.
- Capsules are just `OutboundFrame::Body` / `InboundFrame::Body` bytes.
- Compiles on macOS (used for development) and Linux (the target).

### Mapping our concepts onto tokio-quiche

| Our concept | tokio-quiche |
|-------------|--------------|
| `RelayClient::connect` | `quic::connect_with_config` with a `ClientH3Driver` whose settings enable extended CONNECT and datagrams |
| `RelayServer::run` | `listen(...)` + `ServerH3Driver` per connection |
| CONNECT-IP request | `NewClientRequest { headers, .. }` via `ClientRequestSender` |
| CONNECT-IP accepted | `ServerH3Event::Headers` with the request headers, answered with `OutboundFrame::Headers` |
| The tunnel's datagram flow | `H3Event::NewFlow { flow_id, send, recv }` |
| `IpTunnel::send_packet` | prepend context id 0, then `OutboundFrame::Datagram(buf, flow_id)` |
| `IpTunnel::recv_packet` | `InboundFrame::Datagram(buf)` from the flow's `recv`, strip context id, `IpPacket::parse` |
| Capsules | `OutboundFrame::Body` / `InboundFrame::Body` on the request stream, encoded and decoded by `common/protocol.rs` |

## What we must implement

1. Building and validating the CONNECT-IP request and response headers.
2. Context id handling on every datagram (tokio-quiche only handles the
   quarter stream id).
3. The capsule codec and the three RFC 9484 capsule types.
4. Everything above the tunnel: TUN, routes, overlay routing, IPAM, auth.

## Open questions for later milestones

- Resolved in Milestone 2: extended CONNECT works end to end; tokio-quiche
  creates the datagram flow on both sides and the CONNECT-IP request is
  answered with 200.
- The agent's `send_packet` does not learn whether quiche dropped a
  datagram for being too large; tokio-quiche discards oversized datagrams
  silently. `OVERLAY_MTU` (1280) keeps packets under the limit and is the
  MTU of `chord0`, so the kernel fragments or rejects anything larger
  before it reaches the tunnel.
- The `NewFlow` inbound channel is bounded; its size and behaviour under a
  flood of packets need measuring in Milestone 4.
- Resolved in Milestone 1, reworked in Milestone 9: the agent takes
  `--ca <pem>` to trust a CA other than the system roots, and presents its
  connector certificate. Both are set in a BoringSSL context supplied
  through a tokio-quiche `ConnectionHook`. Quirks worth knowing: tokio-quiche
  only invokes the hook when `TlsCertificatePaths` is also set; if the hook
  returns nothing it silently falls back to a default context, so both
  agent and relay build their context before connecting and fail loudly if
  they cannot; the relay must leave `verify_peer` off, because turning it on
  makes quiche reset the context's verification and drop the demand for a
  client certificate; and quiche enables hostname verification whenever it
  is given a server name, which BoringSSL cannot satisfy for IP literals, so
  the agent omits the server name for IP-literal relays and verifies only
  the chain.
- BoringSSL is compiled from source and needs `cmake` on every build host,
  including the Linux demo machines.
- RFC 9484 §6 also asks endpoints to validate IP header checksums and handle
  TTL; the relay currently only enforces source ownership. Deferred.
