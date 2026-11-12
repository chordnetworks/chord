# Session lifecycle and packet forwarding, in detail

This walks through exactly what the relay creates when a node connects, and
exactly what wakes up, in what order, when one node sends a packet to
another. It zooms in on the relay described in
[How Chord is built](public/architecture.md); read that first for the wider
picture.

The two things worth holding onto going in:

- A **session** is not a struct in the code. It is the informal name for "one
  connected node's tunnel." It is made real by two separate objects: a
  `SessionHandle` and a `SessionForwarder`.
- A `tokio::select!` loop spends almost all of its life parked, doing
  nothing, until exactly one of its branches has something ready. Nothing
  polls in a hot loop; each task is asleep until a specific event wakes it.

## Setup: what exists before any packet flows

This happens once per node, when its CONNECT-IP request is accepted. No
`select!` is involved yet; it is ordinary sequential code.

1. The node's QUIC connection and CONNECT-IP request arrive at
   [`ConnectionHandler::accept_connect_ip`](../crates/relay/src/connection.rs).
   Headers are validated and the bearer token is extracted.
2. [`Overlay::admit`](../crates/relay/src/overlay.rs) authenticates the token,
   then calls
   [`SessionRegistry::register`](../crates/relay/src/sessions.rs), which:
   - Creates a **new, bounded channel** — a queue with a sender end and a
     receiver end (`mpsc::channel(SESSION_QUEUE_CAPACITY)`). This queue
     belongs to this node alone; every node gets its own.
   - Creates a `SessionHandle`, which holds the queue's **sender**, plus the
     node's id, its customer's network, and its address there.
   - Returns `(SessionHandle, queue's receiver)` — the sender and receiver
     are handed to two different places from this point on; nothing holds
     both.
3. Still inside `admit`, the handle is cloned into the
   [`OverlayRouter`](../crates/relay/src/routing.rs): the node's address in
   its network now maps to this handle, e.g.
   `100.96.0.3 in Acme -> SessionHandle`.
4. Back in `accept_connect_ip`, the `200` response is sent and a
   `ConnectIpSession` — the object that actually knows how to send/receive
   HTTP/3 datagrams on this node's QUIC flow — is built.
5. `SessionForwarder` is constructed, bundling together: the
   `ConnectIpSession` (the tunnel), the node's own `SessionHandle`, and the
   queue's **receiver** from step 2.
6. `tokio::spawn(SessionForwarder::run())`. The instant this task starts, it
   enters [`forward_until_closed`](../crates/relay/src/forwarding.rs)'s
   `select!`, with both branches pending (`tunnel.recv_packet()` and
   `self.outbound.recv()`). Nothing is ready, so the task parks here.

After two nodes have connected, the relay holds two running
`SessionForwarder` tasks, both parked in their own `select!`, and a router
with two address-to-handle entries.

**The split that matters**: `SessionHandle` only ever holds the queue's
sender (cheap, `Clone`, shared freely — the router keeps copies, other
sessions get copies). `SessionForwarder` only ever holds the queue's
receiver (never shared, never cloned — exactly one task can ever drain it).
This is what makes "send a packet to node B" safe without a lock: anyone can
push into B's queue, but only B's own forwarder task can ever pull out of
it.

## Forwarding: node A sends a packet to node B

7. A's real machine sends a packet, which arrives on A's QUIC connection.
   This wakes `SessionForwarder(A)` out of its parked `select!` — the
   `inbound = self.tunnel.recv_packet()` branch resolves. (`recv_packet`
   is itself a nested `select!` inside `ConnectIpSession`, choosing between
   its datagram channel and its capsule channel; the datagram branch is the
   one that fired here.)
8. Inside that arm's handler,
   [`handle_inbound`](../crates/relay/src/forwarding.rs), plain sequential
   code runs: the packet's source is checked against A's assigned address,
   then `Overlay::resolve(&handle, packet.destination())` looks `100.96.0.3`
   up in the router, in the network A's session is in, and returns a **clone
   of `SessionHandle(B)`**.
9. `handle_inbound` calls `.try_send(packet)` on that handle. This is not
   async and involves no `select!` — it is an instant, non-blocking push
   into B's queue (or an instant `false` if B's queue is already full).
10. `handle_inbound` returns. `SessionForwarder(A)` loops back to the top of
    its `select!` and parks again, waiting for whatever happens next.
    **A's involvement in this packet ends here.**
11. `SessionForwarder(B)` — a separate task, parked this whole time on its
    `self.outbound.recv()` branch — is woken by step 9's push.
12. It runs that arm: `self.tunnel.send_packet(&packet).await` on
    `ConnectIpSession(B)`, which sends the packet out over B's own QUIC
    connection to B's real machine. `SessionForwarder(B)` then loops back
    and parks in its `select!` again.

Two independent tasks, connected only by one queue: A's forwarder never
touches B's forwarder, never knows it exists, and never waits on it. It
knows only "push into whatever handle the router gave me." B's forwarder
never knows or cares who put a packet in its queue; it just drains
whatever's there and sends it.

## Why this shape

This is the same handle/task split used elsewhere in the codebase (for
example `Netlink`'s connection handle in
[netlink.rs](../crates/connector/src/netlink.rs)): a real resource lives inside
exactly one task, and everyone else gets a cheap, `Clone`-able handle that
only lets them queue a request, never touch the resource directly. It is
what lets the relay serve many sessions concurrently with almost no locking
— the only locks in `Overlay` are for the router/registry/allocator tables
themselves, never for the actual packet-forwarding path.
