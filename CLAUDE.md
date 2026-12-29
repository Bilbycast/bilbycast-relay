# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

bilbycast-relay is a **stateless** relay server written in Rust that provides NAT traversal between edge nodes — stateless *as a forwarder*; the optional, default-off viewer-distribution role described below deliberately is not, since it re-indexes its on-disk origin window at startup (`OriginStore::adopt_existing`) and writes the manager-pushed `distribution` block back into the config file (`persist_distribution_config`), so both survive a restart. It is a generic, **opaque per-path forwarder**: it pairs the two ends of each path by tunnel ID and forwards data between them, never inspecting, terminating, or combining the streams it carries (it sees only `[16-byte tunnel_id][AEAD ciphertext]`). It carries three logically distinct path types, all forwarded the same opaque way:

- **QUIC tunnels** — TCP streams + UDP datagrams over QUIC/TLS 1.3 (`:4433`, `server.rs` + `session.rs`).
- **Native SRT/RIST over relay** — plain UDP, no QUIC (`:4434`, `udp_relay.rs`), so SRT/RIST keep their own ARQ + congestion control without QUIC's per-packet overhead or a second congestion controller.
- **Individual bond legs** — a relayed bond leg is just a native plain-UDP tunnel. Bond aggregation, cross-leg ARQ, FEC, and reordering run **end-to-end edge↔edge**; the relay forwards each leg opaquely. **There is no "bond bridge"** — the relay does not terminate or combine bonds (the earlier bond-bridge design was removed).

Every path is established by both edges dialing *out* (so both ends can be behind NAT), can go direct or over any relay in any combination, and may use a primary + backup relay. The relay can run with zero config, but supports optional security hardening: Bearer token authentication for the REST API (`api_token`, which `packaging/install-relay.sh` generates unless given one; without it the REST API names tunnels and edges only to callers on the relay's own host) and per-tunnel HMAC-SHA256 bind authentication (managed via `authorize_tunnel`/`revoke_tunnel` commands from bilbycast-manager).

## Build & Development Commands

```bash
cargo build                  # Build debug
cargo build --release        # Build release
cargo run                    # Run with defaults (no config needed)
cargo run -- -c relay.json   # Run with optional config file
cargo run -- --quic-addr 0.0.0.0:4433 --api-addr 0.0.0.0:4480  # CLI overrides
cargo test                   # Run all tests (unit + integration)
cargo test --lib             # Unit tests only
cargo test --test integration # Integration tests only
cargo test test_name         # Run a single test by name
```

**Logging**: Controlled via `RUST_LOG` env var (default: `bilbycast_relay=info`).

**Optional security**: Set `api_token` in config to require Bearer token auth on REST API endpoints (the installer generates one; without it the tunnel, native-UDP session and edge listings answer only callers on the relay's host and `/metrics` leaves out its per-tunnel series for any other — see the REST API bullet below). Per-tunnel bind authentication is enabled automatically when the manager sends `authorize_tunnel` commands; set `require_bind_auth: true` to additionally reject binds for tunnels without a pre-registered authorization (fail-closed — recommended for production, but it gates **both** planes, so a manager-less relay that flips it refuses every bind and goes off air). On the **native plain-UDP plane** the consequence is stronger than on QUIC: the rendezvous latch turns a source address into a *send* target, so an unauthenticated `Register` for an unauthorized tunnel can **move** a slot and redirect live media to the sender (media hijack), not merely join a tunnel.

## Architecture

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full architectural diagram.

The relay runs up to four concurrent tasks:
- **QUIC server** (default `:4433`) — accepts edge node connections, handles tunnel binding, and forwards data
- **Native-UDP relay** (default `:4434`, `udp_relay.rs`) — the plain-UDP data plane for native SRT/RIST over relay and for individual bond legs. Enabled by default (`udp_relay_enabled`). Bind failures are **non-fatal**: the relay logs, drops the `udp-relay` and `udp-peer-liveness` capabilities, and continues QUIC-only (an upgrade never bricks a relay over a busy port). See "Native-UDP relay data plane" below.
- **REST API** (default `:4480`, Axum) — read-only endpoints: `/health` (always public), `/metrics`, `/api/v1/tunnels`, `/api/v1/udp-sessions`, `/api/v1/edges`, `/api/v1/stats`. Plus two mutating endpoints: `DELETE /api/v1/tunnels/{id}` and `DELETE /api/v1/udp-sessions/{id}` — administrative escape hatches to tear down an orphaned QUIC tunnel / native-UDP session when the manager (the normal cleanup path) is unavailable. The tunnel DELETE force-removes the live tunnel entry (`force_remove_tunnel`, as the WS `close_tunnel` does), notifying its edges with `TunnelDown`, which edges after v0.117.0 answer by binding it again. Under `require_bind_auth` it revokes the bind authorization first, so that they are refused; without it the authorization stays, because it is what refuses everyone else. **Fail-closed**: both DELETEs return `403` unless `api_token` is configured, wherever the caller is (a destructive route must never be reachable unauthenticated). If `api_token` is configured, all endpoints except `/health` require `Authorization: Bearer <token>` (`401` without it). Without it `auth_middleware` puts a `Sight` on each request: `Full` for a caller on the relay's host — a loopback peer (`ConnectInfo`, which is why `api::serve` serves with `into_make_service_with_connect_info`; a request without one is not local) carrying none of `Forwarded` / `X-Forwarded-For` / `X-Real-IP`, so a proxy on the host that names whom it forwards for is not taken for a local caller — and `Aggregates` for any other. `Aggregates` gets `/health`, `/api/v1/stats` and `/metrics` without its per-tunnel series (`bilbycast_relay_tunnel_*`, labelled `tunnel_id`; a comment line says why), and the three listings refuse it with `403` (`listings_need_full_sight`, a `route_layer` on the router holding them, so a listing added there cannot miss it; not a `layer`, which would also wrap that router's fallback, which the merges make the whole API's, and answer every unknown path `403` instead of `404`), because a tunnel id is what a bind or a `Register` names and an edge's address is where its media goes. Up to v0.21.0 the GETs answered anyone who reached the port, and the installer set no token unless asked; a relay whose API listens beyond loopback with no token now logs a warning at startup and raises a Warning `relay_api_token_unset` (category `manager`), and one whose API listens on loopback alone logs a warning that a reverse proxy on the host setting no forwarding header passes the listings to everyone it serves (no event: nothing off the host reaches that API but through a proxy on it). The manager calls none of these routes (it has `list_tunnels` / `list_edges` / `list_udp_sessions` on its link). Invalid UUID → `400`, unknown tunnel/session → `404`.
- **Manager client** (optional) — persistent outbound WebSocket to bilbycast-manager for centralized monitoring, stats streaming (1s interval), health (15s), and command handling

Main uses `tokio::select!` over the QUIC server, the REST API, the manager client and a stop signal (SIGTERM or SIGINT, `shutdown::listen`): any of those ending ends the process, but first every edge's QUIC connection is closed with `protocol::CLOSE_SHUTTING_DOWN` and the reason `relay shutting down` (`server::close`; new connections refused, the sessions closed raise no events and tell no peer, `SessionContext::stopping`) and the REST API answers what it has been asked, within `shutdown::GRACE` (2 s; a REST request still open gets one more second at most, inside the unit's `TimeoutStopSec=10`), then it exits 0. `main` is not `#[tokio::main]` but `shutdown::run`, which gives the runtime `shutdown::RUNTIME_GRACE` (1 s) at most once the relay has stopped, because tokio's own runtime drop waits without limit for a blocking task in flight (a DNS lookup on the manager link, an origin file operation). An edge after v0.118.0 connects again on that code, to a tunnel's other relay at once, or with one relay to this one after its usual second, and takes this relay refusing it for 15 s as its restart. Edges are back before the manager has re-sent the restarted relay its tunnels' authorizations, so under `require_bind_auth: true` with a manager configured the relay **holds** the bind of a tunnel it has no tokens for (`bind_hold.rs`, `docs/ARCHITECTURE.md` § Stopping, "Binds Held for Their Tokens"): answered when the authorization comes, as any bind, or refused as before (a Warning `Tunnel bind rejected: invalid token` here) once its hold has run out. Binds are held from the start until 30 s after the relay first authenticated with the manager (60 s if it has not). A connection's first bind of a side is held until then, and `bind_hold::HOLD` (12 s) at least, because every edge release waits for that answer without a limit; a bind of a side the connection has had answered is held `HOLD` at most, because an edge from v0.118.0 on gives that one up after 15 s (`bind_hold::Lasts`). At most 4096 are held on the relay, 16 on a connection and `max_connections_per_ip` on an address, and a bind past one is refused at once with a Warning `Tunnel bind not held for its tokens: no room` (`relay_dos_suspect`, at most one in 10 s); a bind of a tunnel that has tokens is never held. So an edge up to v0.117.0, which does not read a refusal and stayed `connecting` when refused until its connection ended (an edge restart, a `disconnect_edge`, the relay's next stop), now comes back after a restart, a manager slow to come up included; it still sticks when no authorization comes in time (a manager unreachable for a minute, a tunnel deleted meanwhile) or its bind finds no room. Up to v0.21.0 SIGTERM killed the relay with every connection open and, since a restarted relay had new stateless-reset keys, edges waited out their 25 s idle timeout (`docs/ARCHITECTURE.md` § Stopping). A relay that is **killed** (SIGKILL, the OOM killer, a crash) still closes nothing, but after v0.21.0 one with a node secret keeps its QUIC stateless-reset and connection-ID keys across the restart: `server::EndpointKeys` derives both with HKDF-SHA256 from `manager.node_secret` (enabled manager link or not; an empty one is none) and the endpoint's bound address, one set per endpoint (the `:4433` listeners and the distribution ingest's `:4486`), since an endpoint sharing another's key but not its connections would reset that one's connections for anybody who sent it their IDs (RFC 9000 §10.3.2, §21.11). So the restarted relay answers each edge's next packet with a stateless reset and the connection ends at once — every such packet: the derived config drops quinn's 20 ms spacing between resets (`min_reset_interval(ZERO)`), since quinn reads the clock once per read of its socket, so any spacing answers one of the probes that arrive together after a crash and the rest wait for their next, doubled, probe (32 edges not all reset in 3 s at 20 ms, 64 up to 7.6 s at 1 ms, all 64 in 5 ms with none; a reset goes only to a connection ID carrying the key's signature, but any client is handed one in the answer to its handshake, so what makes this safe is that a reset is smaller than the packet that drew it — it amplifies nothing — and what is given up is quinn's bound of 50 a second on that reflection). A relay without a secret keeps quinn's random keys and spacing; registering, a `rotate_secret` or a moved listener changes them at the next start, which then goes without the reset. An edge takes a reset as a lost connection, not as the relay's restart (`relay_stopping: false`): it connects to this relay again after its usual second, whatever other relay its tunnel has, and an edge after v0.118.0 opens no 15 s restart window for it. A start after a kill is a start like any other — `main` opens the hold and `QuicServer::bind` derives the keys from the config file before the listener is up — so under `require_bind_auth: true` with a manager the edges it resets are held for their authorizations as those a stop closed are, and come back when it does, an edge up to v0.117.0 included. What differs is only a refusal (the hold run out, or no room): on an edge after v0.118.0 it is a Critical even within 15 s (`docs/ARCHITECTURE.md` § A Relay That Did Not Stop). The reset needs no upgrade order: the restart onto this release resets nothing, since the binary it replaces drew random keys. The manager link is not stopped, but from the start of the stop it refuses `rotate_secret` without writing the file, since the process may exit before the answer leaves. The native-UDP plane needs nothing at a stop. Viewer distribution, when it runs, is cancelled at the stop and closes what it holds in the same bound before `run_distribution` returns `Ok` (`stop_politely`, `shutdown::GRACE` at most): every WebRTC session it runs (WHEP viewers, WHIP ingests, cascade pulls, all spawned on `DistributionState::tasks`, a `TaskTracker`) is sent an RTCP BYE and a DTLS close_notify, its QUIC ES ingest connections are closed with `CLOSE_SHUTTING_DOWN`, and its HTTP listeners stop accepting; `supervise::watch_distribution`, told by the stop signal that the relay is stopping, raises nothing for that return. `until_stopped` takes a listener's end seen once the stop has fired for the stop too (a biased `select!`, then a check of the token), because an ingest with no connection ends in the poll that sees the stop and on the multi-threaded runtime can be seen first; returning then would let the exiting runtime drop sessions before their close. What the subsystem spawns stops on a child of the relay's stop token, which also fires at every return, so the ingest closes with `CLOSE_SHUTTING_DOWN` only when the relay's own token has fired, and otherwise (distribution stopped while the relay runs) with code 0 and `distribution stopped`. Up to v0.21.0 distribution ended with the process, unannounced. `bilbycast-portal` stops on SIGTERM / SIGINT the same way, answering requests in flight for up to 2 s, and runs on `shutdown::run` too. The two **optional** tasks — the native-UDP plane and the viewer-distribution subsystem — are deliberately **not** in that select (relay#15: an origin directory left owned by root put a production relay into a restart loop, forwarder and all, on a host that used no distribution). `supervise.rs` watches each instead: when one ends — an error, an unexpected return, a panic — it logs, records the reason on `RelayStats` (`mark_distribution_stopped` / `mark_udp_relay_stopped`, sticky for the life of the process), which withdraws the subsystem's capability bits and puts `distribution_error` / `udp_relay_error` on the manager health and `"distribution"/"udp_relay": "stopped"` on the public `/health`, and raises a Critical event (`relay_distribution_stopped` / `relay_udp_plane_stopped`). Distribution is not restarted in-process — the origin takes `DistributionControl::drop_rx` once, so a second run would silently lose drops — so recovery is fixing the cause and restarting the service, and until then every `configure_distribution` push is refused (`distribution_refusal` in `manager/client.rs`; acked, the manager settled drop debts and deleted expired sessions' rows for drops nothing would make). The native-UDP plane's bind is retried (`supervise_udp_relay`, 5 s doubling to 60 s), since a failed bind is often transient and systemd's restart used to be its retry; a bind that succeeds clears the stop and raises Info `relay_udp_plane_recovered`. A plane that stops after binding stays stopped. `run_distribution` returns `Ok` only when its token is cancelled (which only the relay's stop does), once it has closed what it holds; a listener that stops ends it with an `Err` naming that listener, the origin root is named in its error, and every return cancels the subsystem's own token (a child of the one it was given, which is the relay's stop and is left alone) so the tasks it spawned stop with it.

### Connection Lifecycle

1. Edge connects via QUIC and opens a bidirectional control stream
2. Edge sends `Hello { protocol_version, software_version }` as the first message. Relay responds with `HelloAck`. Version mismatches are warned but don't reject the connection. Old edges that skip this step are handled gracefully
3. Edge optionally sends `Identify { edge_id }` with its manager node_id (enables topology correlation in the manager UI)
4. Edge sends `TunnelBind` with a tunnel UUID, direction (ingress/egress), and optional `bind_token` (HMAC-SHA256). If the relay has pre-authorized tokens for this tunnel (via manager `authorize_tunnel` command), the bind_token is verified. When no authorization is registered, behaviour is controlled by `RelayConfig::require_bind_auth`: `false` (default, backwards compatible) allows unauthenticated bind; `true` rejects with `TunnelDown { reason: "bind authentication failed" }` — after a hold for the authorization while a relay that has just started waits for its manager to send them again (`bind_hold.rs`, see the stop paragraph above). Recommended value for production: `true`. The same flag gates the native plain-UDP plane's `Register` (`udp_relay.rs`), where the permissive default is stronger medicine: the rendezvous latch turns a source address into a *send* target, so an unauthenticated `Register` for an unauthorized tunnel can **move** a slot and redirect live media to the sender (media hijack), not merely join a tunnel. A token that comes after the binds is applied to them by `TunnelRouter::authorize_tunnel`: the relay remembers the digest each bind showed, a holder that showed the right one keeps its side, a side taken from a connection that had shown it goes back to that connection (also when the side, or the whole tunnel, is empty by then), and any other holder keeps it until a bind shows the token. A connection that lost its side to a bind with the *same* token does not have it again: that is a newer connection of the same edge, or a clone. **Never cut a holder off for want of the token alone**: an edge the manager could not reach during a rotation, or one with no bind secret, looks the same as a stranger. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) § Tokens That Come After the Binds, which has the manager's orders
5. When both sides of a tunnel bind, the relay notifies both edges with `TunnelReady`. What becomes of the tunnel later is told on streams the relay opens, and the reason of a `TunnelDown` is protocol: `protocol::PEER_DISCONNECTED` / `PEER_UNBOUND` are about the peer, any other about the edge's own side, which a newer edge then binds again (§ What an Edge Is Told)
6. Data flows: TCP via bidirectional QUIC streams (with `StreamHeader`), UDP via QUIC datagrams (16-byte UUID prefix). Only a connection that holds a side of the tunnel may send on it, and it sends as that side: anything else is dropped (a datagram) or reset with code 1 (a stream), uncounted and logged at debug. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) § Who May Send into a QUIC Tunnel

### Native-UDP relay data plane (no QUIC)

`udp_relay.rs` is the additive sibling of the QUIC path, carrying **native SRT/RIST over relay** and **individual bond legs** over plain UDP (default `:4434`). It exists because SRT/RIST (and the bond) run their own ARQ + congestion control; wrapping them in QUIC adds per-packet AEAD/header overhead plus a second congestion controller fighting theirs.

- **Source-address rendezvous**: each edge connects *outbound* and periodically (~every 5 s) sends an authenticated `UdpRelayControl::Register { tunnel_id, direction, bind_token }` control datagram. The relay latches that edge's post-NAT source address into the tunnel's ingress/egress slot (lock-free atomic `SocketAddr`). Because both edges dial out, **both ends can sit behind NAT**. The latch is **not** plain last-writer-wins. A slot that has itself carried media does not move to a different source **IP**: the `Register` is refused (`LatchResult::RejectedSlotHeld`, manager event `relay_slot_takeover_refused`, no `Ack` — acking would confirm the tunnel id is real) until `SLOT_TAKEOVER_GRACE_MS` (12 s, monotonic clock, sized as two missed 5 s keepalives and well inside the 30 s idle reap) has elapsed since the last datagram forwarded *from that slot's own address* — unless the `Register` shows the token registered for the slot and the holder's last accepted one did not (`LatchResult::TookOver`, Warning `relay_unproven_holder_replaced`), which is how an edge gets its slot from a stranger that got it while no token was registered. The stamp is source-side — `forward_target` stamps the slot a datagram arrived **from**, and `Register` keepalives deliberately do not stamp, so a slot earns protection by carrying traffic rather than by claiming it — which means on a one-way path only the transmitting end's slot is protected and a receive-only slot stays last-writer-wins until it sends. The hold-down raises the cost of a takeover; `require_bind_auth: true` is the actual control. A same-IP port rebind (NAT rebinding, socket rotation, edge restart on the same host) is always allowed, and a slot that has never carried media is byte-identical to the old behaviour. Separately, `is_latchable_source` refuses an address no host can own (unspecified / multicast / broadcast / port 0), and a `Register` whose address already occupies this tunnel's *opposite* slot is refused because the session would then forward to its own source (`LatchResult::RejectedInvalidSource`, event `relay_invalid_source_addr`). Both checks sit inside `latch`, at the router's own choke point, so a future caller cannot reopen them.
- **Opaque forwarding**: media datagrams use the identical `[16-byte tunnel_id][AEAD payload]` framing as the QUIC datagram path. The relay forwards each verbatim to the *opposite* latched slot. It holds no media key — for a bond leg this means bond reassembly/ARQ/FEC are invisible to the relay.
- **Control multiplexing**: control datagrams are distinguished from media by a reserved **nil (all-zero) UUID** prefix; real tunnel IDs are random v4 UUIDs (validation rejects nil), so there is no collision. The relay `Ack`s each accepted register — an edge that stops receiving acks treats the relay as dead and fails over (enabling primary + backup relays per leg).
- **Per-slot liveness (after v0.20.0)**: `ready` keeps its meaning — both slots hold an address — and the `Ack` adds `peer_live` (the opposite slot was **heard** in the last 16 s, `PEER_LIVE_MS`: a `Register` accepted from it, or media forwarded from its latched address, monotonic clock), `live_ms` (how long both slots have been heard without a break, as `Register`s observe it; `0` when `peer_live` is false; restarts when either side had a break or the slot was taken over; capped at seven days, `MAX_LIVE_MS`, the ceiling an edge after v0.117.0 reads it at — it takes more as seven days), `relay_id` (32 lowercase hex, new each process start) and `seq` (echo of the `Register`'s). All four are optional on the wire, so an edge up to v0.117.0 reads the `Ack` as before, and an `Ack` carrying `peer_live` is how an edge after v0.117.0 knows this relay reports liveness. With it a pair of those edges, each holding a socket on both of a tunnel's relays, meets on whichever relay both reach and fails back to the primary together (the rules are the edge's: `bilbycast-edge/docs/configuration-guide.md`). A `Register` may carry `standby: true` — the edge's media goes through the tunnel's other relay and it registers here only to be found — and a session whose two slots are both heard and both standing by is `"standby"`, not `"active"`, and is not counted in `udp_sessions_active`. Session status goes by heard slots, not latched ones: `active` / `standby` / `waiting_ingress` / `waiting_egress` / `empty`. A slot is answered at most four times a second (`ACKS_PER_SLOT_PER_SECOND`; a `Register` past that latches and gets no `Ack`), because every `Ack` now outweighs the smallest `Register` that earns one, which would otherwise make the relay reflect more at a forged source than it was sent.
- **Slot clearing (after v0.20.0)**: every 10 s the reaper, after removing whole idle sessions, **clears** each slot nothing has come from (`Register` or media) for 30 s in a session the other side keeps alive — address, socket, stamps, shown token and standby flag — so `ready` stops saying a peer is present after it moved to the other relay; up to v0.20.0 such a slot stayed latched for as long as its peer registered. A cleared slot is latched by the next `Register`, as at first contact.
- **Auth + DoS**: bind tokens are verified against the same `authorize_tunnel` registry as the QUIC path (`TunnelRouter::verify_bind_token`). A per-IP session cap mirrors the QUIC per-IP connection cap (it is `max_connections_per_ip`, counted on the IP that created the session; an edge after v0.117.0 holds a session on both of a tunnel's relays while it searches for its peer or stands by on the primary); idle sessions (no register/data for 30 s) are reaped.
- **Non-fatal binds**: if no `:4434` socket can bind, the task exits, the relay drops the `udp-relay` and `udp-peer-liveness` capabilities, and continues QUIC-only. Disable entirely with `udp_relay_enabled: false` / `--no-udp-relay`.

A relayed bond leg is therefore not a special relay concept — it is just one of these native-UDP tunnels. The relay never terminates or combines a bond.

### Key Modules

| Module | Responsibility |
|--------|---------------|
| **`protocol.rs`** | Wire format: 4-byte BE length-prefixed JSON messages, `EdgeMessage`/`RelayMessage`/`PeerMessage` enums, `StreamHeader`, UDP datagram encoding (16-byte UUID prefix + payload). `TUNNEL_PROTOCOL_VERSION` constant (currently **2** — v2 added the plain-UDP relay data plane). `ParsedMessage<T>` enum + `read_message_resilient()` for graceful handling of unknown message types. Also defines `UdpRelayControl` (`Register`/`Ack`) + `encode_udp_control`/`try_decode_udp_control` for the native plane's control datagrams (nil-UUID sentinel prefix; must match `bilbycast-edge/src/tunnel/protocol.rs`) |
| **`bind_hold.rs`** | `BindHolds`: when binds are held for their tunnel's tokens after a start (opened by `TunnelRouter::expect_tokens_from_manager` in `main`, closed `AFTER_MANAGER` after `manager_authenticated`, or `BEFORE_MANAGER` after the start), how long each is held (`Lasts`: a connection's first bind of a side until the window closes, which `manager_authenticated` moves and wakes it for; a bind of a side answered before `HOLD`), the `Notify` per tunnel that `authorize_tunnel` wakes, and the room: `MAX_HELD` on the relay, `MAX_HELD_PER_CONNECTION`, and `max_connections_per_ip` on an address (`Asker`). A bind that finds none is `NotHeld::NoRoom`, reported at most once in `NO_ROOM_REPORT_INTERVAL`. A `HeldBind` gives its places back when dropped, or before through its `HeldPlace`, which `session.rs` gives back the moment it lets the bind go, so a rebind of a held side takes the older one's room rather than finding it still counted while the aborted task waits to be dropped. Constants, not configuration of its own |
| **`session.rs`** | Per-connection handler: control stream loop (uses resilient deserialization; reads whole messages through a stream so that a held bind ending between them loses nothing, and keeps the binds held for their tokens in a `JoinSet`, aborted on an unbind, a bind of the same side, or the connection's end; `report_no_room` raises the Warning for a bind that found no room), TCP stream forwarding (`forward_tcp_stream`), UDP datagram forwarding. `SessionContext` holds shared state (incl. `udp_sessions: UdpSessionRouter`). Edges get a `connection_id` from remote addr + counter; optionally provide a stable identity via `Identify` message (used for topology correlation). `TunnelReady` / `TunnelDown` to the *other* edge go on a stream the relay opens, through `notify_edge`: bounded at 5 s (`NOTIFY_TIMEOUT`), checked against the router with the stream open so that the last one an edge reads is true, and holding a clone of the connection, not the `edge_connections` `Ref`, across the await — every caller awaits it inline (an edge's control loop and cleanup, the REST tunnel delete, the manager's `close_tunnel`), and an edge that takes no streams used to hold it for ever |
| **`tunnel_router.rs`** | `TunnelRouter` pairs ingress/egress QUIC endpoints by tunnel UUID using `DashMap`. Manages bind/unbind lifecycle, `route` (one lookup per datagram: does the sender hold a side, which, and who is its peer), and per-tunnel bind token authorization (`authorized_tokens` DashMap of SHA-256 digests, constant-time comparison, verified inside `bind` under the tunnel's lock) — also reused by the native-UDP plane via `verify_bind_token`. `TunnelState::displaced` remembers the connections that showed a token and lost their side to a bind without it, for `authorize_tunnel` to give it back, one per side and token; a connection leaves it when it unbinds, binds the side again, disconnects, another binds the side with its token, or the tunnel is removed by force. A tunnel nobody holds a side of stays in the map while there is one, and `list_tunnels` / `counts` leave it out |
| **`udp_relay.rs`** | Native plain-UDP relay data plane (native SRT/RIST over relay + individual bond legs, no QUIC). `UdpSessionRouter` pairs two edges by tunnel UUID via **source-address rendezvous**: each edge sends authenticated `Register` control datagrams (nil-UUID prefix), the relay latches the post-NAT source address per direction into atomic slots, then forwards media datagrams (`[16B real UUID][AEAD]`) **verbatim** to the opposite latched address — relay stays opaque (no media key). Replies `Ack { ready, peer_live, live_ms, relay_id, seq }` (`latch` returns the `Readiness` it reports; lets edges detect a dead relay and, after v0.117.0, meet their peer on whichever relay both reach). Per-slot `*_seen_ms` (last accepted `Register`) beside `*_media_ms`, `slot_heard` against `PEER_LIVE_MS` (16 s), per-slot `standby`, session `live_since_ms`, all written under the session's entry lock; `forward_target` (the per-datagram path) only stamps `*_media_ms`, as before. Per-IP session cap (DoS), 12 s live-slot takeover hold-down (which a `Register` with the registered token passes against a holder that has not shown it) + source-plausibility filter (see the rendezvous bullet above), 30 s idle reaper that also clears a departed slot of a session that stays, 32 MB socket buffers, dual-stack bind (one socket per `effective_udp_relay_addrs` entry). Bind auth reuses `TunnelRouter::verify_bind_token` |
| **`server.rs`** | QUIC endpoint setup with self-signed TLS fallback. `EndpointKeys`: each QUIC endpoint's stateless-reset and connection-ID keys, derived from the node secret and the bound address, so a killed relay restarted with its secret resets its edges' connections (the distribution ingest's endpoint takes them too); `close` closes endpoints with a given code and reason: `CLOSE_SHUTTING_DOWN` for the forwarder's at a stop, and for the distribution ingest's at the relay's stop, code 0 `distribution stopped` for the ingest's when distribution stops alone. Configures transport parameters (datagram buffers sized for SRT at 10 Mbps, keep-alive at 5s), and asks for the native plane's 32 MiB socket buffers on the UDP socket itself (`build_udp_socket`) — it was left at the kernel default (~208 KB) until bilbycast-edge#165, and dropped datagrams under a feed the native listener beside it carried clean. `create_session_context` builds the shared `SessionContext` (QUIC router + `UdpSessionRouter`) |
| **`api.rs`** | Axum REST routes: `/health` (public), `/metrics`, `/api/v1/tunnels`, `/api/v1/udp-sessions`, `/api/v1/edges`, `/api/v1/stats` (read-only), plus `DELETE /api/v1/tunnels/{id}` and `DELETE /api/v1/udp-sessions/{id}` (administrative teardown, fail-closed — both refuse with `403` unless `api_token` is set). Bearer token auth middleware if `api_token` is configured; without it, `Sight` keeps tunnel ids and edge addresses to callers on the relay's host (the REST API bullet above). `serve` is how every listener (and test) serves the router, with the peer address the middleware reads |
| **`config.rs`** | `RelayConfig` + `ManagerConfig` (JSON, with serde defaults). Fields: `quic_addr`, `quic_addrs` (`Option<Vec<String>>` — dual-stack list, default `["0.0.0.0:4433", "[::]:4433"]` on fresh install), `api_addr`, `api_addrs` (same shape, default `["0.0.0.0:4480", "[::]:4480"]`), `public_quic_addr` (advertised dial address for remote edges — distinct from the bind list; rejected if unspecified `0.0.0.0`/`[::]`; flows through to the manager via health and surfaces in the tunnel-creation dropdown), `udp_relay_enabled` (bool, default `true` — enable the native plain-UDP plane), `udp_relay_addrs` (`Option<Vec<String>>`, default `["0.0.0.0:4434", "[::]:4434"]`), `public_udp_addr` (advertised dial address for the native plane — same rules as `public_quic_addr`; manager falls back to `public_quic_addr`'s host + the UDP port when unset), `tls_cert_path`, `tls_key_path`, `api_token` (optional, 32-128 chars; `api_addrs_beyond_loopback` is what the startup warning checks it against), `require_bind_auth` (bool, default `false`), `max_connections_per_ip` (u32, default `64` — DoS mitigation, per-IP simultaneous QUIC connection cap), `max_tunnels_per_connection` (u32, default `100` — DoS mitigation, cap on the tunnel sides a connection has bound), `manager` (optional), `logging` (optional `LoggingConfig` — structured-JSON log shipper for SIEM/NMS pickup; stdout/file/syslog targets, raw/splunk/dataminer formats; mirrors the edge's shape). v6 entries get `IPV6_V6ONLY=1` on bind via `socket2` so they coexist with v4 listeners on the same port. Resolvers: `RelayConfig::effective_quic_addrs` / `effective_api_addrs` / `effective_udp_relay_addrs`. CLI overrides: `--quic-addr` / `--api-addr` (legacy single-addr) plus `--quic-addrs` / `--api-addrs` (comma-separated dual-stack), `--public-quic-addr`, `--udp-relay-addrs`, `--public-udp-addr`, and `--no-udp-relay` (disable the native plane). |
| **`supervise.rs`** | Watches the two optional tasks (native-UDP plane, viewer-distribution) so their ending costs that subsystem, never the forwarder: logs, records the reason on `RelayStats`, raises a Critical event; retries the native-UDP plane's bind. Distribution returning `Ok` once the relay's stop signal is set is the stop, not a failure, and is only logged. See the paragraph under the task list above |
| **`stats.rs`** | Atomic (`AtomicU64`) per-tunnel and global stats — lock-free counters for bytes, streams, datagrams, plus global `RelayStats` with peak watermarks (tunnels, edges), connection count, and bandwidth estimation. `DepartedTunnels`, one in each router, makes the relay-wide counters (`TunnelTotals`) out of the per-tunnel ones: monotonic for the life of the process, a count made after its tunnel left the router included. Every removal from a router's map goes through `DepartedTunnels::remove` or `remove_if`, which keep what the tunnel counted (`unbind` uses the second, so a side bound before the empty tunnel is removed keeps it); up to v0.20.0 those counters were a sum over the tunnels held and fell when one went. Nothing relay-wide is written per datagram: two shared atomics there made a datagram's lookup and count about 4 to 18 times as long on 8 and 16 threads. Do not hold a reference into a router's map while calling into it: it takes its lock first and the map's second. Detail: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) § Relay-Wide Counters |
| **`manager/client.rs`** | WebSocket client to bilbycast-manager: auth (registration token or node_id/secret), stats/health streaming, operational events, command handling — eleven actions: get_config, rotate_secret, configure_distribution, disconnect_edge, close_tunnel, list_tunnels, list_edges, list_udp_sessions, close_udp_session, authorize_tunnel, revoke_tunnel. Health advertises `public_quic_addr`, `public_udp_addr`, `udp_sessions_total` / `udp_sessions_active` (sessions with both sides heard in the last 16 s and not both standing by; up to v0.20.0, both sides latched), and a `capabilities` array of up to six bits (`"udp-relay"` + `"udp-peer-liveness"` together when `udp_relay_enabled` and the plane has not stopped; `"viewer-distribution"` + `"origin-policy"` + `"token-keyring"` + `"live-streams"` together once the distribution subsystem has published a telemetry sample, and never again once it has stopped), plus `distribution_error` / `udp_relay_error` when one of those has stopped (`supervise.rs`). Every await on the link is bounded — see "Deadlines" under Manager Connection |
| **`manager/config_file.rs`** | How every save of the config file is written (`write`): a temporary file flushed and renamed over it where the directory takes new files; otherwise, as in the packaged layout, an in-place overwrite only once `reserve` has set aside the room for it, so a failed write leaves the file as it was. A rename the kernel refuses (a single-file bind mount, `EBUSY`; another user's file in a sticky directory, `EPERM`) falls back to the same overwrite. Keeps the file's mode, follows a symlink, refuses a file the relay may not write, creates a missing one `0600` (relay#20) |
| **`manager/events.rs`** | `EventSender`/`EventSeverity`/`Event` types and the event channel for forwarding operational events to the manager. See `docs/events-and-alarms.md` for the full event reference |

### Protocol Messages

**EdgeMessage** (edge to relay):
- `Hello` — protocol version handshake (sent first, relay responds with `HelloAck`). Contains `protocol_version` and `software_version`. Old relays ignore this gracefully via resilient deserialization
- `Identify` — optional, sent before TunnelBind to provide a stable edge identity (manager node_id) for topology correlation
- `TunnelBind` — bind to a tunnel with UUID, direction, and optional `bind_token` (HMAC-SHA256 hex for relay authentication)
- `TunnelUnbind` — unbind from a tunnel
- `Ping` — keepalive

**RelayMessage** (relay to edge):
- `HelloAck` — protocol version handshake response. Contains relay's `protocol_version` and `software_version`. Edge logs warning on mismatch. Old edges that don't send `Hello` never receive this
- `TunnelReady` — both sides bound, tunnel is active
- `TunnelWaiting` — only one side bound, waiting for peer
- `TunnelDown` — on the control stream: the bind it answers was refused. On a stream of its own: the peer disconnected or unbound (the two `PEER_*` reasons), or with any other reason this edge's own side was removed
- `Pong` — keepalive response

No `Auth`, `AuthOk`, or `AuthError` messages exist on the control stream. Tunnel bind authentication is handled inline via the `bind_token` field on `TunnelBind`.

**Backward compatibility**: The control stream uses `read_message_resilient()` which returns `ParsedMessage::Unknown` for unrecognized message types instead of a deserialization error. This allows newer nodes to send new message types without tearing down connections with older nodes.

**UdpRelayControl** (native plain-UDP plane, not the QUIC control stream — carried as nil-UUID-prefixed datagrams on `:4434`):
- `Register { tunnel_id, direction, bind_token, protocol_version, seq, standby }` — edge → relay: register/keepalive this endpoint's post-NAT source address (rendezvous) and prove authorization. `seq` (a per-socket counter from a random start) and `standby` (this socket is not the edge's active one) come from edges after v0.117.0; both are typed, so serde is their validation
- `Ack { tunnel_id, ready, peer_live, live_ms, relay_id, seq }` — relay → edge: acknowledge a register and report whether both sides are now latched (`ready`, media may flow), whether the other side is heard (`peer_live`) and for how long both have been (`live_ms`), which relay process answers (`relay_id`) and which `Register` it answers (`seq`); absence of acks signals a dead relay → failover. The four fields after `ready` are optional (`serde(default)`, omitted when `None`) and new after v0.20.0; `TUNNEL_PROTOCOL_VERSION` stays 2, since no type is new and no field changed its meaning

### Manager Connection (Optional)

If `manager` is configured in `RelayConfig`, the relay maintains a persistent outbound WebSocket connection to bilbycast-manager using the same protocol as bilbycast-edge:

1. Connects to manager WebSocket URL, sends auth (registration_token or node_id + node_secret, plus `software_version` and `protocol_version` for compatibility detection)
2. On first connect: receives `register_ack` with credentials, persists to config file, and presents them from the next reconnect on however this connection ends (a reset included — the reconnect loop's `LinkCredentials` outlives every attempt and the session updates it in place, rather than handing credentials back when it ends)
3. Sends stats every 1 second: tunnels array, connected edges, total bandwidth/throughput (bps), peak watermarks, active TCP streams, uptime
4. Sends health every 15 seconds: status, version, tunnel/edge counts, total bytes forwarded, peaks, connections total, `api_addr`, `quic_addr` (bind), `public_quic_addr` (advertised dial address; manager UI prefers this when set, falls back to `quic_addr` only when it isn't listen-only), `public_udp_addr` (advertised dial address for the native plane), native-UDP session counts (`udp_sessions_total`, and `udp_sessions_active` — after v0.20.0 the sessions with both sides heard in the last 16 s and not both standing by, so a tunnel whose edges moved to its other relay, or that only stands by here, is not counted; up to v0.20.0 every session with both slots latched), and a `capabilities` array carrying up to six bits: `"udp-relay"` when `udp_relay_enabled` and the plane is running (the manager reads it: since manager v0.89.0 `health_lacks_udp_plane` in `api/tunnels.rs` refuses a `transport: "udp"` tunnel or a relayed bond leg through a relay whose capabilities lack it — 422 `relay_lacks_udp_plane` — and `relay_dial.js` offers no UDP dial address for it, so while the plane's bind is failing new native-UDP tunnels cannot be placed on this relay), `"udp-peer-liveness"` beside it under the same condition (this plane's `Ack`s carry `peer_live` / `live_ms` / `relay_id` / `seq` and a departed slot is cleared — what lets edges after v0.117.0 follow their peer and fail back together; the manager's tunnel modal notes a native tunnel through a relay without it, and allows it), plus `"viewer-distribution"`, `"origin-policy"`, `"token-keyring"` and `"live-streams"` together whenever `RelayStats::distribution_snapshot()` returns a sample — i.e. once the distribution subsystem has published telemetry, not merely once the feature is compiled in. `"token-keyring"` says this build understands `previous_token_secret` / `previous_token_until` (see Tokens under Viewer Distribution), so for a relay that already existed when the manager started moving relays off the shared key, before its deadline, the manager signs with the relay's own key only once it has seen the bit and the relay's ack of that key; every other relay (one enrolled since, a rotated one, every relay past the deadline) is signed for with its own key from the start. `"live-streams"` (same condition) says health carries `distribution.live_streams` — every stream an ingest publishes into the hub (a WHIP push, a QUIC ES ingest, a cascade; never one only viewers opened), each `{stream, idle_secs}` since its last frame, sorted, at most `stats::MAX_LIVE_STREAMS` (1024) with the rest counted in `live_streams_overflow` — which the manager reads, beside `origin_streams`, as what is live on the relay: a name live there that nobody holds is the relay owner's to claim, and without the bit (or with an overflow) the manager lets only the owner claim a name nobody holds. Health also carries `distribution.token_key` = `{key_id, previous_key_id, previous_until}` while the relay holds a key — the ids (`distribution_control::key_id_of`, the manager's `key_id_of` byte for byte) of the keys it verifies with, never a key — so the manager pushes again when the relay holds another key than it should. A previous key whose until has passed is left out of the report but still held — in memory until a push clears it or a restart, in `config.json` until a push rewrites it — so the manager sends the clearing push past its deadline whatever the report says. `"origin-policy"` says this build understands `require_origin_token`, `origin_policy` and `origin_stream_policies` on `configure_distribution` — the three keys the manager checks for before it pushes. `drop_origin_streams` and `retire_origin_streams` (media and manifests go, a non-empty `clips/` or `marks/` stays) are **not** covered by the bit: both landed after it (the bit is v0.11.0; `drop_origin_streams` v0.13.0; `retire_origin_streams` is in the 0.14.0 tree with no tag yet) and nothing gates either — the manager sends `retire_origin_streams` from a session stop and `drop_origin_streams` from a session delete and from the clip-expiry sweep without consulting `capabilities` (`api/dvr_sessions.rs`, `dvr_reconciler.rs`), and an older relay acks the push while ignoring the key it does not know (`apply_configure_distribution` reads only the keys it recognises), so the stream keeps its disk until the origin's own retention sweep reclaims it: a v0.11–v0.12 relay ignores both, a v0.13.0 relay takes the delete's drop but not the stop's retire. A relay predating the three keys still advertises `"viewer-distribution"` and still ACKs the push while ignoring them, so the manager refuses rather than record a gate or a retention window as applied when nothing was (`api/distribution.rs`, `dvr_reconciler.rs`)
5. Handles eleven commands: `get_config`, `rotate_secret`, `configure_distribution`, `disconnect_edge`, `close_tunnel`, `list_tunnels`, `list_edges`, `list_udp_sessions`, `close_udp_session`, `authorize_tunnel`, `revoke_tunnel`. `get_config` answers with `RelayConfig::redacted_json()` (`config.rs`): every credential in the tree — `api_token`, `manager.registration_token`, `manager.node_secret`, `distribution.token_secret`, `distribution.previous_token_secret` and each `distribution.cascade_sources[].token` — reads as `"***REDACTED***"` when set and stays absent when unset, and a credential carried in a URL (`manager.urls[]`, `cascade_sources[].upstream_whep_url`: the userinfo, and any query or fragment value whose key names a credential, such as `?token=` — the upstream's WHEP takes one) is redacted inside it (`redact_url`; the cascade log line and the `whep_post` error are redacted the same way). Paths and everything else go out as they are. It serialises the **startup snapshot**, so a secret first pushed after the relay started reads as absent until the next restart. On the manager, reading a node's config needs only View, so before this the viewer/ingest signing key — then one key for the whole installation, now this relay's own and, during the manager's grace, the old installation-wide one as `previous_token_secret` — went to anyone a distribution relay was shared with. Each config struct's `redact_secrets` destructures it without `..` (and every `JsonLogTarget` variant has its own arm), so a new field does not compile until it has been classified, and the `config.rs` tests pin the redacted paths against fixtures that populate every field, one per log target, backed by a credential-name check (`is_credential_name`). The marker on the way back in means *keep*: `configure_distribution` keeps the current `token_secret` (and the held `previous_token_secret`), and a cascade source carrying the marker (token or URL) is matched to the source the relay runs for that `local_stream` (the last entry, as the supervisor keeps) whose redacted URL equals the one pushed, and gets that source's real URL and token back — the push is refused when there is none. `rotate_secret` refuses the marker. `configure_distribution` is all-or-nothing: every key is parsed, validated and restored before anything is applied, so a refused push changes nothing live or on disk; a pushed `cascade_sources` list goes through the same validator config load uses (`config::validate_cascade_sources`: `http(s)://` scheme, URL ≤ 2048, `local_stream` 1..=128 of `[A-Za-z0-9._-]`, ≤ 64 entries), and the push also refuses one naming a `local_stream` twice (a config file that does is still loaded, with a warning, because only the last entry is pulled). `config.json` is still written with the real values. `list_udp_sessions` / `close_udp_session` are the native-UDP-plane twins of `list_tunnels` / `close_tunnel` — they enumerate and tear down `UdpSessionRouter` rendezvous slots, which the QUIC-tunnel commands never touch. `configure_distribution` carries the whole manager-owned distribution control surface; see [`docs/distribution.md`](docs/distribution.md) for its keys
6. Reconnects with a **fixed 5 s backoff** (not exponential) on disconnection, rotating to the next configured URL on each failure. The backoff constant is `Duration::from_secs(5)` (`let fixed_backoff = Duration::from_secs(5);` in `manager/client.rs`); `cursor` advances by one (`cursor.wrapping_add(1)`) after every connection close/error so successive attempts cycle through `urls[]`. The backoff is *not* reset on success — there is simply no delay while connected; the 5 s sleep only runs between attempts.
7. **Deadlines.** Every await on the link is bounded, because the reconnect loop is one task and a single await that never completes keeps the relay off the manager — forwarding media, unreachable for retention pushes, `configure_distribution` and token secrets, nothing logged after "Connecting to manager" — until it is restarted. That is bilbycast-edge#180, whose client this one was a copy of. The constants and rules are shared with bilbycast-edge and bilbycast-gateway-sdk so an operator sees one model; change them together. Every attempt that ends — a dial or an authentication that fails, or a live session that ends — raises the Warning `Manager connection lost, rotating to next URL` (`docs/events-and-alarms.md`). When it failed, `: {error}` is appended, naming the cause, and the warn log reads `Manager connection to {url} failed: {error}` (the URL redacted). When the manager closed a live session cleanly — a Close frame, or the stream ending without an error — nothing is appended and the info log says only that the connection `closed normally`; during authentication a close is a failure (`Connection closed during auth`, `Unexpected non-text auth response`).
   - **Dial: 30 s** (`DIAL_TIMEOUT`) for DNS + TCP + TLS + the HTTP upgrade together, in `dial_manager`, which all three TLS variants (insecure, pinned, webpki) share. Its error names the stage: `manager DNS lookup for {host} failed: …` or `… timed out`, `TCP connect to {host} ({n} addresses) failed: {last}` or `TCP connect to {host} timed out`, `TLS/WebSocket upgrade with {host} failed: …` or `… timed out after {n}s`. TCP goes to every resolved address **Happy-Eyeballs style** (`connect_first`): families interleaved, led by the resolver's first; the next attempt starts 250 ms after the last (`CONNECT_ATTEMPT_DELAY`) or at once when one fails; the first to connect wins and the rest are dropped. Not tokio's `TcpStream::connect(host)`, which tries the addresses one after another with no per-address deadline: a first address that drops SYNs (a broken IPv6 path) holds it for the ~127 s SYN timeout, so under a 30 s deadline the second address would never be tried — do not "fix" that by raising the deadline or sorting IPv4 first. The connected socket goes to `client_async_tls_with_config`, the call `connect_async*` makes once it has a socket, so TLS, SNI, pinning, the insecure verifier and Nagle (left on) are unchanged. `manager_client_loop` also bounds whatever its `connect` function is by the same deadline (`Manager dial timed out after 30s`; `connect_to_manager`'s stage-named error, due at the same instant, surfaces first), which keeps the in-memory test seam covered. A dial that succeeds after 5 s or more warns.
   - **Auth: 10 s** to write the auth frame (`AUTH_SEND_TIMEOUT`) and 10 s for the answer (`AUTH_REPLY_TIMEOUT`). There is no whole-handshake backstop: every step before the live session is bounded (at most 50 s in all).
   - **Writes: 300 s** (`WRITE_STALL_LIMIT`) on every write the session makes, the first health frame after auth included (`send_bounded`). A manager that stops reading while its kernel goes on acknowledging zero-window probes — a wedged handler, a proxy holding the TCP connection with its upstream stalled — ends the session with `A write to the manager made no progress for 300s …`. This is also what covers the time before the manager's first ping, and a manager that never pings.
   - **Silence.** A reader (`read_manager`) runs beside the session loop for the whole session and stamps every inbound frame as it arrives — beside the loop's writes, not between them, so a loop held up writing on a starved uplink is never taken for a dead manager. The check (`InboundCadence`, every 5 s) is **unarmed until the manager's first WebSocket ping**, since a manager from before the keepalive never pings. It arms on that ping, counting the time since the session started as the first gap, and the limit is max(90 s, 4 × the **median** of the last 8 ping gaps, each clamped to 300 s; of an even count, the upper of the two middle gaps) — the median, because a running maximum only grows and one 85 s manager stall would make the limit 340 s for the rest of the session. The manager pings every node on `ws_keepalive_interval_secs` (1–300 s, default 15 s), so on the default the limit is the 90 s floor. Error: `Nothing heard from the manager for {n}s (limit {m}s from its ping cadence) …`.
   - **Never mid-command.** The reader never ends the session itself: it hands the silence (or the connection's end) to the loop over a bounded queue (256) as one more item, and the loop ends the session between operations. It must not be "simplified" into racing the session against a watchdog: `rotate_secret` saves the new secret, awaits the write of its answer and only then adopts it, and a session dropped while the answer is stuck leaves the new secret in the file, the old one in memory and nothing to fall back to — locked out at the next restart. The relay's own writes all come from the loop: a WebSocket ping is queued for it to answer, and dropped if the queue is full — tungstenite also queues an answer of its own to every ping the reader reads and sends it with the next read or write, so a dropped one is still answered. A `rotate_secret` answer whose write stalls counts as **not sent** — 300 s is past the manager's 10 s wait for it, so the manager cannot have stored the rotation — and the existing path puts the previous secret back in the file before the session ends.
   - **Inside a command**: `close_tunnel` notifies every edge whose bind went with the tunnel through `session::notify_removed`, all at once and bounded at 5 s (see `session.rs` above), so edges that take no streams cannot hold the manager session either.

**Tunnel bind authentication commands**: `authorize_tunnel` pre-registers expected HMAC-SHA256 bind tokens (ingress + egress) for a tunnel UUID. `revoke_tunnel` removes authorization. When authorized, edges must include a valid `bind_token` in their `TunnelBind` message; binds made before are handled as under step 4 above. `revoke_tunnel` alone leaves what is bound or latched as it is. Old per-edge commands (`authorize_edge`, `revoke_edge`, `list_authorized_edges`) were removed in favor of this per-tunnel approach.

`ManagerConfig` fields: `enabled`, `urls` (`Vec<String>` — 1-16 ordered `wss://` URLs; plaintext `ws://` is rejected; the client tries `urls[0]` first and rotates to the next on WS close with a fixed 5 s backoff), `accept_self_signed_cert` (default false — requires `BILBYCAST_ALLOW_INSECURE=1` env var as safety guard), `cert_fingerprint` (optional SHA-256 fingerprint for certificate pinning), `registration_token` (one-time), `node_id`, `node_secret` (persistent after registration). Supports `rotate_secret` command for periodic secret rotation (manager `POST /api/v1/nodes/{id}/rotate-secret`, which stores the new secret only on a successful ack). The relay saves the new secret to the config file **before** answering, refuses the rotation (`success: false`) if it cannot, or once the relay has begun to stop, and then uses it for its own next authentication without a restart. Because the relay cannot tell whether the manager stored it (an ack lost with the connection, read after the manager's 10 s wait, or followed by a failed database write all leave the manager on the old secret), `LinkCredentials` keeps every secret since the last accepted one, at most four besides the one presented (under the manager's five-refusals-in-60 s lockout): the new one first when the ack was written, and the old one first when it was not — a write that stalls for 300 s counts as not written, since that is far past the manager's 10 s wait — in which case the file is put back to the old one at once (the manager cannot have read an ack that never left, and the connection that failed may stay down); each `auth_error` moves to the next, and the first `auth_ok` drops the rest and saves the accepted secret to the file. Each of those saves writes the node ID and registration token the relay authenticates with beside the secret, so a save over a config file that cannot be re-read — which edits the startup config instead — does not bring back a consumed registration token. A `configure_distribution` save writes that identity (`LinkCredentials::config`) beside the distribution block too; up to v0.21.0 it wrote the startup config's manager section back over such a file, so a relay that had registered or rotated since it started was refused at its next restart (relay#20). Every save goes through `manager/config_file.rs`, which leaves the file as it was when the write fails: a temporary file renamed over it where the directory takes new files, and where it does not — the packaged `/etc/bilbycast` is root's, with only `relay.json` the relay's — an in-place overwrite that first sets aside the room the new contents need (`fallocate` on Linux, zeros flushed elsewhere or where the filesystem cannot), so a full disk, a quota or the file-size limit fails before a byte changes. A directory that takes the temporary file but a file the kernel will not rename it over — `relay.json` bind-mounted on its own into a container (`EBUSY`), or owned by another user in a sticky directory (`EPERM`), both layouts `std::fs::write` served — gets the same in-place overwrite rather than a failed save. An I/O error or a power loss during that overwrite can still leave a fragment; up to v0.21.0 any failed write did (`std::fs::write` truncates first), and the next start refused it. The fallbacks are in memory only, so a relay restarted between a rotation whose ack was written but not stored and its next *successful* authentication presents the secret in the file — the new one, or one the manager has already refused — and is refused.

### Two Connection Modes (ALPN)

- `bilbycast-relay` — edge-to-relay (this server implements this)
- `bilbycast-direct` — edge-to-edge peer-to-peer (defined in protocol but implemented by bilbycast-edge)

### Concurrency Model (Non-Blocking Design)

Each edge connection spawns an independent tokio task. Within each session, three concurrent loops run via `tokio::select!`:

1. **Control stream loop** — processes `Identify`/`TunnelBind`/`TunnelUnbind`/`Ping` on the control bi-stream
2. **Data stream loop** — accepts incoming bi-streams, spawns a task per stream for TCP forwarding (bidirectional copy via `tokio::join!` with 64KB buffers)
3. **Datagram loop** — reads QUIC datagrams and forwards UDP inline (non-blocking `send_datagram`)

This separation prevents head-of-line blocking between control, TCP, and UDP planes. The native plain-UDP plane (`udp_relay.rs`) runs as a separate task family outside the QUIC session model: one `recv_loop` per bound socket sharing a lock-free `UdpSessionRouter`, plus an idle-session reaper — no per-edge connection task, since plain UDP has no connection.

**Concurrency primitives used (no locks on the opaque forwarding path):**

| Primitive | Usage |
|-----------|-------|
| `DashMap<String, Connection>` | Edge registry — lock-free concurrent map |
| `DashMap<Uuid, TunnelState>` | Tunnel state — lock-free concurrent map |
| `AtomicU64` | Stats counters — no contention |
| `tokio::select!` | Multiplexing async tasks within a session |
| `tokio::join!` | Bidirectional TCP copy (both directions concurrent) |
| `tokio::spawn` | Per-connection and per-stream task isolation |

No `RwLock` anywhere, and no lock on the opaque forwarding path. Seven `Mutex`
fields exist in the relay's runtime code, and three of them are in
always-compiled modules — so this is not a distribution-only exception:
`RelayStats::prev_sample` (`std::sync`, `stats.rs`) is taken only inside
`compute_bandwidth_bps`, on the 1 s stats tick and on a REST `/api/v1/stats`
read; `DepartedTunnels` (`std::sync`, `stats.rs`, one in each of the two
routers) is taken when a tunnel or a session is removed and when the relay-wide
counters are read (stats, health, `/metrics`, `/api/v1/stats`);
`DistributionControl::drop_rx`
(`std::sync`, `distribution_control.rs`) is a one-shot handoff of the drop-queue
receiver to the origin task; `StreamOrigin::order`, the **per-stream**
eviction queue (`tokio::sync`, `distribution/origin.rs`, `viewer-distribution`
builds only), is held for queue surgery on the CMAF segment PUT/evict path and
dropped before the file I/O it schedules; `ViewerMetrics::inner` (`std::sync`,
`distribution/origin/metrics.rs`, same builds), the players' playback reports,
is taken per report and per telemetry tick; `OriginStore::clip_admission`
(`std::sync`, `distribution/origin.rs`, `viewer-distribution` builds only)
serialises `admit_clips` — count, byte budget, export allowance and record
filed as one operation, held across the synchronous `read_dir` / `read` /
`stat` of every record and the temp-then-rename write of each new one — and
holds the export allowances themselves (`ClipExportRate`: one GCRA `Instant`
per feed and per (feed, token), forgotten once whole, in memory only); and
`OriginStore::marks_lock` (`tokio::sync`, same file and builds) serialises
every write of a stream's `marks/marks.json`. `clip_admission` is safe in an
async server because everything that takes it — `POST /origin/{stream}/clips`
and `remove_stream` — does so on `tokio::task::spawn_blocking`, so it never
parks a runtime worker; `marks_lock` is a `tokio` mutex, waited for as a future
and held through the blocking write, because a write holds it across two fsyncs
and every waiter on a `std` one would hold a blocking-pool thread. Both are one
lock for the whole store rather than one per stream because admission and marks
happen when an operator presses a button, never on the segment path, so there
is nothing to contend for; `remove_stream` takes both, so a write under way
lands before a drop or finds the stream gone, but only for the rename that
moves the stream's directory aside, never for the delete after it.

### Security Architecture

| Layer | Mechanism | Detail |
|-------|-----------|--------|
| **Transport encryption** | TLS 1.3 via QUIC | `rustls` + `quinn` — all data encrypted in transit between edge and relay |
| **End-to-end encryption** | ChaCha20-Poly1305 | Edge-to-edge encryption at the edge level. The relay sees only encrypted ciphertext — it cannot read tunnel payloads |
| **REST API auth** | Bearer token (installer-generated) | If `api_token` is configured, all endpoints except `/health` require `Authorization: Bearer <token>`. Without it, tunnel ids and edge addresses go only to callers on the relay's own host: the listings refuse any other with `403` and `/metrics` leaves out its per-tunnel series. `install-relay.sh` writes a random 64-hex token unless `--api-token` gives one; `upgrade-relay.sh` never writes `relay.json`, and says so when it has none, as does `install-relay.sh --upgrade-installer` about the `relay.json` it keeps |
| **Config read-back** | Credential redaction | `get_config` never carries a credential: `api_token`, the manager registration token and node secret, `distribution.token_secret`, `distribution.previous_token_secret` and cascade upstream tokens read as `"***REDACTED***"`, and a userinfo or credential query value inside a manager or cascade URL is redacted in place (`RelayConfig::redacted_json`, `redact_url`). A marker pushed back means "keep the current value", never a value |
| **Tunnel bind auth** | HMAC-SHA256 (optional) | Manager pre-authorizes tunnels via `authorize_tunnel` command. Edges must include valid `bind_token` in `TunnelBind`. Constant-time comparison prevents timing attacks. Policy for tunnels without a pre-registered entry is controlled by `require_bind_auth`: default `false` = unauthenticated bind allowed (backwards compatible); `true` = fail-closed, recommended for production (it gates **both** planes, so flipping it on a manager-less relay refuses every bind). On the **native plain-UDP plane** the consequence is stronger than on QUIC: the rendezvous latch turns a source address into a *send* target, so an unauthenticated `Register` for an unauthorized tunnel can **move** a slot and redirect live media to the sender (media hijack), not merely join a tunnel. The relay warns about this posture at startup and emits a `relay_native_plane_unauthenticated` event |
| **ALPN enforcement** | Protocol negotiation | Server enforces `bilbycast-relay` ALPN — prevents protocol downgrade |
| **Tunnel isolation** | Per-tunnel UUID routing | Tunnel IDs must be valid UUIDs (v4 random). Data taken only from a connection that holds a side of the tunnel, and routed exclusively to the bound peer (`TunnelRouter::route`). No cross-tunnel leakage |
| **Resource protection** | QUIC transport limits + DoS caps | Max 1024 bidi / 256 uni streams per connection, 5s keep-alive for dead connection detection. Plus per-IP connection cap (`max_connections_per_ip`, default 64) rejecting connection floods at handshake, and a cap on the tunnel sides one connection has bound (`max_tunnels_per_connection`, default 100) — both surface a `relay_dos_suspect` event |

**Security model**: The relay forwards encrypted ciphertext between edges without the ability to inspect or modify payloads. Three layers of defense: (1) QUIC/TLS 1.3 transport encryption, (2) ChaCha20-Poly1305 end-to-end encryption between edges, (3) optional per-tunnel HMAC-SHA256 bind authentication preventing unauthorized tunnel hijacking. Tunnel IDs must be valid UUIDs, preventing predictable v5 derivation from human-readable names.

**Scalability**: The relay holds minimal auth state (only pre-authorized tunnel tokens from the manager, stored in a DashMap). Multiple relays can run behind a load balancer — the manager sends `authorize_tunnel` to whichever relay the tunnel uses.

**Config validation** (`config.rs`): Socket addresses validated as parseable. Manager `urls[]` must be 1-16 entries, each `wss://`, ≤2048 chars, unique, when enabled. `api_token` must be 32-128 chars if set. `public_quic_addr` (if set) must be a dialable `host:port` (IP literal or DNS name), rejected if unspecified. `logging` shipper validated (file path / size / backups, syslog addr).

**DoS mitigation** (`session.rs`): two configurable caps bound resource exhaustion from a misbehaving or compromised host. `max_connections_per_ip` (default 64) tracks simultaneous QUIC connections per source IP; new connections at or above the cap are dropped at handshake. An edge after v0.117.0 can have one for each QUIC tunnel that names the relay, as primary or backup. The same number caps the native-UDP sessions an IP may create. Both are counted in a `util::IpCounts`, which counts, checks the cap and drops an entry that has reached zero under that entry's lock (a counter cloned out of the map and counted on afterwards wrapped below zero and locked the IP out until a restart). `max_tunnels_per_connection` (default 100) caps the tunnel sides a single connection has bound and not unbound (each once however often it is bound; a side taken over by another connection counts on while the router remembers it in `displaced`); excess `TunnelBind` messages are rejected with `TunnelDown { reason: "per-connection tunnel limit exceeded" }`. Both emit a Warning `relay_dos_suspect` event to the manager. The binds a restarted strict relay holds for their tokens (`bind_hold.rs`) have room of their own — 16 on a connection, `max_connections_per_ip` on an address, 4096 on the relay — and a bind that finds none is refused at once with a Warning `relay_dos_suspect` too, at most one in 10 s.

**Protocol message limits:**
- QUIC control messages: max 1MB per message (length-prefixed)
- WebSocket messages to/from manager: bounded by protocol envelope

### QoS & Backpressure

| Aspect | Design | Detail |
|--------|--------|--------|
| **QUIC flow control** | Built-in | Quinn handles stream-level and connection-level flow control automatically |
| **TCP backpressure** | Async I/O | `write_all()` awaits peer readiness — natural backpressure propagation |
| **UDP datagram buffers** | 2 MB send/receive | Sized for SRT at 10 Mbps (~1300+ datagrams of 1500 bytes in-flight) |
| **UDP overflow** | Best-effort drop | `send_datagram()` returns error on full buffer — logged, not fatal. UDP is inherently lossy |
| **Stream concurrency** | 1024 bidi / 256 uni | QUIC transport limits prevent resource exhaustion |
| **Keep-alive** | 5-second interval | Detects dead connections; triggers cleanup via `connection.closed()` |
| **Stream buffers** | 64 KB per direction | Balanced for throughput vs memory per tunnel |

### Error Handling

- All fallible functions return `anyhow::Result<T>` with contextual errors
- Data forwarding errors (stream/datagram) are logged at `debug` level but don't crash the session
- Connection-level errors trigger full cleanup: edge unregistered, all tunnels unbound, peers notified with `TunnelDown`
- UDP datagram send failures are non-fatal (best-effort, continue processing)

### Viewer Distribution (feature `viewer-distribution`, default OFF)

An optional, **default-off** subsystem that turns a relay into a public
distribution node reaching browser viewers directly — a **WHEP SFU**
(sub-second WebRTC) + an **LL-HLS/CMAF HTTP origin** (CDN-scalable). It is a
deliberately **stateful, media-terminating** role, hard-isolated behind the
`viewer-distribution` Cargo feature so a plain `cargo build` produces the pure
opaque forwarder with zero media-termination surface and no OpenSSL/str0m build
dependency. Full reference: [`docs/distribution.md`](docs/distribution.md).

- **Crate shape**: modules now live in `src/lib.rs` (a library target) so
  integration tests exercise the real code; `main.rs` is a thin binary shell.
- **Ingest** (edge → relay): **WHIP-in** (`POST /whip/{stream}`) is the
  no-new-edge-media-path route — point the edge's quality-gated WHIP-client
  output at the relay (an edge with the current codec set: see "Upgrade order"
  under the codec-set bullet); the relay terminates DTLS/SRTP, depacketizes to H.264
  access units + Opus frames, and feeds the hub. A **QUIC ES ingest** (ALPN
  `bilbycast-distribution`, `:4486`) is the future lower-overhead path.
- **Hub** (`src/distribution/hub.rs`): one `tokio::broadcast` fan-out per stream
  + a lock-free (`arc-swap`) keyframe cache for instant late-join, and the
  stream's latest SPS / PPS, put back ahead of every IDR that arrives without
  its own (`es::restore_param_sets`) so a viewer can start on any IDR of a
  stream that uses **one** SPS and **one** PPS (the cache keeps the last of
  each; str0m's packetizer puts no more than one of each ahead of a slice
  anyway). Bounded: a set over
  `MAX_PARAM_SET_BYTES` (1024) is never cached and retires the cached one, and
  nothing is inserted past `MAX_PARAM_SETS_ON_THE_WIRE` (1115 = str0m's 1120-byte
  payload MTU less the STAP-A framing; a larger STAP-A is silently dropped).
  WHIP-in access units are capped at `es::MAX_FRAME_BYTES` (4 MiB, the QUIC
  ingest's frame cap) and a cascade pull's at that plus 64 KiB of headroom
  (`whip_ingest::MAX_RTP_AU_BYTES`) for what the relays above add to a unit
  their origin took — the re-inserted SPS / PPS and 4-byte start codes, each
  at most once along a chain — so what an origin takes reaches every tier;
  a unit past its cap is dropped whole.
  A stream lives as long as the ingest that claimed it
  (`DistributionHub::claim` → `Publisher`, dropped or `end()`ed when the
  ingest ends, a panic included): its end closes the broadcast — the sender
  sits in an `ArcSwapOption` that is emptied, since viewers hold the state for
  its counters — and every viewer on it ends `stream closed`, sent a DTLS
  close_notify. **The newest live ingest owns a stream id**: a push for a
  stream another ingest still holds gets a fresh stream and closes the older
  one, whose ingest's end then removes only its own (`Arc::ptr_eq`). The older
  ingest is not ended (its client would push again and the two would trade
  the stream): `Publisher::publish` finds its stream closed, drops the frame
  (`superseded_frames`, one warning per episode) and, once no newer ingest
  holds the stream id, takes it back on that frame (`take_back`: a fresh
  stream inheriting its SPS / PPS and audio flag, or the unclaimed one viewers
  wait on). The SPS / PPS it sends while superseded are kept on its closed
  stream for that (`track_param_sets`), and an ingest that is ending never
  takes the stream back (`Publisher::mark_ending`, set by
  `AuAssembler::finish` before a WHIP or cascade session's last flush).
  `Publisher::end` returns a `StreamEnd` — `Closed`, `HeldByAnother` or
  `Unheld` — which the QUIC ingest's closed event reports as `held_by`.
  Ingests are numbered as they claim (`StreamState::owner`), and a
  take-back never takes a stream from a newer one, so two live ingests settle
  on the newer and never trade it. A stream viewers made ahead of any ingest
  is taken over as it is, and leaves the registry with its last viewer
  (`ViewerGuard`: `remove_if` re-checks owner and viewers under the
  registry's lock on that entry, which `claim` and `subscribe` hold too, so a
  claim or a viewer arriving at that moment keeps it). Before, viewers held the
  sender, so no broadcast ever closed, and an ingest's end removed whatever
  was registered under its id (`docs/distribution.md`, "When the stream
  ends").
- **WHEP** (`POST /whep/{stream}`): per-viewer str0m ICE-Lite server session;
  each H.264 access unit goes to str0m's writer **once, whole, as Annex B** and
  str0m packetizes it (RFC 6184) → SRTP → browser. Filler data NAL units (type
  12) are taken out first (`session::strip_h264_filler`, borrowing the unit
  unchanged when it has none): str0m 0.26 sends filler, which 0.24 dropped, and
  a CBR source's filler would cost every viewer the full CBR rate; the
  stream's bytes-out counts what `write_media` hands str0m, after the strip
  (it counted the unit with its filler until 2026-11). There is no
  relay-side packetizer: the vendored one was fed to str0m packet by packet,
  which packetized every packet again, and no browser decoded a frame (removed,
  as the edge removed its own in e927368). Vendored str0m session under
  `src/distribution/webrtc/` (kept in sync with bilbycast-edge). A session ends
  on `DELETE` (the `/watch` player sends a `keepalive` fetch on `pagehide`), on
  the peer closing the connection (DTLS close_notify, `Event::Closed`), on its
  stream closing or the relay stopping (the relay then closes it: RTCP BYE +
  close_notify), on ICE
  staying disconnected for `session::ICE_DISCONNECT_GRACE` (15 s, on top of
  `is`'s 15 s — about 30 s from a viewer's last check; an ICE-Lite agent comes
  back on the peer's next nomination, so the first disconnect is not the end)
  — `is_disconnected`, checked after every write and drive; the send loop
  drives an idle session every second — or at `webrtc::SETUP_DEADLINE` (30 s)
  if it never connects. WHIP ingest and the cascade pull have the same
  deadline, end on a close the same way, end on ICE's first disconnect, and
  are closed the same way when the relay stops. Each viewer's last log line
  names why it ended.
- **Cascade** (`src/distribution/cascade.rs`): scale past one relay's viewer
  ceiling — a downstream relay is a **WHEP client** of an upstream relay
  (`create_offer` → POST `/whep/{stream}` → ICE/DTLS/SRTP → republish to local
  hub), reconnecting automatically. Configured via `distribution.cascade_sources`.
  Shares the media receive path with WHIP-in (`republish_from_session`).
  Automatic nearest-relay viewer assignment is deferred (manager orchestration).
- **str0m codec set** (`webrtc/session.rs`, `H264_LEVEL_5_1`): Opus (PT 111,
  no RED) plus str0m's own seven built-in H.264 entries re-registered at level
  5.1 — same PT, RTX PT (127/121, 125/107, 108/109, 124/120, 123/119, 35/36,
  114/115), packetization mode and profile — and **no other codec**. Exactly
  one entry per (packetization mode, profile): two entries that both match an
  offered PT made str0m up to 0.24 panic ("Pt locked multiple times") whenever
  the remote dictates PTs, which the old "defaults + four level-5.1 extras" set
  did to every Chrome WHEP viewer (str0m 0.26 warns and ignores the second
  claim, #1159, so which entry wins would be an accident of order). `get_pt` picks by codec (`send_pt`, identical to
  the edge's: H.264 packetization-mode 1 first, mode 0 as a fallback, Opus on
  audio); VP8/VP9/AV1 stay out because nothing here carries them. Once an
  access unit carrying an SPS is written, `write_media` sends the H.264 on
  the PT its profile chose instead (`h264_pt_for_sps`, identical to the
  edge's: the viewer's mode-1 PT of the stream's own profile — profile_idc
  plus constraint flags, level not compared under `level-asymmetry-allowed`
  — else of a profile whose decoders decode it, else of the most capable
  profile the viewer accepted); until 2026-11 a Main stream went out on the
  viewer's Baseline PT with its Main PT negotiated beside it.
  bilbycast-edge must register the identical set (its WHIP output talks to this
  ingest). No str0m negotiation panic reachable from a peer's SDP is known on
  0.26 — the offer with one RTX PT repairing two PTs that 0.24.1 panicked on is
  refused while it is parsed ("PT 103 has conflicting apt values 102 and 104",
  #1113), a plain `400` with no event (str0m's parse error, which spans lines
  and names a heap address, goes to the log as `WebRTC: the offer is not valid
  SDP: …`; the body, as for any setup error, is one fixed line naming the step
  that failed) — but any that appears is caught
  (`isolate_negotiation`, wrapping SDP parse through `to_sdp_string`, offer
  creation and session setup) as a typed `NegotiationPanic`, fails only that
  request with a `400`, and raises a Warning `webrtc_negotiation_panic` event
  (at most one per 10 s); the per-IP WHEP slot is an RAII `ViewerSlot` in
  `distribution/mod.rs`, released however setup ends.
  **str0m 0.26 receive and SDP behaviour.** Video has no count-only reorder
  release (#1078): an incomplete frame waits for a complete successor, NACK
  attempts and three RTTs (about 300 ms without RTX), and a frame whose last
  packet has no RTP marker bit is never delivered, so a WHIP publisher or
  cascade upstream that never sets the marker gets no video in. SDP
  consistency is enforced on offers and on answers (#1100), so a third-party
  offer, or an upstream's answer to a cascade pull, that 0.24.1 took can now be
  refused. Detail: the `[dependencies.str0m]` comment in `Cargo.toml`.
  **Upgrade order — mixed versions panic.** Every earlier build (edge releases
  through v0.113.0 and edge trees before 5f71c4c; relay releases through
  v0.15.0) holds two entries for some pairs and panics when this set's SDP
  dictates the PT: an old edge's WHIP output panics on this relay's answer and
  never retries, and an old upstream relay panics on a new downstream's cascade
  offer (leaking a per-IP slot per 3 s retry). Upgrade WHIP-publishing edges
  first, then relays from the upstream end of each cascade
  (`docs/distribution.md`, "Upgrade order").
- **Origin** (`PUT/GET /origin/{stream}/{file}`, plus the **clip** surface at `/origin/{stream}/clips` (POST request / GET list), `…/clips/{file}` (PUT / GET / DELETE) and `…/clips/{file}/failed` (POST), plus the **shared marks** list at `/origin/{stream}/marks` (GET with `ETag`/304 / POST) and `…/marks/{id}` (PATCH / DELETE) — `src/distribution/origin/marks.rs`, one `{stream}/marks/marks.json` per stream (fsynced; written only into a stream directory ingest has made, so a write after the manager's drop is `404`, not a resurrected directory, and the drop waits for a write under way; writers queue on a store-wide `tokio` mutex held through the blocking write, so waiting costs a task rather than a blocking-pool thread; an unparseable file is set aside by any request, a read included; I/O failure is `503`), viewer token only, fails closed without a `token_secret`, kept and dropped with `clips/`; the DVR page polls it every 3 s and falls back to `localStorage` on a relay without it — `400`/`401`/`404`/`405`/`500` on the first poll, `400` being what a relay predating the list answers — asking again about once a minute): **disk-backed** store with time-based retention, a per-stream byte bound, a segment floor and an idle grace on top of retention (`origin_idle_grace_secs`, default 60 s, per-stream overridable like the rest of the policy) past which a silent stream is retired — its media deleted and its in-memory state dropped, a non-empty `clips/` or `marks/` kept — swept every 30 s independently of ingest; the same sweep enforces a free-space floor on the origin volume (`origin_min_free_bytes`, default 5 GiB, `0` disables; evicts oldest-first round-robin across every stream down to four segments each, because the relay owns the disk and no health payload reports free space to the manager) and reclaims clip debris (`.part` uploads and record-less `.mp4`s after 1 h, anything in `clips/`, and a `marks/` list untouched on a stream nothing is ingesting, after 7 d — a backstop under the manager's 24 h post-session clock, never a policy). Clips are cut on the edge and PUT here (256 MiB each, 100 and 4 GiB per stream, 60 s pre+post); a clip request for a stream with no directory is `410` and never re-creates it, and the drop waits for an admission under way. Those caps bound what a feed **holds**, and a delete hands them back, so an **export allowance** bounds what it **commissions** (relay#14): 20 minutes of clips per feed refilling at 20 minutes an hour, of which one token (keyed on a SHA-256 of its `token::Signature`) may spend 17 minutes at once refilling at 10 an hour; a clip is charged its length but at least 5 s, only clips a request files are charged, a refused request files nothing (a mark with no free name refuses the whole request), and a **delete refunds nothing**. Past either, `429` + `Retry-After` and a Warning `clip_export_rate_limited` once per episode (naming the refused request's token, and on a feed refusal also `top_spender_fingerprint` + `top_spender_outstanding_secs`, the heaviest token still outstanding on the feed and how many clip-seconds of its share — the refused request is usually a bystander's, and the heaviest token is not always who spent the feed: under per-export minting it can be a light viewer, which the number shows), raised inside the blocking admission (`admit_and_report`) so a client hanging up cannot suppress it; a `const` block pins that any request the caps admit fits a whole allowance, so `Retry-After` is always achievable. Dropping a stream forgets its allowances (`set_stream_aside`); retiring one does not. Worst case per feed, once its first allowance is spent: 1,200 clip-seconds and 240 cuts an hour (up to twice that in the hour after a whole allowance), each attempted up to three times by the edge's `MAX_ATTEMPTS`. Any viewer token may still delete any clip on the feed (kept by decision), but each delete raises an Info `clip_deleted` event naming the stream, clip, token kind and a 12-hex token fingerprint, from a spawned task so the attribution survives a client hanging up. The drop holds the marks and admission locks only to rename the stream's directory to `removing+{stream}`, and deletes it once they are released, so a multi-gigabyte window holds up no other session's marks or exports; a `removing+…` directory a stopped relay or a failed delete leaves behind is finished at the next start and by the 30 s sweep, never adopted as a stream. Every clip verb ignores both `require_origin_token` and `require_ingest_token` and fails closed without a `token_secret`: request / list / GET / DELETE accept an ingest **or** viewer token (`require_clip_credential`), while PUT and `…/failed` accept the ingest token only (`require_clip_ingest`). Manifests and init segments stay in memory (rewritten every segment, never evicted). Retention is manager-owned at runtime, node-wide plus per-stream overrides
  of the edge's CMAF PUTs; front with a CDN for scale.
- **Playback reports** (`POST /origin/{stream}/metrics`, `src/distribution/origin/metrics.rs`): the DVR page reports its own playback every 20 s, and once about 2 s after the picture first starts — buffer ahead, distance behind live, stalls / rebuffer pauses / reconnects (lifetime, last 5 min, last minute), hls.js's bandwidth estimate, dropped frames, last segment timing, the viewer's preferred live delay and the current hold-back, whether it is catching up, whether the player dropped it to Low, and its last eight trouble events — under one id per tab (`client`, `[A-Za-z0-9_-]{1,64}`, kept in `sessionStorage` as `bilbycast.dvr.client.<stream>` so a reload reports under the same id, minted afresh when the page arrives with a `?token=` — a link opened afresh or a new portal claim — and forgotten with the token; a hidden tab or one whose access has ended sends nothing, and a portal tab stops for good once its beat has ended, on `held: false` when another device takes the viewing over or when its main picture has stopped for good). Viewer token only, `404` for a stream the origin is not serving (`OriginStore::holds_stream`), body ≤ 8 KiB, every field clamped (`ViewerReport::sanitize`); the freshest report per client is kept 90 s (≤ 500 clients per stream, ≤ 64 streams, and ≤ 8 clients per viewer token per stream — `MAX_CLIENTS_PER_TOKEN`, counted on a SHA-256 of the token's signature (`token::Signature`, what `accepted_viewer_token` returns), never the token, because one token verifies under any number of spellings and the text would give each its own eight; `429` past it rather than evicting a client already held. A bound on one minted token, not on a viewing link: a portal claim, an operator's Watch and every visit to a manager viewing link each mint their own, so everyone handed a link reports (bar a same-second burst: a token signs only its streams and its expiry, to the second, and the manager's expiry is the mint time plus a per-route lifetime, so same-second mints of the same streams by the same route are one token sharing one eight), and somebody who can mint — a link's key, a portal login — can fill a stream's table a token a second; the cost is that stream's reports, never playback). At most 200 ride the **health** message as `distribution.viewer_metrics` (`stats::ViewerMetricReport`), the cap water-filled across streams (`fair_shares`) so one feed's reports cannot push another's out, beside `distribution.viewer_metrics_streams` (`[{stream, reporting, listed}]`, one entry per stream with a live report) so the manager can tell a cut from a viewer who is not reporting — health, not the 1 s stats tick, and kept out of `DistributionStatsSnapshot` so neither that tick nor `/metrics` copies the list. **No viewer address is carried**: behind the TLS terminator the peer is loopback, and a manager that predates the viewer roll keeps the list in node health, readable by anyone with View on the relay. The same `client` id rides the portal beat (`/api/beat?…&client=`), which is how the manager puts a login's name beside a report; a viewer on a one-off link never beats and stays anonymous. The reply's `next_report_secs` sets the cadence (page floor 10 s).
- **A restart keeps the window** (`origin::ADOPT_HOLD`, 10 min): a session's window is a per-stream policy the manager pushes and those are deliberately not persisted, while the node default is 60 s. Each stream that adopted segments or thumbnail sheets at startup is therefore **held from the node default** — not trimmed by age, and its byte cap widened by what it adopted (`StreamOrigin::adopted_bytes`), because the session's own cap arrives in the same per-stream policy as its retention and a long window is bigger than the default cap — until the manager's push names its per-stream policies (`OriginStore::take_manager_policy`, which calls `manager_policy_received` when `per_stream` is `Some`, an empty list included, on the watch and on the value retained while the store was still adopting) or the hold runs out, which the first eviction to notice logs — at `warn`, naming the streams, only when an adopted window is wider than the default it is trimmed to from here (by bytes, or by the span `StreamOrigin::adopted_span_ms` it covers), at `info` otherwise, because on a relay with no DVR work every restart lapses and a warning on each would be the line operators learn to ignore (a restart inside the previous run's own hold still warns for its live streams, since that run trimmed none by age). Within a run, growth after the restart is still held to the default cap on top of what was adopted; across restarts the widening stops at `MAX_ADOPT_WIDENING` (128 GiB, above the 126 GiB the manager's largest session window is sized to), because each start adopts what the last one grew while held, and a relay restarting faster than the hold lapses otherwise compounded it with no per-stream byte bound at all. That ceiling bounds a stream, not the disk: on a volume that cannot hold every live stream at the default cap plus 128 GiB above the free-space floor, a crash loop with nothing ending its holds meets the floor first, and the floor then evicts round-robin across every stream, a DVR window included. The free-space floor applies throughout, and a stream that began after the restart is not held. The manager names per-stream policies only to a relay with DVR work, so on any other relay the hold runs its full ten minutes. Before this the first PUT after a restart evicted the whole adopted window against the default, ~40 s before the push that said to keep it. An adopted stream is idle since its newest segment on disk until its first PUT (`StreamOrigin::last_put_ms` is signed and seeded before `started`), in `origin_streams[].idle_secs` and in the sweep alike; up to v0.21.0 both counted from the restart, so a departed session's leftover window looked recent to the manager's owed-drop hold-back (relay#23). A window already silent past its retention and idle grace is still held, untrimmed, until the hold ends, and retired by the first sweep after it. The seed reads the host's wall clock (the newest segment's modification time, as retention's `SegmentMeta::stored_at` already does), so a clock step between that write and the restart moves the idle time by the step until the first PUT. The manager's claim check reads `idle_secs` too (under two minutes is live, for `409 stream_unclaimed_live`), so an adopted window no longer counts as live for two minutes after each restart.
- **Players**: two, and they are not variants of each other. `GET /watch/{stream}`
  (`player.html`) is the WHEP one — sub-second, live-only, no buffer, no
  seekable range; when its session ends under it (the relay closed it with its
  stream, or the connection failed) it offers again after a back-off of 1 s
  doubling to 30 s, started over by a session that stayed up 10 s, stopping
  on a `4xx` other than `429` — driven in jsdom by
  `src/distribution/tests/player_page.test.cjs` (fake `RTCPeerConnection`,
  `fetch` and clock), which CI runs as a second step of the `dvr-page` job
  with `PLAYER_PAGE_REQUIRE_JSDOM=1`. `GET /dvr/{stream}` (`dvr.html`) plays the LL-HLS origin, so
  it seeks back across the whole advertised window, steps frames, shuttles and
  shows a scrub preview. It expects **two renditions** — `{stream}` long-GOP and
  `{stream}-proxy` low-res all-intra — plus the edge's optional thumbnail track,
  and no-ops gracefully without either. Hand-written vanilla JS in one file with
  no build step; `src/distribution/mod.rs`'s test module asserts against it by
  lifting function bodies out of the page, and
  `src/distribution/tests/dvr_page.test.cjs` drives the real page in jsdom
  against an in-memory relay. CI runs it in the `dvr-page` job with
  `DVR_PAGE_REQUIRE_JSDOM=1`, so a missing jsdom fails the job; locally it
  still skips without jsdom. Both matter: the page is 5 000+ lines that
  nothing else parses or executes. Reference: [`docs/distribution.md`](docs/distribution.md).
- **Tokens** (`src/distribution/token.rs`): short-lived HMAC-SHA256
  `"{exp}.{hmac}"` over `"{scope}:{stream}:{exp}"` with a 64-hex
  `token_secret` — same stateless-validation model as `authorize_tunnel`, plus
  expiry. The key is **this relay's own**: the manager generates one per relay
  and pushes it to that relay alone, so a token minted for one relay does not
  verify on another (it was one installation-wide key until the manager moved
  to per-relay keys). For the manager's grace while it moves relays off the old
  shared key, `configure_distribution` also carries it as
  `previous_token_secret` with `previous_token_until` (unix seconds; `0` or a
  time already past clears, more than 31 days ahead is refused, an `until`
  that would set a key needs one in the push or held; the redaction marker
  keeps the held key; parsed with the rest of the push, all or nothing). Every
  check goes through one `token::Keyring` (`distribution::TokenKeys`): the
  relay's own key first, the previous one only when that refuses and only
  while now < `until`, so a relay on its own key alone — and every token
  minted under it during the grace — costs one HMAC per check as before, and
  there is no lock on the request path. A surface that takes either token
  (a gated origin read, `require_clip_credential`) tries the Bearer as an
  ingest token first, under each key during the grace, so a viewer token
  there costs one HMAC more than before while a previous key is held. A token only the previous key admits is
  counted per stream and scope (`distribution_control/legacy.rs`, a
  `DashMap` capped at 256 entries plus an `overflow` count, carried with the
  previous key and started afresh when it is cleared or replaced): a Warning
  `legacy_token_accepted` the first time each is seen and once at the first
  overflow, and `distribution.legacy_tokens = {until, entries: [{stream, scope,
  count, last_unix}], overflow}` on health while a previous key is held and
  live. The pair persists to `config.json` only while `until` is ahead, and a
  lapsed one in the file is dropped at startup; an older relay binary ignores
  both keys. `require_ingest_token` (default true) gates segment PUTs and both
  ingest paths (WHIP + QUIC); `require_viewer_token` (default false) gates WHEP;
  `require_origin_token` (default false, so a CDN can pull) gates
  `GET /origin/{stream}/{file}`, accepting either token. The clip surface under
  `/origin/{stream}/clips` is on none of the three and is never open: list /
  request / download / delete take a viewer *or* an ingest token
  (`require_clip_credential`), the upload and the failure report take an ingest
  token only (`require_clip_ingest`), and every clip verb fails closed without
  a `token_secret`.
- **DoS**: per-source-IP concurrent-viewer cap (`max_viewers_per_ip`) with a
  lifecycle reaper.
- **Config**: a `distribution` block on `RelayConfig` (parses on any build; a
  plain build logs it as ignored). Example:
  `../testbed/configs/relay-distribution.json`.
- **Telemetry**: the subsystem publishes `{streams, viewers, bytes_out,
  origin_bytes, offpath_sessions, other_path_datagrams, superseded_frames,
  origin_streams}` onto `RelayStats` — the last
  a per-stream breakdown of `origin_bytes` (segments, bytes, idle seconds,
  whether a retention override is in force) that rides health rather than the
  1 s stats tick; the manager health payload advertises the
  `viewer-distribution` capability + a `distribution` object +
  `distribution_base_url`. `offpath_sessions` counts viewer sessions that had an
  off-path datagram refused by the WebRTC ingress source pin — one per session,
  never per datagram, so a reflection flood cannot inflate it. A datagram from
  an address with a *claim* to the session — named among the SDP's ICE
  candidates, seen before DTLS completed (recorded before str0m checks
  integrity, so any sender's), or advertised by the session — is dropped
  without the alarm inside a bounded grace (`session::OTHER_PATH_GRACE` 30 s
  after the pin armed, `OTHER_PATH_BUDGET` 64 datagrams; measured, a
  multi-homed peer's other paths stop within 24 datagrams and 17.3 s) and
  counted on `other_path_datagrams` (every session kind, through the hub's
  shared counter, `WebrtcSession::count_other_paths_into`); past the grace it
  is off-path, because the peer writes its SDP and can name its victim
  (`PeerPin`). Non-zero `offpath_sessions` means a
  source-spoofed ICE reflection attempt or a viewer whose IP changed mid-session
  (that viewer goes black until it re-POSTs its WHEP offer). `superseded_frames`
  counts frames a live ingest published while a newer one held its stream.
  `bytes_out`, `offpath_sessions`, `other_path_datagrams` and
  `superseded_frames` are relay-wide and monotonic, on the hub; each
  `StreamState` counts into the hub's `bytes_out` and `offpath_sessions` beside
  its own. Up to v0.20.0 `bytes_out` and `offpath_sessions` were a sum over the
  streams the hub held and fell when one ended (relay#29). `StreamSnapshot`
  keeps a stream's own `bytes_out` / `offpath_sessions`, which restart with the
  stream, a take-over and a take-back included (`inherit` does not carry them).
  `other_path_datagrams` and `superseded_frames` are exported as
  `bilbycast_relay_distribution_other_path_datagrams_total` and
  `…_superseded_frames_total`, and additive on the health and stats payloads.
  `offpath_sessions` is exported as
  `bilbycast_relay_distribution_offpath_sessions` on `/metrics` alongside a
  one-shot `webrtc_offpath_source` event — a relay is headless, so those are the
  only channels an operator has.
- **Browser HTTPS**: the signaling/origin listener is plain HTTP — front with a
  TLS-terminating LB (`behind_proxy`) for the browser secure context; DTLS/SRTP
  media is independently encrypted. Native in-relay TLS is a follow-up.

Build a distribution-capable relay: `cargo build --release --features viewer-distribution`.

### Viewer portal (feature `portal`, default OFF, SECOND BINARY)

`bilbycast-portal` is a small web service that runs *beside* the relay on its
VPS: a viewer signs in through **Authelia**, sees the feeds they are entitled
to, and clicks through to the DVR player with a token for those feeds only.
Full reference: [`docs/portal.md`](docs/portal.md).

It is a **separate binary** (`src/portal_bin.rs`, module `src/portal/`) rather
than a mode of the relay, for the same reason `viewer-distribution` is a
feature: the portal is public-facing and it is not the data plane, so a bug in
a web page must not be able to take the box's media termination with it. Its
systemd unit runs as its own user. The `portal` feature is independent of
`viewer-distribution` — it links neither str0m nor OpenSSL.

`GET /api/feeds` also carries `upcoming`: the scheduled feeds starting within
the week, `{name, starts_at}` only, asked of the manager with `for=upcoming`
beside the watch list and best-effort: a refusal or an unreadable answer
yields `null`, on which the page draws the live feeds beside its last
upcoming list and keeps asking at that list's pace, every 15 min once nothing
is left in it (only with no list yet does it back off as a failure does and,
with nothing on air, say the list could not be loaded) — an entry whose name is
seen on air from 10 min before its start is dropped from that list for good,
so it does not come back as "Starting shortly" when it ends, while a later
same-named session stays — and an older manager's `streams` yields `[]`; the
live feeds come either way. The page shows them under "Coming up" with nothing to press,
and while any are listed (or, while the upcoming question keeps failing, even
with none) re-fetches on a timer paced by the soonest start
(30 s–15 min; 30 s for ten minutes past a start, then 5 min; failures back
off doubling to 15 min), never while the tab is hidden, and redraws only an
answer that changed. Both `/api/feeds` and the Watch `POST /api/watch` use
`redirect: 'manual'`, so a proxy's sign-in redirect (or a 401) reloads the
page — at most once per 30 s (`sessionStorage`), then a "Sign in again" link
— and never over a Watch press in progress: a sign-in a refresh held back is
done when the press ends without navigating (it fails, or a 45 s give-up timer
hands the button back without refreshing), dropped by a later refresh that gets
through, and the refresh asks every 30 s meanwhile. A later press supersedes
every earlier one, told apart by a per-press number rather than by its button
(Watch A, B, A is three presses), and only its answer navigates.

What it deliberately does not hold: **the token secret** (it asks the manager
to mint, and the manager re-checks the entitlement first) and **the
entitlements** (read from the manager per page load, so a withdrawal takes
effect on the viewer's next click rather than on the next successful push).

`GET /api/renew?stream=…` mints a viewing token for a player already watching,
because thirty minutes does not cover a match plus its build-up and the failure
lands mid-second-half. It goes back through the manager exactly as the first
mint did — that re-check is what keeps a short expiry meaningful as revocation
latency rather than a countdown. `POST /api/beat?stream=…&held=…&client=…` is the same
player saying it is still watching (`client` is the id it reports playback
metrics under at the relay — optional, forwarded so the manager can name the
report's viewer): once a minute by default, at whatever
cadence the manager's reply (`next_beat_secs`, floored at 15 s) sets, and not
at all while the tab is hidden. It carries no viewing token and mints none —
the portal forwards it to the manager's `POST /api/v1/dvr/portal/heartbeat`,
which stamps the viewer-session row this holder already holds
(`dvr_viewer_sessions.last_beat_at`, manager migration 0070), and answers
`held`. Any failure to reach the manager, or any refusal from it, is answered
`held: true`, so a lost beat costs an operator a number and never a viewer a
picture; a manager that refuses beats outright (5xx, 401/403/404, unreachable)
is logged at `warn` once per episode rather than once per viewer per minute,
and any other 4xx is that beat's fault, not an episode. Both are
cross-origin requests carrying the viewer's session cookie, i.e. the shape a
CSRF wants, so both are gated on `player_origins`: exact matches only, no
wildcard (a credentialed response may not answer `*`), and **empty means
nobody** — an unconfigured portal offers neither renewal nor heartbeats. The
origin is checked *before* anything is done, so an unlisted one cannot even
cause a mint or move a timestamp. Exported clips are reached through the portal
too — `GET` / `DELETE /api/clips` and `GET /api/clips/download` — and each call
mints a non-claiming token against the manager for the session it touches
(once per entitled feed for the listing, eight at a time), so entitlement is
re-checked every time, the mint cannot displace the viewer's own player, and
the viewer token never reaches the browser: the download is proxied, not
redirected.

**Account sync** (`src/portal/accounts.rs`, optional `accounts` config block):
every `interval_secs` (default 15, 5–3600) the portal polls the manager's
`GET /api/v1/dvr/portal/accounts?interval_secs=N` — the interval rides along so
the manager can tell a slow portal from a stopped one — and mirrors logins that
have an email into Authelia's YAML user file, marking what it owns with an
Authelia group (`managed_group`, default `bilbycast-portal`). A hand-made entry
(no group) is never rewritten or removed, and a link asked for one is answered
with a reason instead. **Removal is positive**: a managed account goes only when
its username is in the answer's `removed[]` — `{username, removed_at}` records
the manager keeps by trigger when a username's last login is deleted, until the
portal acknowledges each on `POST …/accounts/removed-applied` (90-day prune as a
backstop) — and a username in `removed[]` *and* `accounts[]` has changed hands,
so its managed entry is **replaced** (dropped and recreated with a fresh hash in
the same write). A record is acknowledged only once the write that applied it
has landed *and* the next cycle's fresh read still shows it (`Effect` in
`accounts.rs`: no managed entry of that name for a removal, none still holding
the dropped password for a replacement) — at once when nothing needed writing;
a read showing Authelia wrote the old entry back (a stale copy saved before it
reloaded) applies the record again. An in-process set of applied
`(username, removed_at)` stops a failed acknowledgement from replacing the
account twice, and a 404 from a manager without the route is logged once. A
replacement stops the old holder's password, not a session they already have
open in Authelia, so each one that re-creates the account logs how to end it
(clear Authelia's sessions: restart it with in-memory sessions, or delete them
from Redis).
Against a manager too old to send `removed`, absence removes, except that an
empty list removes nobody. New accounts get an argon2id hash (at argon2's
minimum cost) of 32 random bytes nobody holds. A requested
set-your-password link is sent only for a managed account whose file entry
already holds the manager's email when the cycle begins (Authelia's
`POST /api/reset-password/identity/start` answers OK for any name, so a new
account or a changed email waits a cycle), and never in a cycle whose file write
failed or lost its race for that account; it goes to Authelia on loopback
(`authelia_url`, default `http://127.0.0.1:9091/auth` — its path must be
Authelia's `server.address` path; a startup probe of `/api/health` wants
Authelia's own `{"status":"OK"}`, retries every 10 s beside the sync loop, and
logs one error only after 2 min, since Authelia starts after the portal) with
`X-Forwarded-Host: <public_host>`, and success means `{"status":"OK"}`, since
Authelia reports its failures as `200` KO. A `429` is left unacknowledged and
honours `Retry-After` (≤ 1 h); its warning is re-armed by any other answer or
by the end of the pause. Each `(username, requested_at)` is served at most once
per process, then acknowledged on `…/accounts/link-sent` with the reason (one
line, ≤ 300 bytes) when it failed. A cycle whose file read or write failed (or
was refused) sends the reason, bounded the same way, as `&sync_error=` on the
next poll. Each cycle also reports who has set a password on
`POST …/accounts/password-state` — `{"accounts": [{username, password_set}],
"unknown": [username]}`, `password_set` meaning the managed account's hash is no
longer the placeholder (told by its argon2 cost, `is_placeholder_hash`), `unknown`
the listed logins with no managed account — leaving out any username this cycle
removes or replaces (or whose removal waits), sent only on change or hourly,
and only from a read the file still matched afterwards (or a write that landed
from it); a 404 is logged once and treated as an accepted report — sent again
only when the report changes or an hour has passed. Collisions that would make Authelia refuse the file under
`search.email` (an email or username another account holds,
case-insensitively) are never written, judged against the file *as the write
leaves it* by a fixed point (`resolve` in `accounts.rs`), so a freed address
can be claimed and swaps/rotations land in one write, and a claim that lost a
tie to one dropped later is let through afterwards; every login still held back
is refused with the reason (nothing waits: a managed account whose own move was
held back stays put until the file or the manager's list changes). Only `<<`
(a YAML merge key to Authelia's parser) and keys that would not round-trip
through serde_yaml_ng are refused as usernames — numeric IDs are written
quoted. The file has two writers (Authelia
rewrites it on a password change), so writes happen only on change: a `0600`
temp file given the old mode and (by `fchown`, best effort) group, refused if
it would take the file from Authelia's owner/group (a group change only matters
when the group grants more than `other`; each refusal names `chgrp` / `chmod` /
`usermod` and says the passwd/group check is this host's), inode + mtime +
length re-checked just before the rename, the directory fsynced after.
Rewriting drops comments and normalises quoting, so a hand-made entry with an
unquoted number/boolean (or a non-string key) blocks every write until quoted.
The packaged unit gives write access to `/etc/authelia/users` only
(`ReadWritePaths=-…`) and re-allows `SystemCallFilter=@chown` after denying
`@privileged` — a denied `fchown` is SIGSYS, not an error. `upgrade-relay.sh`
refreshes that packaged unit (drop-ins kept, `daemon-reload`, restored on
rollback) only while its `ExecStart=`/`User=`/`Group=`/`WorkingDirectory=`/
`EnvironmentFile=` lines are the release's, and leaves a hand-edited unit (a
`PORTAL_ROOT` binary, say) or one installed elsewhere alone, with a warning;
`test-portal-install.sh` pins it.

**Mail interception** (`src/portal/mail.rs`, optional `mail` config block):
Authelia sends one email for an invitation and a reset, so with `mail` it is
pointed at an SMTP listener inside the portal (`listen_addr`, `127.0.0.1` or
`[::1]` only — the addresses Authelia's Go SMTP client sends a password to in
clear — default `127.0.0.1:2525`), and a message to an address the account
sync has just asked a link for (matched within `PENDING_TTL`, 30 s) is
rewritten as an invitation (the manager's `first_link`) or a reset around
Authelia's own link, then relayed through `relay_host` with `lettre` (STARTTLS
by default, or `implicit_tls`, which `relay_port: 465` requires). Everything
else is relayed byte for byte. With `click_through` (default on) the link in
the rewritten email is the portal's own **public, unauthenticated**
`<click_through_base>/set-password?u=…` (`src/portal/clickthrough.rs`): an inert
`GET` (a form, no `<a>`, no script) so a mail scanner cannot spend Authelia's
one-time link, and a `POST` that 303s only to `…/reset-password/step2` over
https on `accounts.public_host` (copied into `MailConfig::authelia_host` by
`PortalConfig::normalise`; `permitted` parses with `Url` and the redirect names
the parsed URL). `email_link` runs the same check before the email is written
and falls back to Authelia's own link rather than emailing one the page would
refuse — or one whose base is not an https host alone, or is the host where
Authelia is served at the root. Needs an Authelia `bypass` rule for
`^/set-password([?].*)?$`, which the portal cannot see — it says so at startup
and `upgrade-relay.sh` reminds. The listener requires `AUTH PLAIN`/`LOGIN` with
the secret in the **required** `listen_password_file` (≥ 32 chars; Authelia
gets the same file as
`AUTHELIA_NOTIFIER_SMTP_PASSWORD_FILE`), refuses any envelope sender but
`from`'s address (`550`), takes one recipient per message, and is bounded (16
connections — when full, the oldest *unauthenticated* one is closed to make
room, so idle local sockets cannot lock Authelia out; 10 s and 6 commands to
authenticate; 60 s session, 30 s idle, 64 KiB line, 1 MiB message, 8 messages
waiting on the relay, which gets `RELAY_TIMEOUT` = 20 s, below the account
sync's 30 s wait — pinned by a `const` assert). Wording comes from `brand`
(default `Bilbycast`), `invite_subject` / `reset_subject` and an optional
`link_lifetime`; no customer brand is in the code. `portal_bin.rs` binds the
listener in `main` before serving, so a taken port or unreadable secret exits
at startup, and exits non-zero if either background task ever ends. Authelia's
notifier startup check needs the listener, so Authelia is ordered after the
portal. Adds `serde_yaml_ng`, `argon2` 0.6, `getrandom` 0.4, `lettre` 0.11
(rustls + webpki-roots, no native-tls; at least 0.11.26, which has the fix for
the STARTTLS reply injection in RUSTSEC-2026-0560) and `async-trait` to the
`portal` feature only. Operator detail, including the upgrade steps for a portal that
already ran either block: `docs/portal.md`.

The trust boundary is the one thing to get right. Identity arrives in a header
(`Remote-User`) that the authenticating proxy sets, which is a *claim*, not a
proof. Two fail-closed controls hold it: `listen_addr` defaults to loopback, and
`trusted_proxies` — checked **before** the header is read — defaults to loopback
and treats an empty list as *nobody*, never *any*.

Build: `cargo build --release --features portal`.

### Testing

`tests/integration.rs` connects two simulated edges over QUIC to a **stand-in** relay of its own (`TestTunnelRouter`, `handle_test_edge`) and checks TCP and UDP forwarding there. It imports nothing from `bilbycast_relay`: the wire types and the router in it are copies, from before there was a library target (`src/lib.rs`), so nothing in it exercises this crate's code. What does is in `src/session.rs`: `test_relay` runs the real session code over QUIC on loopback, and a new test of the forwarder belongs beside `bound_sender_tests` there.

`tests/shutdown.rs` starts the relay binary, connects an edge, sends it SIGTERM and checks that the edge is closed with `CLOSE_SHUTTING_DOWN` and the process exits 0 within `GRACE` and 1.5 s of the signal (`tests/portal.rs` does the same for `bilbycast-portal`'s exit). It also kills a relay whose config file holds a node secret with SIGKILL, starts it again, and checks that the edge's next packet is answered with a stateless reset; under `--features viewer-distribution` it does both for a QUIC ES ingest connection too. It waits for the REST port and dials once, because a dial given up and made again leaves a half-made connection that the relay's stop then drains for up to `GRACE`. It also starts the binary strict with a manager nobody answers at, and checks that a bind is held (the ping after it is answered first) where without a manager it is refused at once; and kills such a relay with a node secret, starts it again, and checks both together: the edge's old connection is reset, and its bind on the next one is held. `session::held_bind_tests::edges_reset_by_a_killed_relay_are_held_for_their_tokens` drives the same in-process to the tunnel coming up when its authorization arrives.

`tests/distribution.rs` (requires `--features viewer-distribution`) exercises the **real** `bilbycast_relay::distribution` code via the library target, including **real-network** end-to-end coverage: QUIC ES ingest → hub → subscriber; a WHEP viewer completing ICE + DTLS + SRTP and receiving decrypted media; and a WHIP client pushing H.264 over DTLS/SRTP that the relay depacketizes + reassembles into access units. Browser interop, cellular-hardware e2e, and multi-relay cascade at scale remain to be verified on real infrastructure.

`tests/portal.rs` (requires `--features portal`) runs the portal over real HTTP
against a stub manager that **records what it was asked**, so a call to the
wrong path or one that arrives without its service token fails there rather than
at deployment. It pins the things only a real request can be wrong about: that
the peer address reaches the handler at all (it does not, without
`into_make_service_with_connect_info` — and without it the trusted-proxy gate
silently reads as something else), that a username in the request *body* is
ignored in favour of the proxy's header, and that an unreachable manager is
reported as a gateway failure rather than as the viewer not being signed in.

Test coverage: tunnel state transitions (waiting/active), bidirectional TCP forwarding, UDP datagram forwarding, ping/pong keepalive.

**CI** (`.github/workflows/ci.yml`, added for issue #3): `cargo check` + `cargo
clippy -D warnings` + `cargo test` on **three** feature configurations — default
(the opaque forwarder), `viewer-distribution` (its tests on
`viewer-distribution-vendored`, the OpenSSL the release ships) and `portal`. The two extra passes
are not optional coverage: both features are off by default, so a default-only
run compiles right past `src/distribution/` entirely, and past `src/portal/`,
`src/portal_bin.rs` and `tests/portal.rs` too — the portal is a *second* binary
gated on `required-features = ["portal"]`, with `tests/portal.rs` gated the same
way. The only other thing that compiles either subsystem is the release job's
`cargo build --release --features viewer-distribution-vendored,portal`, which
builds no test targets and runs no lint — so `tests/portal.rs` is built by
nothing else at all, and the same goes for the unit tests inside
`src/distribution/`: that is how `tampered_signature_rejected` (in
`src/distribution/token.rs`, compiled only under `viewer-distribution`) sat
failing roughly one run in sixteen without anyone seeing it, until the
`viewer-distribution` step's first run compiled it. `portal` gets its own
configuration rather than being folded in with `viewer-distribution` because it
is deliberately independent of it (it links neither str0m nor OpenSSL), and
running the two together would stop proving that. The job then `bash -n`s the three packaging scripts
(`install-relay.sh` / `upgrade-relay.sh` / `uninstall-relay.sh`) and runs
`packaging/test-portal-install.sh` against staged tarballs — shell that is
otherwise only ever run for real, against a signed release, on somebody's server.
Besides the portal's blocks it lifts the installer's `api-token-default` and the
`api-token-reminder` both scripts carry (marked `# >>>` / `# <<<` like the others),
runs them, and checks that the two scripts' reminders are the same and that each
runs it once the relay answers `/health`.

Two more jobs run the hand-written browser pages, which no cargo command
executes (`mod.rs` only serves them, or reads them as text): **`dvr-page`**
drives `dvr.html` through `src/distribution/tests/dvr_page.test.cjs` and, as a
second step on the same jsdom install, the `/watch` player `player.html`
through `src/distribution/tests/player_page.test.cjs`
(`PLAYER_PAGE_REQUIRE_JSDOM=1`), and
**`portal-page`** drives the real `portal.html` + `portal.js` through
`src/portal/tests/portal_page.test.cjs` — a fake network, a virtual clock the
test advances, a settable `document.hidden` and a `location` whose reloads and
navigations are counted — covering the refresh pacing, back-off, the pause
while hidden, the guarded sign-in reload, and Watch presses (give-up,
back-forward-cache restore, a superseded press, a sign-in held back behind
one). Each installs jsdom `--no-save` (so no `package.json` or lockfile enters
the repo; `.gitignore` keeps out the `node_modules/`) and sets
`DVR_PAGE_REQUIRE_JSDOM=1` / `PORTAL_PAGE_REQUIRE_JSDOM=1`, which turns the
suite's skip-without-jsdom into a failure; locally both still skip without
jsdom.

A fourth job, **`release-notes`**, renders the release notes (below) with a
dummy version and change list, so a template the Release workflow could not
render fails the PR rather than the release, after the tag is pushed.

**Release notes** live in `.github/release-notes/relay.md`, as in
bilbycast-edge and bilbycast-manager. The Release workflow
(`nightly-release.yml`) fills it with `render.sh <version> <changes-file>` and
publishes the result with `--notes-file`: `{{VERSION}}` (at least once) and
`{{CHANGES}}` (exactly once, the non-merge commits since the previous release,
from GitHub's compare API) are its only placeholders, and `render.sh` refuses a
missing, duplicated or misspelt one and any other brace, so the file holds no
braces of its own (write `<path>`, not `{path}`). What a release changes for
an operator goes in its top section, `## Upgrading from v<last release> or
earlier`, before the release is tagged; each such section is kept for as long
as an upgrade from that release is supported. Run
`bash .github/release-notes/render.sh 0.0.0 <file>` to see what a release will
say. Up to v0.21.0 the notes were fixed text inside the workflow, so no relay
release said what had changed, and its multi-line commands reached readers with
a literal `\\` at each line end.

The accepted-lint set lives in `[lints.clippy]` in `Cargo.toml`, one documented
reason per entry, so CI runs `-D warnings` with no inline `-A` flags to drift out
of sync with the manifest.

The `push` trigger is branch-scoped (`branches: [main]`) — an unfiltered `push`
also fires on tag refs, which would race `release-all.sh` for the same runner
pool and cache. **`pull_request` is deliberately not scoped**: scoping it to
`main` meant a *stacked* PR — one whose base is another PR's branch — ran no CI
at all, so the second half of a two-part change was never built until its base
merged.
