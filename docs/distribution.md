# Viewer Distribution (WHEP SFU + LL-HLS origin)

The **viewer-distribution** subsystem turns a relay into a public "distribution
node" that reaches **browser viewers directly** — no external WHIP/WHEP server
(mediamtx, LiveKit, Cloudflare Stream, …) and no ports opened on the NAT'd edge.

The **Cargo feature** is default-off and hard-isolated from the opaque
forwarder: a plain `cargo build` produces the pure forwarder with **zero**
media-termination surface and no OpenSSL/str0m build dependency.

**The shipped `-distribution` artefact is a different matter, and the
distinction matters operationally.** `DistributionConfig::default()` sets
`enabled: true`, `main.rs` reads the block with `unwrap_or_default()`, and
`install-relay.sh` writes a `relay.json` containing no `distribution` block at
all — so a relay installed from that artefact comes up with the subsystem
**ENABLED**, listening on `0.0.0.0:4485` and `[::]:4485` (HTTP signalling and
the origin) plus `:4486` (ingest), whether or not the operator asked for it.
That is deliberate — it is what lets the manager configure a distribution node
with no config edits — but it means "default-off" describes the build, not the
box. `install-relay.sh` installs the distribution artefact by default; pass
`--variant default` for the lean forwarder, or set
`"distribution": { "enabled": false }` in `relay.json`.

Build a distribution-capable relay with:

```bash
cargo build --release --features viewer-distribution
```

## Why the relay

Edges are NAT'd/CGNAT'd and frequently on limited (≈3 Mbps cellular) uplinks —
they physically cannot originate N per-viewer copies. Fan-out therefore **must**
happen at a public, well-connected node, and the relay is exactly that: already
public, already manager-orchestrated, already deployed. See
`../../docs/` and the feasibility analysis for the full rationale (TURN-on-relay
does not solve the bandwidth problem; only server-side fan-out does).

## Two complementary tiers

| Tier | Path | Latency | Scale | Use it for |
|------|------|---------|-------|-----------|
| **WHEP SFU** | WebRTC to the browser | sub-second | ~300–2000 viewers / relay box (uplink- + per-viewer-SRTP-bound), cascade beyond | interactive / betting-grade / bounded audiences |
| **LL-HLS origin** | fMP4 over HTTP + CDN | 1–5 s | millions (ordinary HTTP caching) | one-to-many web audiences at scale |

The **edge produces both** already (its WebRTC + CMAF outputs). Pick per audience;
they are not either/or.

## Data flow

```
 bilbycast-edge  ── WHIP (H.264+Opus, DTLS/SRTP) ──►  relay  ── WHEP ──►  browsers
   (shipped WHIP-client output; demux + AAC→Opus         │      (sub-second)
    transcode already broadcast-quality-gated)           │
                                                          └── LL-HLS origin ──► CDN ──► browsers
 bilbycast-edge  ── CMAF PUT (fMP4 + m3u8/mpd) ──────────┘      (1–5 s, cache-scale)
```

- **WHIP ingest** (no new edge media path): point the edge's WHIP-client
  output at `https://{relay}/whip/{stream}`. The relay terminates DTLS/SRTP,
  depacketizes to elementary frames, and fans out to WHEP viewers. This reuses
  the edge's quality-gated encoder, but it needs an edge whose WHIP output
  negotiates with this relay's codec set: **every released edge through
  v0.113.0 panics against it and stops publishing** — upgrade the edges first,
  see [Upgrade order](#upgrade-order-edges-first-then-relays-upstream-first).
- **QUIC ES ingest** (optional, lower overhead): a future edge output can ship
  already-encoded H.264+Opus elementary frames over a dedicated QUIC endpoint
  (`ALPN bilbycast-distribution`, default `:4486`). Wire format in
  `src/distribution/ingest.rs`. Not required — WHIP-in works today. Its
  connections are closed with `CLOSE_SHUTTING_DOWN` (2) when the relay stops,
  as the forwarder's are, and with code 0 and `distribution stopped` when
  distribution stops while the relay runs (it is not coming back until the
  relay is restarted); a relay killed and started again with its node secret
  answers a client's next packet on one with a stateless reset (see
  [When the relay stops](#when-the-relay-stops)).
- **Keyframe cache**: the relay caches the last IDR access unit per stream, so a
  late-joining viewer decodes immediately instead of waiting for the source's
  next IDR.
- **A stream lives as long as its ingest**: when the ingest that publishes a
  stream ends, or a newer push for the same stream id takes it over, the
  stream closes and every WHEP viewer on it is ended with a DTLS
  close_notify; see [How a viewer session ends](#how-a-viewer-session-ends).
  The newest live push owns a stream id, and an older push still live takes
  it back when that one ends ([When the stream ends](#when-the-stream-ends)).
- **No filler to viewers**: a CBR source pads its H.264 with filler data NAL
  units (type 12). The relay takes them out of each access unit before str0m
  packetizes it for a WHEP viewer (`strip_h264_filler` in
  `src/distribution/webrtc/session.rs`) — str0m 0.26 sends filler, 0.24 did
  not, and a viewer's decoder discards it, so passing it on would cost every
  viewer the source's full CBR rate. `bilbycast_relay_distribution_bytes_out_total`
  counts what goes to str0m, after the strip; until 2026-11 it counted each
  access unit with its filler.
- **Payload type by profile**: a viewer's offer names one H.264 payload type
  per profile it decodes (Chrome: Baseline, Constrained Baseline, Main). The
  relay sends the stream on the viewer's PT of the stream's own profile, read
  from its SPS (profile_idc and constraint flags; the level is not compared,
  as every entry carries `level-asymmetry-allowed=1`), else on a profile whose
  decoders decode it (Constrained Baseline on Baseline, Main on High), else on
  the most capable profile the viewer accepted (`H264_FALLBACK_ORDER`: High,
  then Constrained High, then Main, then Constrained Baseline, then
  Baseline) — the PT likeliest to decode a stream nothing accepted is sure
  to (a High 10 stream, or a High one to Chrome, which offers no High). Until
  the first SPS — a viewer is primed with the cached keyframe, so normally
  none — it is the viewer's first packetization-mode=1 PT, as every PT was
  until 2026-11: an x264 Main stream went out on Chrome's Baseline PT. The
  choice (`h264_pt_for_sps`) is bilbycast-edge's, kept identical.

### What str0m 0.26 refuses that 0.24 took

WHIP ingest, WHEP and the cascade pull run on str0m 0.26. Two changes in it
can turn away a third-party peer the relay used to serve:

- **A publisher that never sets the RTP marker bit gets no video in.** str0m
  now delimits a received video frame only on a packet carrying the marker
  bit, and waits on an incomplete frame for a complete successor, the missing
  packets' retransmissions and three round trips (about 300 ms with no RTX)
  before dropping it. A frame with no marker is never delivered. RFC 6184
  requires the marker, and Chrome, ffmpeg, OBS and str0m set it; a WHIP
  publisher or a cascade upstream that does not is the case to look for when
  a stream connects and no video reaches the hub.
- **SDP is checked for consistency on offers and on answers.** Duplicate mids
  and a BUNDLE group whose mids do not match the m-lines in number and order
  are refused, and ICE and DTLS attributes are read from the m-line the BUNDLE
  group's first mid names — a WHIP or WHEP offer with a `400`, an upstream's
  answer by failing the cascade pull, which retries. (The relay already drops
  BUNDLE mids that name no m-line from an offer, the ffmpeg 8.x shape, before
  str0m reads it.) The captured Chrome 124 and ffmpeg 8.1 offers pass; other
  clients were not tried. What str0m says goes to the relay's log, never into
  the `400`, whose body is one fixed line naming the step that failed: `WHEP
  setup failed: failed to accept SDP offer`, or `WHIP ingest setup failed:
  failed to accept WHIP offer`. The `WHEP setup failed for stream …` (`WHIP
  ingest setup failed for stream …`, `cascade '…': … will retry`) warning
  carries str0m's reason for a refusal made while accepting the SDP, the
  mid and BUNDLE checks above. One made while parsing it — every per-m-line
  check, which is where an RTX PT repairing two PTs is refused, and SDP that
  does not parse at all — is on a line of its own, `WebRTC: the offer is not
  valid SDP: …` (`the answer …`), because str0m's parse error spans several
  lines and names a heap address of the relay.

### Upgrade order: edges first, then relays upstream first

This relay registers one H.264 entry per (profile, packetization mode) —
str0m's own seven at level 5.1, plus Opus (`H264_LEVEL_5_1` in
`src/distribution/webrtc/session.rs`). Every earlier build registered str0m's
default codecs plus four level-5.1 H.264 extras: **every bilbycast-edge release
through v0.113.0, any edge build before commit 5f71c4c, and every relay release
through v0.15.0**. Such a peer holds two entries for some (profile, mode) pairs,
and when the other side's SDP dictates the payload type for one of them str0m
matches it to both, locks it twice and panics ("Pt locked multiple times").
No answer this relay could write avoids it: one PT for that pair matches both
of the old peer's entries, because a level mismatch only lowers str0m's match
score.

What that does in a mixed fleet:

- **An old edge's WHIP output against this relay** panics applying the answer
  ("Pt locked multiple times: 110"). Released edges have no panic isolation on
  that path, so the output task dies and does not retry: nothing reaches the
  relay until the flow is restarted, and the restarted output panics again.
  On the relay the ingest session ends during setup, and WHEP viewers of the
  stream get nothing.
- **A new edge publishing to an old relay works** (tested), so upgrading the
  edges first costs nothing.
- **In a cascade, a new downstream relay's pull panics an old upstream relay**
  ("Pt locked multiple times: 127"). The old relay has no panic isolation and
  released the per-IP viewer slot by hand on the error path only, so each
  failed pull leaks one; the downstream retries every 3 s, so by that
  arithmetic its address is locked out of the upstream's WHEP after
  `max_viewers_per_ip` attempts (256 by default — about 13 minutes) until the
  upstream restarts. An old downstream pulling from a new upstream works.

So roll out in this order:

1. **Every edge that publishes WHIP to a relay**, to a build containing edge
   commit 5f71c4c (the first release after v0.113.0).
2. **Relays, from the upstream end of each cascade**: the origin relay first,
   then each tier below it. A relay that only takes WHIP from edges and feeds
   no cascade can go any time after step 1.

## When distribution fails, the relay keeps forwarding

Distribution is optional beside the forwarder, and a failure in it costs
distribution and nothing else. If the subsystem cannot start — an origin root
the service user cannot write, an HTTP or ingest address already taken — or
stops later while the relay runs, the relay logs `viewer-distribution
subsystem stopped: <reason>`, raises a Critical `relay_distribution_stopped`
event naming the reason, stops
advertising `viewer-distribution`, `origin-policy`, `token-keyring` and
`live-streams`, refuses every `configure_distribution` push from then on (so
the manager keeps a drop or a clip expiry it sends as owed, rather than
settling one that went nowhere), and reports `"distribution": "stopped"` on
its public `/health` and `distribution_error` on its manager health. Each
QUIC ES ingest connection it held is closed with code 0 and the reason
`distribution stopped`, not with the `CLOSE_SHUTTING_DOWN` a relay's stop
sends, which a client that knows the code would take for a restart that is not
coming. QUIC and native-UDP tunnels carry on. Before relay#15 the same failure
exited the whole process, and on 2026-09-22 a root-owned
`/var/lib/bilbycast/relay/origin` put a production relay that used no
distribution at all into a restart loop.

The relay's own stop ends the subsystem too, which is none of this: it
closes what it holds and is logged, not reported (see
[When the relay stops](#when-the-relay-stops)).

The subsystem is not retried in-process: fix the cause (for that one,
`chown -R bilbycast-relay: /var/lib/bilbycast/relay/origin`) and restart the
relay. `upgrade-relay.sh` checks the origin root is writable by the service
user before it swaps the binary, and warns after the upgrade if `/health` says
the subsystem stopped. A distribution binary runs the subsystem even with no
`distribution` block in its config; set `"distribution": {"enabled": false}`
on a host that should not.

## Endpoints (browser-facing HTTP listener, default `:4485`)

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/whep/{stream}` | Viewer sends an SDP offer, gets an SDP answer + `Location` resource URL |
| `DELETE` | `/whep/{stream}/{session}` | Tear down one viewer |
| `POST` | `/whip/{stream}` | Edge pushes a stream in (SDP offer → answer) |
| `DELETE` | `/whip/{stream}/{session}` | Stop an ingest |
| `GET` | `/watch/{stream}` | Built-in minimal `<video>` + WHEP player page (live only) |
| `GET` | `/dvr/{stream}` | Browser DVR player: live, scrub-back, frame jog, shuttle. How far back is whatever `origin_retention_secs` holds — **60 s by default**; a DVR surface needs it raised, per stream or node-wide |
| `GET` | `/dvr/hls.js` | Vendored hls.js, served to the DVR page |
| `PUT` | `/origin/{stream}/{file}` | Edge CMAF/HLS upload (`.m3u8`/`.mpd`/`.m4s`) |
| `GET` | `/origin/{stream}/{file}` | Serve a cached segment/manifest (CDN or player) |
| `POST` | `/origin/{stream}/clips` | Player asks for one or more clips around marked moments; `410` once the relay holds no directory for the stream; `429` with `Retry-After` once the feed's export allowance, or the token's share of it, is spent (viewer or ingest token, always) |
| `GET` | `/origin/{stream}/clips` | List this stream's clips and their state — the edge's work queue, and the portal's listing (viewer or ingest token, always) |
| `PUT` | `/origin/{stream}/clips/{name}.mp4` | Edge uploads a finished clip (ingest token, always; refused if no record asked for it) |
| `GET` | `/origin/{stream}/clips/{name}.mp4` | Download a finished clip — streamed, `Range` supported (viewer or ingest token, always) |
| `DELETE` | `/origin/{stream}/clips/{name}.mp4` | Remove a clip and reclaim its disk — any clip on the feed, attributed by an Info `clip_deleted` event naming the token; refunds no export allowance (viewer or ingest token, always) |
| `POST` | `/origin/{stream}/clips/{name}.mp4/failed` | Edge reports one it cannot produce (ingest token, always) |
| `GET` | `/origin/{stream}/marks` | The stream's shared marks, with an `ETag`; `304` to a matching `If-None-Match` (viewer token, always) |
| `POST` | `/origin/{stream}/marks` | Add a mark `{at, name?, colour?, exported?}` — `at` in wall-clock ms; the same instant twice is one mark; `404` while the relay holds no directory for the stream (viewer token, always) |
| `PATCH` | `/origin/{stream}/marks/{id}` | Rename, recolour or flag exported (viewer token, always) |
| `DELETE` | `/origin/{stream}/marks/{id}` | Remove a mark; removing one already gone succeeds (viewer token, always) |
| `POST` | `/origin/{stream}/metrics` | A player's report on its own playback (`{client, quality, mode, playing, ahead_s, bw_kbps, stalls_5m, …}`, ≤ 8 KiB); `404` for a stream the origin is not serving, `429` for a ninth client under one token on one stream; the freshest report per `client` is kept for 90 s and listed under `distribution.viewer_metrics` in the relay's health (at most 200, shared across streams, with `distribution.viewer_metrics_streams` saying per stream how many reported and how many were listed — see [Playback reports](#playback-reports)); replies `{next_report_secs}` (viewer token, always) |
| `GET` | `/distribution/health` | Liveness |

**The signaling + origin listener is plain HTTP.** Browsers require a secure
context, so front it with a TLS-terminating reverse proxy / load balancer (the
`behind_proxy` pattern) presenting a CA cert on `public_base_url`'s hostname. The
DTLS/SRTP media path is independently encrypted regardless. Native in-relay TLS
is a planned follow-up.

### How a viewer session ends

A WHEP session — and the per-IP slot it holds against `max_viewers_per_ip` —
ends on whichever comes first:

- **`DELETE` of its resource.** The `/watch` player sends one on `pagehide`, as
  a `keepalive` fetch (it used a beacon, which can only `POST`, and every tab
  close got a `405`).
- **The peer closing the connection** — `RTCPeerConnection.close()` sends a
  DTLS close_notify, and the session ends on it at once. (Closing a Chrome tab
  sends none: measured live, that tab was reaped by ICE.)
- **Its stream closing** (`stream closed`) — the ingest publishing the stream
  ends (its `DELETE`, its connection closing, its ICE failing, the QUIC ingest
  stream ending, the cascade pull ending), or a newer push for the same stream
  id takes the stream over — one connecting, or, of three or more live
  pushes, a newer one taking it back from an older one. The relay sends the viewer an RTCP BYE and a DTLS
  close_notify, so its player learns at once; see
  [When the stream ends](#when-the-stream-ends).
- **ICE staying disconnected** — a crashed tab, a lost network. str0m's
  ICE agent reports a silent viewer disconnected about 15 s after its last
  binding request, and the session then has `ICE_DISCONNECT_GRACE` (15 s) to
  come back: so about 30 s in all. The send loop drives the session at least
  once a second even when its stream has stalled, so this fires either way.
  Before, the event was dropped and a viewer that left without a `DELETE` was
  sent the stream, and held its slot, for as long as the stream lived.

  The grace is there because the ICE-Lite side recovers: a viewer whose
  checks paused is nominated again by its next check. That keeps a viewer
  whose browser was suspended or backgrounded — a laptop lid, a mobile tab, a
  frozen process — and one whose network comes back before the browser's own
  ICE fails (measured with Chrome 124: a 20 s freeze and a 14 s network loss
  both came back). Chrome fails a connection after about 15 s of unanswered
  checks, not RFC 7675's 30 s, and then stops checking for good — neither
  side restarts ICE — so after a longer network outage the viewer's session
  is lost whatever the relay does, and the `/watch` player comes back with a
  new one (see [When the stream ends](#when-the-stream-ends)). Ending the
  session on the first disconnect lost the ones that would have come back.
  str0m keeps sending to the viewer's last address meanwhile, so a viewer
  that really left is sent about 30 s of the stream.
- **30 s without connecting** (`SETUP_DEADLINE`) — an offer whose sender never
  completes ICE and DTLS, such as one with no `a=candidate` lines from a peer
  that never sends STUN, which ICE-Lite would otherwise wait on for ever. WHIP
  ingest sessions and cascade pulls have the same deadline.
- **The relay stopping** — SIGTERM or SIGINT. The relay sends the viewer an
  RTCP BYE and a DTLS close_notify, as when its stream closes, so its player
  learns at once and comes back by its own back-off, to this relay once it is
  up again or to another (see [When the relay stops](#when-the-relay-stops)).
  A session still setting up is dropped: it has no DTLS to close.

A WHIP ingest session ends the same ways — on a `DELETE`, the publisher
closing the connection, `SETUP_DEADLINE`, or the relay stopping (closed as a
viewer is) — except that it ends on ICE's first disconnect, with no grace.

A cascade pull has no `DELETE`: it is a WHEP client this relay runs. It ends
when its entry in `distribution.cascade_sources` is removed or changed (a
changed one starts again at once), when the relay stops, when the upstream
closes the connection, on ICE's first disconnect, or at `SETUP_DEADLINE`. On
the last three, and when its offer fails (an unreachable upstream, say), it
tries again 3 s later. It sends the upstream no `DELETE` either. When the
relay stops it closes the session (RTCP BYE and DTLS close_notify), so the
upstream relay ends it and frees the per-IP slot at once, and a pull still
waiting for the upstream's answer to its offer gives up at once. Otherwise —
an entry removed or changed — the upstream relay reaps the pull's session the
way it reaps any viewer that leaves without a `DELETE`, about 30 s later.

Before, a publisher or upstream that closed the connection without a
`DELETE` ended nothing: str0m goes inert after a close_notify, so the ingest
stayed registered for good and the cascade pull never retried.

The relay logs each viewer's end with its reason (`WHEP viewer '…' closed
(stream '…'): deleted by the client`, `ICE disconnected`, `DTLS closed`,
`stream closed`, …), and each `DELETE` as it arrives, with the address it
came from and the viewer's (`WHEP viewer '…' deleted by 203.0.113.9:51234
(viewer 198.51.100.7)`) — anyone holding a session's id can delete it.

### When the relay stops

On SIGTERM (systemd's stop) or SIGINT the relay stops distribution with
everything else, and distribution closes what it holds before the process
exits, within the relay's 2 s bound (`shutdown::GRACE`; `docs/ARCHITECTURE.md`
§ Stopping):

- every WHEP viewer, WHIP ingest and cascade pull is sent an RTCP BYE and a
  DTLS close_notify: a player or a publisher ends its session at once and comes
  back by its own back-off (the `/watch` player after its first 1 s), and a
  cascade's upstream relay frees the pull's slot at once;
- every QUIC ES ingest connection is closed with `CLOSE_SHUTTING_DOWN` (2) and
  the reason `relay shutting down`, the code and reason an edge's tunnel
  connection gets, and each raises its usual `distribution ingest closed` Info
  event;
- the HTTP listener stops accepting and answers the requests it has.

The stop is not a failure: no `relay_distribution_stopped` event is raised, and
health keeps the distribution capabilities until the process exits. Up to
v0.21.0 the relay left all of it to the process's exit: players and publishers
found out when ICE gave up on the relay, about 30 s later, a cascade's upstream
held the pull's slot as long, and an ES ingest waited out its 25 s idle
timeout.

A relay that is killed (SIGKILL, the OOM killer, a crash) closes nothing. Its
WebRTC peers find out when ICE gives up, as before. A QUIC ES ingest client
finds out sooner from a relay that has a node secret: the restarted relay
answers its next packet with a stateless reset, because the ingest endpoint's
keys are derived from the node secret and its address
(`docs/ARCHITECTURE.md` § A Relay That Did Not Stop).

### When the stream ends

A stream lives as long as the ingest that publishes it — a WHIP push, a QUIC
ES ingest or a cascade pull, which each take the stream when they connect
(`DistributionHub::claim`, `src/distribution/hub.rs`) — and closes when it
ends: the stream leaves the registry, its broadcast closes and every viewer
on it ends with `stream closed`. A viewer that comes back subscribes afresh.
Until an ingest arrives it waits, connected and sent nothing, on a stream no
ingest holds, and the first ingest to connect takes that stream over, viewers
and all. A stream no ingest holds leaves the registry with its last viewer,
so the stream count on `/metrics` and in health holds only streams something
publishes or someone waits on.

**The newest live push owns the stream.** A push for a stream another ingest
still holds — typically an edge's WHIP session the relay has not yet seen end
(an edge that dies sends no `DELETE`, so the relay notices when ICE fails,
about 15 s later) while the restarted edge pushes again; or a second
publisher, a test push, on a stream id in use — gets a stream of its own, and
the older stream closes at once: its viewers end and come back to the new
push rather than waiting for the older one to time out.

The older ingest is **not** ended. If it is genuinely live, ending it would
only have its client push again and take the stream back from the newer one,
and then the reverse, for as long as both lived. Instead its frames are
dropped while the newer push holds the stream — counted on
`bilbycast_relay_distribution_superseded_frames_total`, with one warning in the
log per episode (`a newer ingest holds it, so this one's frames are dropped
until that one ends`) — and:

- **If the newer push ends first**, the older one's next frame takes the
  stream back (logged, with the number of frames dropped meanwhile): a fresh
  stream carrying over the SPS / PPS the older push last sent — those it sent
  while its frames were dropped included — and whether it has audio, or the
  one viewers are already waiting on. The newer push's viewers end with it,
  and those that come back play the older push from its next keyframe. So a
  stream id is never dead while any publisher of it is live.
- **A push that is ending never takes the stream back.** A WHIP or cascade
  session that ends flushes the last access unit its depacketizer held, and
  that unit goes only into a stream the push still holds. So the late end of
  a dead push — an edge's session timing out — neither sends viewers a stale
  frame nor closes a stream they wait on, or one an older live push took back.
- **If the older push ends first**, its end leaves the newer stream and its
  viewers alone. Its log line — and, for a QUIC ingest, its `distribution
  ingest closed` event (`held_by: "another"`) — says that another ingest holds
  the stream, which plays on — whichever ingest that is, an older live push
  that took the stream back included. A push that ends with no ingest holding
  the stream (every newer one gone, none taking it back, and it sent no frame
  since) says instead that no ingest holds the stream now
  (`held_by: "none"`).
- Taking back never takes a stream from a newer push, so two live pushes
  settle on the newer one and never trade it. Of three or more, the newest
  still live ends up holding it: an older one that took the stream back first
  gives it up to a newer one that is still live.

Before, neither happened. A viewer held the stream state its broadcast sender
lived in, so the broadcast never closed: when the ingest went, its viewers
stayed connected, sent nothing and held their per-IP slots for as long as
they answered ICE (240 s, measured, until the test closed the tab), invisible
to the viewer count, and the next push went into a new stream they never saw.
And an ingest's end removed whatever was registered under its stream id, so
an older push timing out after the restarted edge had pushed again took the
new push's stream away from its viewers, for good.

What each consumer does when its session is ended so:

- **The `/watch` player** asks again: its DTLS transport closes, and on that
  (or on its connection failing) it POSTs a new offer after a back-off of 1 s,
  doubling to 30 s, which a session that stayed connected for 10 s starts
  over. The relay answers that offer `201` whatever the stream id — a stream
  no ingest holds is one the viewer waits on — so a viewer of a stream that
  has gone for good asks once and stays connected, sent nothing and holding
  one of its IP's viewer slots, until the next push for that stream id plays.
  The back-off grows towards 30 s only while offers fail (`429`, a `5xx`, the
  network) or sessions keep closing, so it never asks in a loop. A refusal
  that asking again will not change (a `4xx` other than `429`) stops it with
  the reason; pressing Stop cancels a pending retry. Before, it did not
  reconnect at all.
- **A cascade pull** sees the upstream close the connection, ends — closing
  its own local stream, so its viewers end too — and pulls again 3 s later,
  like any pull that ends.
- **bilbycast-edge's WHEP input** ends its pull on the close, `DELETE`s its
  resource (gone already: a `404`, which the edge logs at `warn`) and
  reconnects after its own back-off, 1 s doubling to 30 s, started over by a
  pull that lasted 10 s.
- **The DVR player** (`/dvr/{stream}`) plays the LL-HLS origin, which an
  ingest's end does not touch.

### Media source pin

The relay runs the **ICE-Lite server** role for WHEP viewers and WHIP ingest,
and neither str0m nor its ICE agent implements RFC 7675 consent freshness, so
once a session's DTLS handshake completes the relay **pins that session's media
ingress to the DTLS peer's IP** (`PeerPin`,
`src/distribution/webrtc/session.rs`). A datagram arriving from any other IP is
dropped before str0m sees it. This is the anti-reflection control: without it a
spoofed ICE binding can steer a session's SRTP fan-out at an unrelated victim.
Everything *before* `Connected` stays open — ICE and DTLS have to run from an
address nobody has learned yet.

The pin is on the IP only, so an ordinary NAT **port** rebind still passes. The
operational consequence worth knowing: **a viewer whose public IP changes
mid-session goes black** — a Wi-Fi → cellular handover, a CGNAT pool rotation —
and recovers only by re-POSTing its WHEP offer, which mints a new session. That
is not a relay fault and there is no per-session override. Without the pin
str0m would now follow the viewer (since `is` 0.12 its ICE-Lite agent prefers
a path the peer nominated in the last 6 s), but it would follow a spoofer just
as readily; making migration *safe* rather than absent needs a
return-routability check (RFC 7675 consent, or a full non-lite agent) that
neither str0m nor its ICE agent implements today.

A multi-homed peer goes on checking its other candidate pairs for a while
after one is nominated — an edge bound to `0.0.0.0` that offered the same port
on loopback and on its LAN address, a browser on two networks, a same-host peer
reaching a relay bound to `0.0.0.0` (which advertises loopback and its LAN
address) over the relay's other address. Those datagrams are dropped like any
other, and they used to raise the alarm below on every session with such a
peer (every one in the live edge → relay → Chrome run). So the pin gives them
a **bounded grace**: a datagram from an address with a *claim* to the session
is dropped without the alarm for `OTHER_PATH_GRACE` (30 s) after the pin armed
and for at most `OTHER_PATH_BUDGET` (64) such datagrams a session; past either,
it is **off-path** like any other source. Every one dropped inside the grace is
still counted — `bilbycast_relay_distribution_other_path_datagrams_total`, for
WHEP viewers, WHIP ingests and cascade pulls alike — so nothing the pin drops
is invisible.

An address has a claim when it is one of:

- an IP named among the ICE candidates of the SDP the session took (a viewer's
  or publisher's offer; a cascade pull's upstream answer). The peer wrote it,
  and the peer — the one party holding the ICE password, so the only one able
  to draw STUN replies with a spoofed source — is exactly who the alarm
  watches: a viewer can name its victim. That is why the claim lapses;
- the source of a datagram that reached the session before the pin armed.
  These are recorded before str0m checks a datagram's integrity, so they are
  *any sender's*, not necessarily the peer's. It is also how a browser that
  hides its host candidates behind mDNS names is known;
- an address the session advertised as its own candidate.

The bound comes from the live run: the pin answers none of a peer's checks on
its other paths, so the peer fails those pairs and stops — an edge's after
18 drops, 17.3 s after arming (str0m's ICE agent gives a pair 9 unanswered
checks; the edge had two pairs from its second address), Chrome 124's after
24, 14.7 s after arming — while a reflection attempt goes on. A peer that
keeps sending from another path past the grace — one whose ICE moved its
traffic to a path the pin refuses, which is the "viewer whose IP changed" case
below — raises the alarm, as it should.

The first off-path drop in a WHEP session raises the warning event
`webrtc_offpath_source` and increments
`bilbycast_relay_distribution_offpath_sessions` — once per session, never per
datagram, so a reflection flood cannot amplify its own alarm. A WHIP ingest or
a cascade pull logs the same warning without the event.

### The advertised window must be one the origin can serve

The origin store *used to* wipe its root on startup, on the reasoning that the
manifests referencing those segments lived in memory and died with the
process. That reasoning holds only if the **producer restarts too**. When the
relay is restarted on its own the edge keeps running, and within a segment or
two it re-publishes a manifest describing its whole window — naming thousands
of files that had just been deleted and, since each segment is PUT once as it
is produced, would never be sent again.

Measured on the demo rig after a relay-only restart: **4500 segments
advertised, 24 of 42 probed across the window 404'd**, on both renditions, and
it would have stayed that way for the 2h30m the window takes to roll past the
restart. That is not a clean failure. The player calibrates its scrub bar on
the advertised window, so most of the bar addressed footage the origin could
not serve — presenting as a badly skewed scrub and, separately, as a proxy
rendition that would not load at all.

That particular cause is gone — startup adopts the window now, see "A restart
keeps the window" below — but the trim is not, because every other route to
the same gap is still open. Retention shorter than the edge's `dvr_window_secs`
evicts from the head while the manifest still names it; so does the per-stream
byte cap, and so does the node-wide free-space floor. A cold start against an
already-running edge has the same shape as the old restart. And adoption logs
and skips a file it cannot index rather than failing, which leaves the store
one segment short of what is on disk. In every one of those the manifest
arrives naming objects the store does not hold, and the player calibrates its
scrub bar on it regardless.

So a media playlist is trimmed on the way *in*: leading entries naming
segments the store does not hold are dropped, and `EXT-X-MEDIA-SEQUENCE`
advances by however many went. Three deliberate limits:

* **Only the head.** A hole further in is a different fault, and closing it
  would report the window as contiguous when it is not — worse than a 404,
  because nothing would indicate why playback stalls partway through.
* **A trailing entry is never dropped.** Its PUT may still be in flight.
* **A playlist with nothing backed at all is left alone.** At cold start the
  manifest can arrive a beat before the first segment; rewriting that to empty
  turns a transient into a hard player error.

**`EXT-X-PROGRAM-DATE-TIME` is not shifted.** It was once, and had to be: an
older edge publishes a single tag at the playlist head standing for the whole
window, so trimming the head moves the clock. Edges from #143 publish a tag per
segment, each an independent absolute time read off the media timeline — and a
tag that survives the trim already describes a segment that survived, so
advancing it misdates the entire remaining window by the dropped duration. The
relay serves both shapes and tells them apart by *position*, not by counting
tags: #143 omits the tag on a segment whose time the media timeline does not
give, so a per-segment playlist may carry fewer tags than segments. A tag past
the trimmed run is passed through untouched; a tag inside it goes with the
entry it described; and only where the first surviving entry brings no tag of
its own is the last one carried forward and advanced onto it. That exception is
what keeps a head-tag playlist's only clock, and it lands right because the run
it advances across is exactly the run being removed.

Getting this wrong is not confined to one stream's clock. Main and proxy are
separate streams here with separate eviction, so they routinely hold different
heads — and shifting each rendition's dates by its own dropped duration throws
the two apart by the difference. The player relates their timelines *only*
through these dates ("Relating the two renditions" below), so that difference
is a per-rendition offset landing the still on the wrong frame: the failure
edge#139 was fixed to stop, reintroduced downstream of the fix.

### The free-space floor

`retention` and `max_bytes_per_stream` both arrive from the manager, which
sizes them from the DVR window an operator asked for. It **cannot see the
relay's disk** — no node health payload reports free space — so there is no
number it could check against, and a 2h30m window on a small volume is a
policy it will happily push and this relay will happily honour, until the
volume fills.

It did: the demo rig filled its disk and took the manager's own Postgres down
with it, leaving the manager up and listening with no database behind it.

So the relay refuses, because it is the only party that knows. After the
per-stream policies have run, the sweep asks `statvfs` and, if free space is
under `origin_min_free_bytes` (default 5 GiB, `0` disables), evicts oldest
first **across every stream** until it is not. Node-wide, because that is the
shape of the failure: four streams each inside their own byte cap still fill
one volume.

* **Round-robin, not drain** — emptying the first stream alphabetically would
  take one feed's whole window to save the others.
* **Four segments kept per stream, always** — a relay that deleted everything
  to make room is not more useful than one that is short of space.
* **`f_bavail`, not `f_bfree`** — the reserved blocks are not the relay's to
  use, and counting them is how a "safe" floor still fills the disk.
* **An unaskable filesystem falls back to the byte and retention policies.** A
  guard that failed closed on a `statvfs` error would stop a working relay for
  no reason.

It warns on every sweep it is needed rather than once on the transition: this
is the operator being told their window does not fit the disk, and that stays
true until they change something.

Verified on the rig by setting the floor 20 GiB above actual free space: the
store went from 487 MB to 29 MB across two sweeps, keeping the newest
segments, and said so both times.

The floor itself is bounded: **`0`, or between 16 MiB and 1 TiB**. Both ends
catch a unit slip, and a slip either way leaves a guard that reads as
configured in the file while doing the wrong thing. Below 16 MiB — `5`, meant
as 5 GiB — the floor is under a single segment, so nothing it could refuse ever
happens and the guard is silently inert. Above 1 TiB — 5 GiB written with three
digits too many — no plausible origin volume can satisfy it, so every sweep
runs to the four-segment emergency keep on every stream and warns each pass,
collapsing the DVR window to nothing while looking configured.

A value outside those bounds is **fatal**. `RelayConfig::validate` rejects it
before anything starts, naming `distribution.origin_min_free_bytes` and the
value it got, and the relay does not boot — deliberately, rather than clamping:
a clamp would leave the file saying one thing and the relay doing another,
which is the same silence the bounds exist to end.

It is a config-file knob only. `configure_distribution` carries retention, byte
cap, minimum segments and idle grace, but not this one, because the disk it
guards is the thing the manager cannot see — which is the whole reason the
floor lives here rather than there.

### A restart keeps the window

The store used to delete its root on startup, so a relay restart cost the
whole DVR window — 2h30m of footage, and 2h30m of wall time to rebuild it, for
files that were on disk and readable throughout.

Startup now **adopts** what is there: the segment index from the files
present, the eviction queue in age order from their mtimes, and the byte
counters from their sizes. What bounds the directory is the retention and
byte-cap sweep that runs anyway — the wipe was a blunt substitute for it that
could only be applied at startup. Three things it has to get right:

* `stored_at` carries the file's real age. Stamped "now", a recovered window
  looks brand new and is held for a full retention period again.
* The queue is oldest-first. In directory order, eviction deletes the newest
  footage and keeps the oldest.
* A `.part` is discarded: it is a PUT interrupted by the very restart being
  recovered from, and truncated by definition.

A directory named `removing+{stream}` is a drop the relay stopped in the middle
of (see `drop_origin_streams` below). It is deleted, never adopted as a stream:
`+` is outside every stream id, so nothing else can carry the name.

Manifests and `init.mp4` are memory-only and still die with the process. The
edge re-publishes both — that is what `init_last_upload` exists for on that
side — so the gap is a segment or two, and the trim above keeps the playlist
honest across it.

Measured: relay restarted alone, adopted 906 segments (1191 MB) across two
streams, and the served window then probed 0 of 43 missing.

## Access tokens

Short-lived, stateless HMAC-SHA256 tokens (same pattern as `authorize_tunnel`
bind tokens, plus an expiry). The manager mints them with **this relay's own**
64-hex `token_secret`, which it generates for this relay and pushes to it alone
(`configure_distribution`); the relay validates statelessly (no DB). Edges,
players, the portal and cascades carry tokens and never hold a key, so a token
minted for one relay does not verify on another:

```
token  = "{exp}.{hex_hmac}"                        — one stream
token  = "{exp}.{stream1,stream2,…}.{hex_hmac}"   — several streams (portal logins mint one over
                                                     {stream} + {stream}-proxy); the sorted,
                                                     de-duplicated, comma-joined list rides in the
                                                     token and is what the HMAC covers. A one-name
                                                     list mints the two-part form byte for byte.
                                                     Names may contain ".", so the list is everything
                                                     between the first dot and the last.
hmac   = HMAC-SHA256(secret_bytes, "{scope}:{stream-or-list}:{exp}")
scope  ∈ { "viewer", "ingest" }   (only viewer tokens take the list form)
```

- `require_ingest_token` (default **true**) gates the write surfaces (WHIP + origin PUT).
- `require_viewer_token` (default false → public streams) gates WHEP.
- `require_origin_token` (default false) gates `GET /origin/{stream}/{file}` —
  the CMAF / LL-HLS tier — accepting **either** a `viewer` or an `ingest`
  credential for that stream. Two kinds of caller read the origin: a player or
  portal, which holds a viewer token, and the *edge*, which holds the ingest
  token it pushes with and reads back to cut clips. Admitting ingest grants
  nothing new — that token already authorises writing the same objects, so a
  holder that could not read them was an inconsistency rather than a boundary.
  Gating reads on the viewer token alone locked the edge out of its own stream
  and no clip was ever cut.
- **The clip routes are gated by none of these three, and are never open.**
  Every verb under `/origin/{stream}/clips` demands a credential whatever the
  flags say, and refuses outright when no `token_secret` is configured. The
  list, the request, the download and the delete take a viewer *or* an ingest
  token (a request within the feed's export allowance and the token's share of
  it, and a delete attributed to the token that made it — see "Clip export");
  the upload and the failure report take an ingest token only. That is
  deliberate rather than tidy: `POST` commissions decode-and-encode work on
  whichever edge fills the stream, and `DELETE` destroys an operator's exported
  footage, so neither may ride a read flag whose documented default is off
  "to preserve the CDN case" — nor `require_ingest_token`, whose "off" is a
  statement about segments and must not silently open a surface that stores
  operator-owned media under viewer-chosen names.
- Viewers pass the token as `?token=…` or `Authorization: Bearer`. The built-in
  player reads `?token=` off the `/watch/{stream}` URL and forwards it as a
  Bearer header; `/whep` accepts the query form directly too, as a convenience
  for CLI and link-share clients.

### The previous key, during the manager's grace

Until the manager moved to per-relay keys, every relay of an installation
verified with one shared key, so anyone who held it — or a token from it — could
reach any stream on any relay. A manager that moves its relays onto keys of
their own gives the tokens already handed out a **grace**: for each relay that
existed when it started, it pushes the relay's own key as `token_secret` and the
old shared key as `previous_token_secret`, with the unix second the grace ends
as `previous_token_until`:

```jsonc
{
  "type": "configure_distribution",
  "token_secret": "<this relay's own key, 64 hex>",
  "previous_token_secret": "<the old installation-wide key, 64 hex>",
  "previous_token_until": 1800000000
}
```

- **Every check tries the relay's own key first**, and the previous key only
  when that refuses the token and only while now is before
  `previous_token_until`. A relay that holds no previous key, and every token
  minted under its own key during the grace, costs one HMAC per check as
  before; there is no lock on the request path. A surface that takes either an
  ingest or a viewer token — a gated origin read, the clip routes — checks the
  Bearer as an ingest token first, and during the grace under both keys, so a
  viewer token there costs one HMAC more while a previous key is held. A token the previous key admits is treated
  exactly as it was — the `-proxy` widening of a viewer token, the multi-stream
  form, an ingest token exact — on every gated surface: WHIP, WHEP, the QUIC
  ingest, segment PUTs, origin reads, the clip routes, the marks list and the
  playback reports.
- **`previous_token_until`**: `0`, or any time already past, clears the
  previous key (that is how the manager ends the grace, and how it says a relay
  has none: an older relay ignores the field, a newer one clears). A value more
  than 31 days ahead is refused. A value that would set a key needs one, in the
  same push or already held; `previous_token_secret` with no
  `previous_token_until` beside it is refused rather than guessed at.
- **`previous_token_secret`** is 64 hex, or `"***REDACTED***"` meaning the key
  this relay holds (which is what `get_config` shows for it). Both keys are
  parsed with the rest of the push, so a refusal applies nothing, live or on
  disk.
- **Every use of the previous key is reported**, so the manager can name what
  stops working at the deadline: per stream and scope, a Warning
  `legacy_token_accepted` the first time each is seen, and on the health
  message, while a previous key is held and live:

  ```jsonc
  "distribution": {
    "legacy_tokens": {
      "until": 1800000000,
      "entries": [ { "stream": "match-feed", "scope": "ingest", "count": 1842, "last_unix": 1799990000 } ],
      "overflow": 0
    }
  }
  ```

  At most 256 entries are kept; past that a use is only counted in `overflow`,
  and one more event (`overflow: true`) says so, so whoever holds the old key
  cannot grow the registry or the event queue. The count belongs to the key: it
  is kept while the same key stays held, a moved deadline included, and starts
  afresh when the key is cleared or another is pushed.
- **On disk**: the pair is written to `config.json` only while
  `previous_token_until` is ahead, and a relay that starts after it has passed
  drops the key. An older relay binary ignores both fields, so a downgraded
  relay keeps its own key and loses the grace.
- **What the report cannot see**: a WHIP push or a cascade pull that stays
  connected through the whole grace presents its token once, when it connects.
  If that was before the relay held a previous key, it appears only in the
  manager's own scan, never here — and it is refused when it next reconnects
  after the deadline.
- The capability bit **`token-keyring`** says a relay understands these keys
  ([Capability bits](#capability-bits)). A relay without it acks the push and
  ignores them, so the manager keeps signing that relay's tokens with the old
  key until its deadline and then cuts it over. That is why the manager starts
  the move only once every distribution relay's last health carries the bit:
  until then every relay verifies with the old key alone, as before. A relay
  that never carries it holds the move until a super admin starts it without
  that relay, which is then the one cut over at the deadline. This is only for
  a relay that existed when the manager started the move, before the
  deadline: every other relay is signed for with its own key from the start.
- **Which keys it holds** rides health while it holds one, by id, never the
  key — `key_id` is the first 16 hex of SHA-256 over
  `"bilbycast:distribution-key-id:v1:" + key_hex`, the manager's own
  derivation, so the manager can see the relay verifies with the key it signs
  with and push again when it does not (a `config.json` restored from before
  the move, a write of it that failed, a push overtaken by another):

  ```jsonc
  "distribution": {
    "token_key": { "key_id": "35502dabf9d7d53a", "previous_key_id": "0f44205bdd1b60de", "previous_until": 1800000000 }
  }
  ```

  `previous_key_id` is null and `previous_until` 0 once no previous key is
  held, or its `until` has passed. A relay still holds a lapsed previous key
  — in memory until a push clears it or the relay restarts, and in
  `config.json` until a push rewrites the file — though by its own clock it
  verifies with it no longer. So the manager does not read the report as the
  key gone: past its deadline it sends the push that clears it until it has
  that push's acknowledgement.

Whoever controls a relay box holds that relay's key and can sign for every
stream on it; that is the trust boundary, and it is now one relay wide rather
than one installation wide.

### What `require_viewer_token` does *not* cover

**It gates WHEP only.** By default `GET /origin/{stream}/{file}` — the CMAF /
LL-HLS tier — performs no token check, deliberately: it is the CDN-facing half
of the surface and a CDN pulls it with no credential of the relay's. So with
that default, for any stream that also runs the LL-HLS tier, the viewer gate is
bypassable by fetching `/origin/{stream}/index.m3u8` directly. Do not read
"viewer token required" as "this stream is not readable without a credential".

Set **`require_origin_token`** to close it. It is off by default to preserve
the CDN case and is meant to be turned on per session, by the manager, for a
gated audience with no CDN in front. It accepts the same credential in either
form — `Authorization: Bearer` or `?token=` — because a segment fetch from
hls.js can set a header but the first manifest fetch on native HLS cannot. The
check runs before the store is consulted, so a rejected request cannot be used
to probe which streams or segments exist. Restricting the listener at the
network / reverse-proxy layer remains the option when no per-stream credential
is wanted at all.

#### One token covers a source and its renditions

A DVR viewer is watching one thing, but it is delivered as a *pair* —
`{stream}` for playback and `{stream}-proxy` for shuttle — at two encodings of
the same content. So a `viewer` token minted for a source also admits that
source's derived renditions, and the player takes a single `?token=`.

This is not incidental. Scoping a token to one exact name meant the main
rendition played while the first shuttle silently buffered nothing: the
proxy's fetches 403'd while `video.error` stayed `null`, so it read as a
broken transport rather than an auth failure.

The widening is **one-directional and closed**:

- A token for `show` admits `show` and `show-proxy`.
- A token for `show-proxy` admits **only** `show-proxy` — handing someone the
  low-resolution rendition does not hand them the full-resolution one.
- The suffix list (`RENDITION_SUFFIXES`, currently just `-proxy`) is a named,
  enumerable list, not open-ended prefix matching. `showx-proxy` and
  `other-proxy` are not reachable with a `show` token.
- **Ingest tokens are not widened at all.** Ingest is a write surface, and a
  token to publish a source must not also grant publishing its rendition,
  which is a different producer.
- Expiry is checked on both paths, so the fallback is not a way around it.

The consequence to be aware of: an unrelated stream *named* `show-proxy` is
readable with a `show` token. Rendition names are derived by convention, so
that is a naming choice rather than an accident — but it is why the suffix
list is closed and why the widening lives in `verify_viewer_token` alone
rather than being spread across callers.

### Risk of the URL-borne form

`?token=` is a bearer credential in a URL, and the signaling listener is plain
HTTP by design (see above) — fronted by a TLS-terminating proxy whose **default
access-log format records the full request line, query included** (nginx
`$request`, Apache `%r`, HAProxy, ALB, CloudFront). Viewer tokens are stateless
with **no revocation path**, and the manager's default TTL is **6 hours**. A
token lifted from a proxy log or from browser history is therefore replayable
against a live feed for up to that long. Mint short `ttl_secs` when handing out
query-form links, prefer the `Authorization: Bearer` form for programmatic
clients, and strip `token` from the query in your proxy's log format if you can.

## Browser DVR player (`/dvr/{stream}`)

A second player surface, distinct from `/watch`. Where `/watch` is WHEP —
sub-second but live-only, with no buffer, no seekable range and no
`playbackRate` — `/dvr` plays the LL-HLS origin and can therefore seek back
across the whole advertised window and step individual frames.

It expects **two renditions** of the same source, plus an optional thumbnail
track (the player no-ops without it):

| Rendition | Origin path | Encoding | Used for |
|---|---|---|---|
| main | `{stream}` | long-GOP | live, the 33 / 50 / 100 % speed presets, **frame jog**, and the still after a scrub |
| proxy | `{stream}-proxy` | low-res **all-intra** | shuttle, reverse, and the picture *while* a scrub thumb is held |
| thumbnails | `thumbs-*.jpg` + `thumbs.vtt` | sprite sheets | the preview under the thumb while dragging |

The main rendition plays at 1x and below, not above: the presets are 33 %, 50 %
and 100 %, and anything faster is a *seek* rate, which is what the shuttle is
for. That split has moved twice on measurement and is worth reading as measured
rather than as designed — see **Which rendition does what, and why** below.

Override either with `?main=` / `?proxy=`. Other query parameters: `?token=`
(one token covers both renditions — see above; required only when
`require_origin_token` is on), `?fps=` (frame-step size; defaults to 25) and
`?debug=1`, which opens the debug overlay — readyState, decoded and dropped
frame counts, buffered and seekable ranges, the main/proxy skew, the last hls.js
error and the thumbnail-index state. That is the panel that separates a decode
or compositing fault from a stream fault, and it is also reachable from
Settings, so an operator can be talked into it without editing the URL.

The player does not leave the credential in the URL. Under MSE it attaches it
with hls.js's `xhrSetup` as a Bearer header and scrubs the query parameter via
`history.replaceState` on load, so a viewer copying the address out of the bar
is not handing out their credential with it. Native HLS (iOS Safari) hands
the URL straight to the media stack and cannot set headers, so there the query
form is kept.

### Which rendition does what, and why

**Frame jog runs on main, not the proxy.** The original design assumed long-GOP
video could not be stepped exactly. Measured against burnt-in timecode, that is
wrong — what broke stepping was seeking to frame *boundaries*, where the browser
may present either side. Seek to the midpoint of the target frame, `(i+0.5)/fps`,
and stepping is exact at full resolution.

**A held scrub runs on the proxy.** Measured on the target Android tablet with
`?selftest=1`, 50 seeks over 2 s inside the buffer:

| element | presented | rate |
|---|---|---|
| main 1920p | 13/50, 16/50, 18/50 | 6.1–8.5 fps |
| proxy 360p | 39/50, 40/50, 41/50 | 18.4–19.3 fps |

A drag on the main rendition there presents about one frame in four. **The same
test on a desktop shows no difference whatsoever (23.5 vs 23.5 fps)** — so this
is a property of the device, and a workstation measurement will tell you the
opposite of the truth. Releasing hands the still back to main, because a stopped
scrub is someone examining the frame they landed on.

**Neither rendition helps outside the buffer.** 40 seeks over 2 s on spans
neither element had visited: 0–1 frames presented, for *both*, at LAN speed, at
25 Mbit/s and at 8 Mbit/s alike. The cost there is the segment fetch, not the
decode — 2.0 MB per 2 s main segment against 656 KB for the proxy. That is what
the thumbnail track is for.

**Why the proxy is all-intra.** Frame-exact seeking works in a plain `<video>`
only when every frame is a random-access point. Encode it with `gop_size: 1` on
the edge's CMAF output. **NVENC cannot do this** — it refuses `gop_size: 1`
outright — so use `x264` for the proxy on NVENC hosts rather than `h264_auto`
(bilbycast-edge#125).

**Reverse playback** is a `requestAnimationFrame` loop stepping `currentTime`,
because negative `playbackRate` is unimplemented in every browser. The seek
rate stays at roughly the frame rate regardless of shuttle speed — at 8x the
player presents every 8th frame — which is what keeps it affordable on a
tablet.

### The scrub bar

**The bar spans the playlist window, not `video.seekable`.** They are different
and the gap grows: measured against a live 300 s window, the playlist summed to
exactly 300 s of `EXTINF` while `main.seekable` read `0.0–504.0`. MSE keeps
extending its seekable range as segments are appended while the server-side
window slides. Calibrated on `seekable`, the bar offered positions before the
oldest segment and after the live edge — around 40 % of it was footage the
origin had evicted and 30 % footage that had not happened, both showing nothing.
The window comes from hls.js (`fragments[0].start` + `totalduration`), falling
back to `seekable` for native HLS, which exposes no playlist.

**Everything drawn on the bar is inset to the thumb's travel.** A range thumb's
*centre* moves between half a thumb from each end, not across the full width, so
a layer drawn edge to edge disagrees with the playhead by up to half a thumb —
worst at the ends, zero in the middle. The shading, the ruler and the marks are
all inset by `calc(var(--thumb) / 2)`, and anything measured in script goes
through `barGeom()` / `barPct()` for the same correction. Measured after the
fix: thumb centre to mark within 0.9 px, against 9 px before it.

**The lit part of the bar is `main.buffered`** — where a drag moves the real
picture with no fetch. It is capped by `backBufferLength`, so on a long window
it is a small fraction of the bar and *shrinks* as a proportion the longer a
session runs. Everything outside it is served by the thumbnail preview.

### How much of the window the bar shows (the zoom slider)

A whole-event window is hours long, so a 1000-step bar is seconds per step and a
cue point cannot be found by dragging at all. The **zoom slider** on the right
edge sets the span the bar covers, trading reach for granularity. It is
continuous rather than a row of presets: the top is the whole window (`ALL`),
and dragging down narrows the span smoothly to 15 s (`ZOOM_MIN_SECS`). The
scale is logarithmic and relative to the window (`zoomFromSlider`): just below
the top is the whole window, or an hour when the window is longer — the scale
tops out there — and every step down divides the span by the same factor, so
the narrow end, where a cue point is found, gets as much of the slider as the
wide end. The label above it reads the span at a glance — `ALL`, then whole
hours, minutes or seconds, rounded. Measured on the live feed: **30 s across
the bar is 0.028 s per step**, comfortably under a frame, against 0.33 s per
step on a 5-minute window and ~9 s on a 2h30m one.

**It opens at one minute** (`ZOOM_DEFAULT_SECS`): the operator is almost
always working the last minute of an event hours long, and the whole window is
one drag away at the top. A span wider than the window collapses to the
window, so a window still **under a minute opens whole** — the label reads
`ALL` and the thumb sits at the top — and the bar narrows to a minute once the
window grows past one.

**The thumb follows the growing window, and the span stays the one chosen.**
The span is a minute until the slider is first moved and whatever the viewer
chose after that. The scale is relative to the window, which grows for the
whole event, so one span sits further down the slider as the window grows — a
minute is 624 on a ten-minute window and 747 on an hour. Every render tick puts
the thumb and the label back on the span (`syncZoom`, through `sliderFromZoom`,
the inverse of the scale). It writes the thumb and never the span: the span is
the viewer's, and reading it back off a position whose meaning has moved is
exactly the drift this prevents. Setting the slider from script fires no
`input` event, so the page moving the thumb never counts as the viewer choosing
a span.

Until bilbycast-relay#22 the page stopped moving the thumb at the viewer's
first touch, so on a growing window the thumb stopped marking the span the bar
showed, and the next nudge applied the new scale to the old position: 60.2 s
set on a ten-minute window (623) became 119 s on one arrow key once the window
had grown to an hour, where 60.2 s sits at 746.

**The thumb is never moved while the viewer has hold of it** (`zoomPointer`,
`zoomKeyHeld`): from a press of the primary button on the slider (a touch or a
pen is one) until that pointer is let go or cancelled anywhere on the page — a
drag that ends off the track still ends, as on the scrub bar — and from a key
down on it until a keyup on it. A context menu opening, or focus leaving the
slider, lets go of either. Moving the thumb while it is held would move it
under the finger. The label is under no finger, so it keeps up throughout, and
the thumb is put back on the span at the first render tick after it is let go.

The press is kept by its `pointerId`, and the key apart from it, because the
window hears every pointer's release: a second finger lifted off MARK, or a key
let go on the slider mid-drag, is not the viewer letting go of the thumb. A
later press on the slider takes the hold over, so a pointer whose release never
came cannot keep it.

Only the primary button takes hold, because only it drags the thumb, and a
context menu lets go, because off Windows the menu opens on the press and takes
the release: no pointerup reaches the page, and a hold taken then lasted until
some later click, the thumb off the span as before #22. A macOS ctrl-click is a
primary press that opens a menu just the same, and a menu opened from the
keyboard can take the key's keyup. Focus leaving the slider lets go because a
key's keyup then goes wherever focus went. Every release errs towards letting
go early, which costs only a thumb put on the span a tick sooner.

Two properties that decide whether it feels right:

* **The view is pinned while the thumb is held.** A view that re-centres on the
  playhead mid-drag slides the bar under the finger and snaps the thumb back to
  the middle — the operator drags, the picture moves, and the thumb ends up
  where it started. It is pinned on pointerdown and released on pointerup, after
  which it follows the playhead again. Verified: dragging to steps 200/400/600/
  800 reads back exactly those, with the clock advancing 6.00 s per 200 steps.
* **`viewRange()` is what the bar covers; `range(main)` is what exists.**
  Everything about live — how far behind, the badge, whether to snap — reads the
  whole window. Measured against the view instead, zooming in would report the
  viewer as closer to live than they are, which is a number an operator acts on.

**Reaching past the visible span.** Held in the outer eighth of the bar, the
view scrolls that way — the thumb stays put and the window moves under it. Its
own frame loop drives this rather than the `input` event, because a thumb held
still at the edge fires no further events and an implementation driven by
movement scrolls one step and stalls. The pan is clamped to the window so the
far ends stay reachable.

**The ruler.** Marks along the bar sit at round clock times, which does two
jobs: their spacing says how far the bar is zoomed without reading the label,
and because each is pinned to an absolute moment they drift left on their own as
the view follows the playhead. That motion is the passage of time, not an
animation over it — and it stops when the transport stops, which is also true.

At least three labelled marks are guaranteed at every zoom; a ruler showing one
time is a caption. The label interval is the largest round step that still gives
three, and minor marks subdivide it by a factor that always divides cleanly, so
a minor never lands beside a labelled one. Measured: 5 labels at `ALL` on a
five-minute window, 4 at `2m`, 3 at `30s`.

It runs on its own frame loop — `render` is 5 Hz, fine for a readout and visibly
steppy for something in motion — and skips the DOM entirely when nothing has
moved.

**The view is clamped to a live edge that advances continuously**, not to the
playlist end. The playlist end only moves when a segment lands, so clamping to
it made the marks stand still and then leap: measured while following one label,
still for 77 of 79 frames and then a 6.649 % jump — the 2 s segment duration on
a 30 s span, exactly. The smoothed value advances at real time and is capped by
the real end, settling about one segment behind. After the fix: zero still
frames at every zoom.

Two consequences worth knowing:

* The last second or two of the window is not reachable by dragging at a narrow
  zoom. `LIVE` still goes to the edge, and the playhead sits further back than
  that anyway.
* It is used for the **view only**. "How far behind live" still reads the real
  playlist end, or the figure would lag by a segment.

At `ALL` on a window that is still *growing*, the span itself changes and the
marks compress slightly as well as drift; once the window is full and rolling
its left edge also steps by a segment, which is invisible on a whole-event
window (0.02 % of the bar) and noticeable on a very short one.

Zooming in near the playhead also tends to fill the bar with buffered media, so
at a narrow zoom the whole visible span is usually instant *and*
frame-exact. That is a consequence of the back buffer's size rather than a
designed property, and it does not hold for a viewer who has just joined.

### The layout

The picture is the page. Controls are overlaid on it, arranged so the four
things an operator reaches for without looking are in the four corners:

| | |
|---|---|
| top left | full screen, settings, mute — the quietest controls, smallest and dimmest |
| top right | **MARK**. Tap marks; **hold** opens the marks list |
| bottom left | **play** — green while running, grey with a white glyph when stopped |
| bottom right | **LIVE** |
| right edge | the zoom slider: opens at one minute across the bar; top is the whole window, drag down to zoom in |
| bottom | timeline, then speed / frame-step / shuttle |

**The picture stops above the transport** rather than running underneath it, so
nothing is ever read against moving video. Note this needs an explicit
`height: calc(100% - var(--hud))` and not a `bottom` inset: `<video>` is a
*replaced* element, so with `height: auto` the browser takes its intrinsic
height and silently ignores the inset.

**The zoom slider is a rotated horizontal range**, not `writing-mode:
vertical-*` — engines disagree about which end of a vertical range is the
minimum, and it put `ALL` at the bottom.

### Transport controls

**Play means forward at full speed**, from whatever the transport was doing —
a fast-forward, a reverse shuttle, a 33 % review or a pause. It used to carry
the previous rate forward, so pressing play during a 4x fast-forward gave 4x
*playback*: the operator asks for normal speed and gets something else, with no
obvious way back except finding the 100 % button.

**Full screen** (`FULL`, or `F`) puts the player over the whole display — on a
tablet the address bar and system bar take a serious bite out of a 1080p
picture. Where the browser cannot fullscreen an arbitrary element the button is
**removed** rather than left inert: iOS Safari fullscreens a `<video>` and
nothing else, which would take the transport with it.

### Marks

`MARK` (or `M`) records the moment on screen; `MARKS` slides out a drawer on
the right listing them, each with its time of day, an editable name, and a
delete. Clicking the time seeks there. Pressing `MARK` opens the drawer with
the new row's name field focused, because naming is the point and a modal
prompt is a poor thing to hand someone holding a tablet.

**A mark is stored against wall clock, never `currentTime`.** hls.js zeroes its
timeline at whichever fragment it loaded first, so a mark recorded against the
media clock points somewhere else after a reload and somewhere else again for a
second viewer. Wall clock is the only thing two sessions agree on, and the only
thing that survives the window rolling underneath it. A feed with no
`#EXT-X-PROGRAM-DATE-TIME` refuses to take marks rather than storing ones that
point nowhere.

**Reachability is re-decided continuously, not latched.** Marks outlive the DVR
window; one the window has rolled past is greyed and its control disabled. This
also has to be recomputed because the list is first drawn *before* hls.js has a
playlist — computed once at load, every mark rendered disabled on a fresh reload
until something else happened to redraw the list, which looked exactly like
marks not working.

**Getting back to a mark.** Three ways, all landing on it exactly and pausing
there: the time in the drawer, the `⏮`/`⏭` buttons (`[` and `]`) for the nearest
mark either side of the playhead, or pressing the flag on the bar itself.

Hovering a flag names it. That is hit-tested from the slider's own pointer
position rather than by giving the flags pointer events: they sit inside the
slider's hit box, so a 2 px element that swallowed a press would cost a drag
right where the operator is aiming — and a native `title` waits a second and
never appears on a touch screen, which is the target device.

Skipping uses a 250 ms margin, or "next" finds the mark already under the
playhead — which is where the previous press just put it — and the button reads
as dead. A skip with nowhere to go is disabled rather than inert.

**Colour.** Marks default to red; the swatch in each drawer row opens a palette
of six — red, amber, green, blue, purple, white. Deliberately a short list and a
**closed** one, for two reasons. It has to read at the two-pixel width a flag
actually gets on the bar, so the colours are bright and separated in brightness
as well as hue (red and green are the pair most likely to be confused). And the
colour is written into an inline `style` while marks come out of
`localStorage`, which anything on the device can write — so a stored value is
accepted only if it is one of the six, and anything else silently becomes red.
The flag carries it via a `--c` custom property, because the pennant is a
pseudo-element and cannot take an inline style.

**Marks are shared by everyone watching the feed.** The relay keeps one list per
stream at `/origin/{stream}/marks` and every player polls it every 3 s (not
while the tab is hidden, and at once when it comes back). An unchanged list
costs a `304`, so six viewers is a handful of header exchanges a second and the
relay holds no per-viewer state. On disk it is one JSON file,
`{stream}/marks/marks.json`, replaced by temp-then-rename with the data synced
before the rename and the directory after, so a power cut leaves the old list
or the new one, never an empty file. It lives as long as the clips do: through
a relay restart and a feed drop (`retire_stream` keeps `marks/`), gone when the
manager drops the stream, with the clips' seven-day backstop under a manager
that never comes back. At most 500 marks a stream, names up to 120 characters
of plain text (no tabs or line breaks).

A list is written only into a stream directory that already exists: ingest
makes it, the manager's drop removes it. A viewer token outlives the session,
so a mark posted after the drop is refused with `404` rather than bringing the
directory back for the backstop alone to find; the player keeps such a mark
pending and posts it once the directory exists, which also covers a mark made
in the seconds before the first segment lands. A clip request after the drop is
refused too (see "Clip export"), so it cannot make the directory for such a
mark to land in, and the drop waits for a marks write or a clip admission
already under way, so neither can recreate `marks/` or `clips/` behind it. It
holds the marks lock and the clip-admission lock only while it renames the
stream's directory aside; the delete comes after, so a session delete taking a
multi-gigabyte window with it holds up no other session's marks or exports.
Reading a stream with no directory is an empty list. Writes queue on one
store-wide lock, waited for as tasks rather than on the blocking pool's
threads: each write syncs the file and its directory while holding it, and
threads parked behind it would starve every other file operation on the relay,
segment ingest included. A `marks.json` that will not parse (a hand edit, a
disk fault) is set aside as `marks.json.unreadable-<time>` by the first request
of any kind — a read included — and the list starts again empty. A read or
write that fails is `503` with `Retry-After`; `500` is kept for a relay with no
token secret.

The player draws its own changes at once and sends them behind the drawing. A
new mark is *pending* under a `tmp-` id until the relay names it, and a failed
POST is retried from the next poll — safe, because the relay treats a repeated
instant as the same mark. What the operator changes while a mark is pending is
noted on it and sent as an edit once it has a name, whether that comes from the
POST's reply or, when the reply is lost, from the next list showing the relay
holding the instant; only the changed fields are sent, because the relay's
copy may be another viewer's mark at the same millisecond. A pending mark
deleted before its POST settled is deleted on the relay too if the POST turns
out to have landed. A rename waits 600 ms after the last keystroke (or until
the field is left), and until the relay acknowledges it the new name is laid
over every list that arrives, so a poll landing mid-word cannot put the old
name back. A list that arrives while a name field has the cursor, or a colour
palette is open, moves the flags at once but leaves the rows alone until the
field is left or the palette closed; a row drawn from the older list checks
that its mark still exists before going to it or looping around it. A palette
closes on a press outside the list (asked of the press, not of focus, which
Safari and iOS never give a button), on a tap on another row, when the drawer
closes, and when another palette opens. A tap on another row closes it only
once the tap's click has been aimed: the palette is a line of its own row, so
closing it on the press lifted every row below it first, and in Chrome a tap on
one mark's × deleted the mark below it. Only a press outside the drawer draws
the held-back list at once — anywhere in the drawer, a redraw could still move
what the finger is on (an emptied list lifts the export controls) — and the
rest leave it to the next poll. A palette that has held a list back for 30 s
(counted from when it opened, if the list was already waiting for a name field
or another palette) is taken as left open and closed. Every reply
carries the whole list and its revision, and a list older than the one drawn —
a poll answered after a later delete's reply — is ignored. So is a list with
no file behind it (`"marks-none"`) once a real one has been drawn: it is either
older than that list, or the list really gone, and either way the next write
starts a new one.

Anyone who may watch may edit or delete any mark: the gate is the stream's
viewer token, as for requesting a clip, and the relay's tokens name a stream,
not a person, so a mark carries no author. The ingest token is **not**
accepted — the edge has no business here. Without a `token_secret` the routes
answer 500 rather than open.

A relay that predates the list (`400` to the first poll: its object route
catches `marks` and wants a `.` in the name), one with no token secret
(`500`), a page with no token (`401`), or a `404`/`405` leaves the player on
`localStorage`, per feed, on this device, as it always was — and the player
asks again about once a minute, so a relay upgraded or given its secret
mid-session is joined without a reload. Anything else, a `503` included, is
tried again on the next poll. A player that has already joined a list does not
go back: after a rollback to a relay without the list, marks it makes are kept
in the page only, and are lost when it is closed. When a player first finds a
shared list it carries the device's marks from the last day into it, making
each name one the relay accepts (a tab becomes a space, a long name is cut to
120 characters) and dropping a name the relay still refuses rather than the
mark; the device's list is kept aside under `….migrated`, and a later carry
never replaces that first copy but is kept beside it as `….migrated.<time>`.
A carry that happens mid-session keeps what the operator was doing: marks
ticked for export stay ticked, the mark just made is still the one holding
`MARK` offers to name, and a loop around a carried mark goes on.
Note the viewing token deliberately uses `sessionStorage`: a credential has no
business outliving its tab, and a test asserts the two do not get confused.

### Loop around a mark

Replays the moment around a mark over and over — from *n* seconds before it to
*m* seconds after — at a speed of its own: 25, 33, 50 or 100 %. Start it from
the loop button in a mark's row, from the loop button on the transport (which
takes the reachable mark nearest the playhead), or with `O`. While it runs a
strip above the transport names the mark and carries the speed buttons and a
stop; the looped span is shaded on the bar. The seconds either side (default 3
and 3, up to 60 each) and the speed (default 50 %) are settings, held by the
page and kept on the device where the browser allows it — with site data
blocked they still apply until the page is closed — and changing the speed
mid-loop does not leave it. They are the viewer's, not the feed's: two
operators looping the same mark are each looking at something different.

It is ordinary playback on the main element with a fence at each end:
`playbackRate` for the speed — every speed offered is real time or slower, so
this is decode at or below real time and never the seek path the shuttle needs
— and a seek back to the in point when the playhead reaches the out point. The
fence is checked every animation frame and on `timeupdate`, because a hidden
tab gets no animation frames but goes on playing. The bounds are re-derived at
every check from the mark's wall clock and the mark list, so the window rolling
past the in point, the live edge reaching the out point (the out point stays
0.5 s short of the newest media and follows it forward), or the mark being
deleted — on this device, by another viewer, or refused by the relay — all
take effect on the next check; a mark that can no longer be reached, or is
gone, ends the loop and holds the picture.

Any other transport control ends the loop and then does its own job — play,
pause, a rate button, a shuttle, a frame step, live, a scrub, going to a mark —
at normal speed: a loop started from a shuttle does not hand the shuttle back.
The loop's own stop (its button, the strip's `×`, or `O` again) ends it and
holds the picture where it is, and so does access ending (expired, withdrawn,
or taken over by another sign-in), after which no loop can be started. The
player self-test stops a loop before it drives the transport. The 33/50/100 buttons stay unlit while it runs:
they are ordinary playback, and pressing one leaves the loop at that rate.

### Clip export

`EXPORT` at the foot of the marks drawer turns the list into a selection: a
checkbox appears beside every reachable mark, and `EXPORT n` sends them. The
clips are cut asynchronously and appear on the viewer's portal sign-in page —
not here — because a clip takes seconds to produce and a browser tab is the
wrong place to wait for one.

**How much either side is a setting, not a per-clip prompt.** Settings carries
`seconds before` / `seconds after`, defaulting to 3 and 5, stored per device
in `localStorage`. An operator marking goals wants the same handles every time,
and asking twice per clip during a match is the wrong shape.

**The pair is capped at 60 seconds total.** Checked on the sum rather than each
end — two 40-second halves are an 80-second clip however they are split — and
enforced again at the origin, which answers `400` with a sentence naming the
limit. The player shows that sentence verbatim rather than a status code,
because the caps (too many clips held, too much disk used) are things an
operator can act on. Typing into one field clamps against *what is left*, so
the field just touched keeps its value and the other gives way.

**Names are `<Marker TC> - <Marker name>`.** The readout's colons cannot go in a
filename on Windows and are awkward everywhere else, so they become dashes here
rather than in the browser — every viewer then gets the same name for the same
clip instead of one that varies by platform. Two different marks that produce
the same name are two clips: the second becomes `… (2)`. Re-requesting the
*same* mark is idempotent and does not.

**A request is a job, not a file.** `POST /origin/{stream}/clips` answers `202`
and records each clip as pending; the edge polls the list, cuts, and `PUT`s the
result. A request for a stream the relay holds no directory for — a session the
manager has deleted, under a viewer token that outlived it — is `410` with a
sentence the player shows, and makes no directory: `clips/` is only ever
created inside a stream ingest has made. (Not `404`, which the player reads as
a relay without clip export.) A clip it cannot produce is reported `failed`
with a reason, so it stops reading as "still being cut" — the portal shows the
reason. See the edge's
[replay.md](../../bilbycast-edge/docs/replay.md#clip-export) for how the cut is
made and what it will not do.

**Clips are exempt from the retention sweep.** They live in a `clips/`
subdirectory of the stream's origin store and are removed with the session, not
with the window that produced them — a clip cut from a moment that has since
rolled out of the DVR window is exactly the clip worth keeping. An ingest gap
does not count as the session ending: a stream idle past `retention +
idle_grace` is *retired* (media gone, clips kept), not removed, because an edge
restart or a satellite drop is exactly when an operator most wants the clip
they cut before it.

Bounded instead by a count and a byte ceiling per stream, and offered a Delete
on the portal so the space can be reclaimed without ending the session. The
byte ceiling charges clips that have been asked for but not yet cut at an
estimate for their requested length — otherwise a batch in flight is invisible
to the check that decides whether the next batch may be admitted — and is
enforced again on upload, where the real size is known. An upload is measured
against what the feed's *other* clips hold or have reserved: it takes the place
of whatever its own clip was counted at (the estimate, or the file an earlier
attempt landed), so a clip inside its own reservation is never refused `507`.
An upload, and any retry of it, charges nothing to the export allowance below —
the clip was charged when it was asked for.

**An export allowance bounds what a feed commissions, not only what it
holds.** The count and the byte ceiling read what is on disk, and a delete
hands both back, so on their own they let anyone holding a viewer token export,
delete and export again for ever — each export a decode and an all-intra
encode on the edge, through the one cut permit it shares with the operator's
own Replay exports (bilbycast-relay#14). So each feed has an allowance of
**20 minutes of clips that refills at 20 minutes an hour**, shared by everyone
watching it, and one token may spend **17 minutes of it at once, refilling at
10 minutes an hour** — so a single token, a viewing link copied out of an
address bar or a script holding one, can never take more than half of a feed's
refill from everyone else. The rules:

- A clip is charged its length, but never less than 5 seconds: every cut has a
  fixed cost on the edge (the decode starts at the IDR before the mark, an
  encoder is opened, the result is uploaded) that the length does not show.
- Only clips the request files are charged. A re-sent mark already on file
  costs nothing, and a refused request — for any reason — files nothing and is
  charged nothing. A request whose every candidate name for one mark is taken
  is refused whole; the marks ahead of it are no longer filed.
- **A delete refunds nothing.** The edge has usually started the cut by the
  time anyone can delete it, and a refund would reopen the loop.
- The refill is rolling, not an hourly window: a spent allowance admits again a
  clip-second at a time as it refills, so the hour after a full allowance can
  admit up to twice it. Over any longer stretch the rate is the refill.
- Past either, the request is `429` with a `Retry-After` (whole seconds, rounded
  up) and a sentence the player shows as written, saying whether the feed or the
  viewer's own link is spent and how long to wait. Any request the count and the
  byte ceiling admit fits a whole allowance of either kind — a compile-time
  check — so a feed's first export is never refused, and the wait is always one
  that works, unless somebody else spends the feed's allowance meanwhile.
- The first refusal of each episode — until that allowance is whole again —
  raises a Warning `clip_export_rate_limited` event, so a headless relay tells
  its operator somebody is hammering exports. It names the feed and the refused
  request's token (`token_fingerprint`). When a token's own share refused, that
  is the token that spent it. When the feed's allowance refused, the refused
  request is usually somebody else's — the viewer an export/delete loop locked
  out — so the event also names `top_spender_fingerprint`, the heaviest single
  token still outstanding on the feed, and beside it
  `top_spender_outstanding_secs`, how many clip-seconds of its own share (1,020)
  it still has spent, rounded up. Read the two together, against
  `allowance_secs`. The heaviest token is not always who spent the feed: a feed
  spent by many tokens — a fresh one minted per export — names whichever token
  holds the most, however light, so a viewer who exported one minute of clips is
  named over a hundred ten-second mints, at 60. Only a number that is a real
  part of the feed's 1,200 points at a culprit. Both are `null` when a token's
  own share refused, and when no token on the feed has any of its share
  outstanding — mints alone, each whole again.
  A token's share refills at half the feed's rate, so a heavy spend long past
  reads higher here than it still weighs on the feed.
- In memory only: a relay restart hands every allowance back whole, and so does
  the manager dropping the stream, so a new session given the same feed name
  starts whole. Retiring a stream after an ingest gap does not.

**What that bounds, at worst.** A feed commissions at most 1,200 clip-seconds
an hour once its first allowance is spent, and at most 240 new cuts an hour.
The work behind them can be up to three times that: the edge retries a cut
whose upload fails for a reason it does not treat as permanent (a `507` from
the byte ceiling on upload among them) up to three attempts, each a full
encode — so up to 3,600 seconds of footage encoded an hour per feed. The bound
is per feed, not per edge: an edge cutting N feeds can be asked for N times
that. The per-token share bounds one minted token, not a person: whoever can
mint — a viewing link's key, a portal login — gets a fresh share with every
mint, but never a fresh feed allowance.

**Who may delete.** Any viewer token for a feed may delete any of its clips —
by design, since clips belong to the session, and kept so (bilbycast-relay#14
records the choice). Every delete is **attributed** instead: an Info
`clip_deleted` event naming the stream, the clip, the kind of token (`viewer` or
`ingest`) and the token's fingerprint — the first 12 hex digits of the SHA-256
of its 32 signature bytes, the hex after the token's last `.`
(`printf %s <hex> | xxd -r -p | sha256sum | cut -c1-12`). The same fingerprint
is on the `clip_export_rate_limited` event (as `token_fingerprint` or
`top_spender_fingerprint`) and the relay's `clip export requested` log line,
so an export and a delete by one token can be put together. It names a token,
not a person: the manager records no mint, and the portal mints a fresh token
for each delete it makes on a viewer's behalf.

**What the relay reclaims on its own.** Clip retention is the manager's: it
holds the expiry and sends `drop_origin_streams` when it lapses. The relay's
sweep additionally clears what only it can see — an abandoned `.part`, media
with no record beside it, an emptied stream directory — and holds a seven-day
backstop, an order of magnitude above any expiry the manager sets, so a manager
that never comes back does not leave clips for ever.


### A relay restart keeps the window

A session's window is a per-stream storage policy the manager pushes, and
per-stream policies are deliberately not written to the relay's config: a
session that ended while the relay was down must not come back holding disk.
The node default is short (60 s). So a relay that restarts adopts the
segments and thumbnail sheets already on disk and **holds every stream that
adopted something from the node default until the manager has named its
per-stream policies** (an empty list counts), or until ten minutes have passed
(`origin::ADOPT_HOLD`). Before this (fixed 2026-10-10) the first segment PUT
after a restart evicted the whole adopted window against the 60 s default,
some forty seconds before the manager's push said to keep it: every restart
cost every viewer their rewind, and left the edge's thumbnail index naming
sheets the relay no longer had.

What the hold does to a stream it covers:

* **No trimming by age.**
* **The byte cap is the default plus what the stream adopted.** A session's
  own cap arrives in the same per-stream policy as its retention, and a long
  window is bigger than the default cap (8 GiB holds about 2 h 20 min of an
  8 Mbit/s main rendition, against a 4 h default session) — which is why the
  manager sizes each session's cap itself. Judged against the default cap, the
  adopted window lost its oldest part on the first PUT just as it had to the
  age test, and the main rendition then held less window than its all-intra
  proxy. Within a run, growth after the restart is still held to the default
  cap on top of what was adopted.
* **The widening stops at 128 GiB** (`origin::MAX_ADOPT_WIDENING`), across
  restarts as well as within one. Each start adopts what the last one left,
  including what it grew while it was itself held, so a relay restarting
  faster than the hold lapses — a crash loop under `Restart=always` — widened
  each start's cap by everything the one before had kept, and a stream grew
  by its whole ingest every cycle with no byte bound at all. 128 GiB is above
  the largest window the manager sizes a session's cap for (twelve hours and
  a minute at its assumed 25 Mbit/s, 126 GiB), so it costs no session its
  window, and a stream held across any number of restarts is trimmed to the
  default cap plus that. **That bounds a stream, not the disk.** While the
  loop lasts with nothing ending each start's hold — a relay with no DVR
  work, or one cut off from its manager — every live stream still grows by
  its ingest each cycle, up to 136 GiB at the default 8 GiB cap. On an origin
  volume that cannot hold the live streams times that above the free-space
  floor, the floor binds first, not the ceiling: each sweep then gives back
  what the streams grew by evicting round-robin across all of them, oldest
  first — a DVR window on the same volume included — until the loop stops
  and the last start's hold lapses.
* **The free-space floor applies throughout**, so a relay that restarts with
  a full disk still makes room.

A stream that began after the restart adopted nothing and is not held. A push
the manager made while the store was still walking the adopted files is
applied from the retained value and ends the hold the same way as one that
arrives later.

**An adopted stream is idle since its newest segment, not since the restart.**
Until its first PUT, its `idle_secs` on `distribution.origin_streams[]` counts
from when its newest segment on disk was written, and the sweep judges its idle
grace on the same clock. Up to v0.21.0 both counted from the restart, so every
adopted window looked recent: the manager, which will not make a drop it owes
under a name while the relay reports taking segments under it since the drop
was owed, refused a new session or stream under the name of a departed session
whose window was still on disk (`409 relay_drop_pending`) until the relay
retired that window, and the sweep gave each adopted window its retention and
idle grace afresh at every restart. The manager's claim check reads the same
field: it takes a stream idle for under two minutes for live, and refuses a
name live on the relay that nobody holds to every group but the relay's owner
(`409 stream_unclaimed_live`), so up to v0.21.0 every adopted window counted as
live for two minutes after each restart. Now an adopted window counts only if
its newest segment is under two minutes old, and a producer still pushing
reads as not live from the restart until its first PUT if the relay was down
for longer than that. The hold still decides when anything
adopted can go. A window already silent past its retention and grace is held
like every other until the manager names its per-stream policies or the ten
minutes pass — no trimming by age, so the stream keeps its segments and is not
retired — and the first sweep after that (within 30 s) retires it. That is the
right end for it. The hold exists so that nothing is judged against the node
default before the manager has named the window each session keeps; once it
has, a stream silent for longer than its retention and grace holds nothing
inside that window — every segment is older than the retention, and goes by age
at the first eviction after the hold whichever clock idle is read on — so what
the earlier retirement takes is only what retirement always takes: the segment
floor, which protects a live player and has none to protect here, and a
manifest advertising nothing. A restart says nothing about whether a silent
producer is coming back. A producer still pushing is unaffected: its first PUT
after the restart, a manifest or a segment, sets the clock to now.

That age is read off the host's wall clock: the newest segment's modification
time against the time of adoption, the same reading that already gives every
adopted segment its age for retention. A step of that clock between the write
and the restart moves the idle time by the step until the stream's first PUT.
A clock that was slow when the segment was written and has been stepped
forward since (a host with no real-time clock, corrected by NTP) makes the
stream read as idle for longer than it has been. A stream that took segments
after the manager wrote a drop it owes under the name can then read as older
than the debt, and once it also reads as more than two minutes idle the manager
makes the drop over it rather than hold the name back. A modification time in
the future reads as written at the restart, which errs towards holding.

The manager names per-stream policies within a minute of the relay
reconnecting **only to a relay with DVR work** — a session whose window it is
sending or withdrawing there. On any other relay the hold runs its full ten
minutes after every restart, and a live stream that resumed keeps ten minutes
of segments instead of its retention for that long. A hold that runs out while
some adopted window is wider than the node default — more bytes than its cap,
or a longer span of time than its retention, which is what a DVR window is —
is logged at `warn` with those streams named ("the manager named no
per-stream storage policy within the hold"): that is the moment they are
trimmed to the default, and the line to look for when viewers lost their
rewind across a restart with the manager unreachable. One that runs out on
windows the default keeps anyway, as on a restart of a relay with no DVR
work, is logged at `info` ("the restart hold ran out"), so the warning keeps
its meaning. A restart inside the previous run's own hold is the exception:
that run trimmed nothing by age, so its live streams adopted a wider span
than the default retention and are named at `warn` too — an upgrade followed
by another restart within ten minutes, say, or the lapse after a crash loop
ends.

The player defends itself against that last condition regardless: three
thumbnail sheets in a row that the relay does not have pause the background
prefetch for a minute, doubling to ten, and one sheet that arrives resets it.

### Playback reports

The DVR page reports its own playback to `POST /origin/{stream}/metrics`
every twenty seconds (the reply's `next_report_secs` sets the cadence; the
page will not go faster than ten), and once about two seconds after the
picture first starts, so a page that has just loaded, or reloaded, shows up
without waiting out the interval: buffer ahead, distance behind live,
stalls, rebuffer pauses and reconnects over its lifetime, the last five
minutes and the last minute, the bandwidth estimate, dropped frames, the last
segment's timing, the live delay it prefers and the hold-back the link has
pushed it to, whether it is catching up, whether it dropped itself to Low, and
its last eight trouble events. Every field is clamped on arrival; the relay
does not try to verify the numbers.

- **One id per tab.** The page keeps its `client` id in `sessionStorage`
  under `bilbycast.dvr.client.<stream>`, and mints a new one only when none is
  stored (or the stored one breaks the relay's id rule) or when the page
  arrives with a token in its address — a link opened afresh, or a new portal
  claim. The id is forgotten with the token, so what comes back by the
  portal's link reports under a new one. A reload — the downgrade to Low, a
  return to Full, a quality change — reports under the same id, so its report
  replaces the last one instead of leaving it behind under an id nobody holds.
  With site data blocked nothing is kept, and each load mints its own.
- **Only while somebody is watching.** A hidden tab sends nothing, nor does
  one whose access has ended. A portal tab also stops for good once its beat
  has ended: when another device signs in with the login and the portal
  answers `held: false`, or when its main picture has stopped for good. The
  count has let go of that tab, and a report from it would be joined to
  nobody: an anonymous viewer on the operator's screen who is not there. A
  tab on a viewing link never beats, so only the first two apply to it.
- **A stream the origin is serving.** A report for anything else is `404`, as
  marks answer for a stream with no directory: a viewer token outlives its
  session by hours, and a tab left open on a dropped session must not hold a
  report slot.
- **A few clients per token.** Any id is accepted from a token holder, and
  behind the TLS terminator every peer is loopback, so the credential is the
  only thing that tells one viewer's reports from another's: at most eight
  clients per viewer token per stream, counted on a SHA-256 of the token's
  signature, never the token. The signature, because one token verifies under
  any number of spellings (zeros or a `+` before its expiry, its hex in
  capitals) and each spelling counted on its text had eight clients of its
  own. A ninth is `429`; nothing already held is evicted for it. Eight covers
  one device and its renewals, or a tokened address opened on a laptop and a
  tablet, and stops one token — a `…?token=` address passed around, or a
  script holding one — from filling a stream's table.
  It bounds one token, not a viewing link. A portal claim, an operator's
  Watch and every visit to a manager viewing link (`/watch/{stream}?k=`) each
  mint a token of their own, so everyone a viewing link is handed to reports
  — bar a burst. A token signs only the streams it admits and its expiry, to
  the second, and the manager sets that expiry as the mint time plus a
  lifetime fixed per route. So mints for the same streams by the same route
  (visits to one viewing link, say) that land in the same second are the same
  token and share its eight: twelve tabs that open one link in the same
  second report as eight, and play all the same.
  Nor does it stop somebody who can mint: a link's key or a portal login is a
  new token every second, and enough of them fill a stream's table. That costs
  the roll its reports, never anyone their picture (the page ignores a refused
  report), and the fair cut below keeps it to that stream.
- **Shared fairly on health.** The freshest report per client is kept for 90 s
  (at most 500 clients per stream, 64 streams). At most 200 ride each health
  message as `distribution.viewer_metrics`, the cap split across streams by
  water-filling: an equal share each, and what a quieter stream leaves goes to
  the busier ones, so one feed's audience, or one link's holder, cannot push
  another feed's reports out. Within a stream the freshest are listed first.
  Beside the list, `distribution.viewer_metrics_streams` carries one
  `{stream, reporting, listed}` per stream with a live report, so the manager
  can say "showing 200 of 340" rather than reading the cut as viewers who
  are not reporting. 200 reports is under 400 KB with every field at its
  limit, about 180 KB as tablets send them.
- **No viewer address.** Behind the terminator it would be loopback for
  everyone.

A manager that predates the viewer roll keeps a relay's whole health and sends
it to every open dashboard about twice a second, so on a relay with many
reporting viewers upgrade the manager first; a current manager takes the list
out of health as it arrives and keeps it for the DVR Sessions page alone.

### Live delay, falling back and catching up

**Settings → Live delay** is how many seconds behind the live edge **Live**
puts the playhead (default 8, range 6–60, remembered per device under
`bilbycast.dvr.livedelay`). At the live edge the buffer ahead can never be
deeper than the distance behind live, so this number *is* the forward buffer:
further back is steadier on a poor connection, closer is nearer the moment.

From that starting point the player moves by itself:

- **Back** when the link struggles. Every rebuffer pause, and the second stall
  inside a minute, moves the live point one segment further back — up to twelve
  seconds past the preference — and it earns a second back for every
  trouble-free two minutes.
- **Forward** when the link is healthy. A pause leaves the playhead later by
  its own length; with thirty seconds trouble-free and at least six seconds
  buffered, the player runs at 1.05× until it is back at the live point, then
  returns to 1×. The rate buttons never show it and any transport control ends
  it, Play and 100% included; after those two it starts again at the next
  one-second check if the playhead is still behind and the link still quiet.
  Delay the viewer made themselves — a pause, a passage at 50% — is left
  alone until they press Live. The wait after a seek is not counted as a
  pause at all.
- **Down to Low** when the link cannot carry Full. Three stalls in a minute,
  or three rebuffer pauses in a minute while segments are arriving slower than
  they play (the middle of the last three fetches taking more than 0.8 of the
  segment's length, or one still in flight after one and a half times it, its
  bytes still arriving — gaining within the last two seconds, so a request a
  dead spot has stalled part-way does not count; a request that failed is
  over, and the wait for its retry is not timed as a slow fetch). Before
  anything has played, a segment that runs out of time after any of its bytes
  arrived counts as a stall, one stalled part-way included: with nothing
  played there is no other sign of a link too slow for Full, and a slow,
  lossy link can be between bursts when hls.js gives up on the request, so
  leaving those out would keep the page black on Full. The cost is that three
  part-way stalls in a minute before first play drop the page to Low over a
  dead spot, where the offer back to Full (below) is the way back. An error
  status, a request that never had a byte and a playlist failure do not
  count, because they are the relay or the route not being there, and Low
  would not arrive either. Nothing is decided while the page is reconnecting
  or the browser reports itself offline: an outage makes every one of those
  signs read as a link too slow for Full. After a
  reconnect the decision waits for the link to carry something — a playlist,
  a segment or a segment's bytes — rather than for a segment to land, which a
  link back but too slow for Full never does, and counts only the stalls and
  pauses since the page last tried the link again. The page says so, reloads
  on Low and says so again. The reload goes out once, after the notice has
  been up for a second and a half and the link has carried a playlist or a
  segment since the decision, and never while the browser is offline, so a
  link that fails in that moment holds the reload back until it returns
  instead of taking it into the browser's error page. Full stops loading as
  it goes, so the page leaving does not compete with the one arriving. Pauses
  on a link that is fetching faster than real time move the live point back
  instead and leave the picture on Full. Never upgraded automatically;
  nothing is lower than Low.
- **Back to Full** by the viewer, with a prompt. An automatic drop is
  remembered for as long as it stands (`bilbycast.dvr.autolow.<stream>`):
  Settings says the player chose Low, and the **LOW** badge on the picture is
  a control — a tap opens Settings at the choice. When Low has arrived with
  room to spare (nine in ten of the last twenty segments fetched in under a
  fifth of their length) and there has been no trouble for two minutes, the
  badge reads **LOW · FULL OK** and a tap returns to Full. The return is
  offered, never taken. A return that fails doubles the quiet time before the
  next offer (two minutes, four, eight … thirty).
- **Pressing Live** (or `End`) drops whatever the link had pushed the live point
  to and returns to the preference at once.

The debug panel (`?debug=1`) shows the preference, the current hold-back, the
distance behind live, whether it is catching up, and a **trouble** list — the
last twenty stalls, pauses, reconnects and downgrades with the buffer each
happened at — which, unlike the transport log beneath it, does not scroll away.
The newest eight ride the playback report to the manager.

### Picture modes

Three points on the curve, chosen in Settings. They are genuinely different
things rather than three sizes of the same one:

| mode | moving | stopped | continuous rate |
|---|---|---|---|
| **Full** (default) | 1080p | 1080p | ~9.3 Mbit/s |
| **Balanced** | 640x360 | **1080p** | ~3.1 Mbit/s + ~2 MB a still |
| **Low** | 640x360 | 640x360 | ~3.1 Mbit/s |

Measured on the live feed over 30 s: 34.9 MB against 11.5 MB, a **3x** saving,
with the second video element left with no source at all in the reduced modes —
so it is one decoder instead of two, which is the other thing a struggling
device has none of to spare. Shuttle and scrub work in all three, because the
low-resolution rendition is all-intra.

**Balanced is the interesting one.** Resolution matters most when someone has
stopped to look at something, and that is exactly when a fetch is affordable:
one segment when you stop instead of a megabyte a second forever. A rebuffer
pause is not that moment: the link has nothing to spare then, so a hold
waiting on the buffer fetches no still, and one already up gives way to the
Buffering notice as the hold starts.

**Full stays the default.** A quieter default would silently soften the picture
for viewers who never asked; the ladder exists for links that need it.

**Three is not ten.** The proxy is all-intra by design — every frame a keyframe
— which is deliberately inefficient. A purpose-made low-bitrate long-GOP
rendition of the same 640x360 picture would be nearer 600-800 kbit/s. This is
the tool that already exists, not the right one, and if poor links become a real
requirement the answer is a third rendition.

**The still never blanks the picture.** On the links Balanced is for, that fetch
takes seconds, so the low-resolution frame stays up and is replaced only once
the full one has decoded *and* landed within half a second of the position asked
for. It also settles for 220 ms first, or frame-stepping would fetch a 2 MB
segment per step.

**A reduced picture says so** — a badge beside LIVE reading `LOW` while moving
and `HD` once the full-resolution still is up, and `data-quality` on the body
for support. A softened picture with nothing to explain it becomes a support
call, and "degraded but invisible" is a failure this player has produced more
than once.

**The transport drives whichever element is on screen.** In Low and Balanced
the `main` element already carries the all-intra rendition and no second one is
attached, so the shuttle steps `main`; in Full it steps the proxy. Written to
step the proxy unconditionally, FF and REW paused the visible picture and drove
an element with no source — dead transport buttons in both reduced modes, with
nothing reported anywhere.

Switching takes effect on reload: changing the stream mid-session means tearing
down hls.js, re-seeking and re-deriving the clock, which a reload does correctly
while keeping the token and the marks.

### Relating the two renditions

The player holds two streams in two elements, and hls.js zeroes each timeline
at whichever fragment it happened to load first — so a position on one means
nothing on the other until the two are related. Everything the operator sees is
expressed on main's clock, so the reading does not jump when the picture hands
over.

**They are related through `#EXT-X-PROGRAM-DATE-TIME`,** which both playlists
publish, and not by measuring the distance between their live edges. The older
`timelineOffset` was a median of `proxy.end - main.end`; each end is quantised
to its own segment grid, so the raw signal sawtooths and the median leaves a
residual of a fair fraction of a segment. Behind a moving picture that is
invisible — which is why scrub handover never showed it — but the balanced-mode
still is *looked at*, and it measured two frames late.

Two properties that are easy to get wrong, and were:

* **The fallback must not be an independent measurement.** `timelineOffset`
  survives for feeds with no dates in their playlists, and hls.js drops a
  level's fragment list for a beat on every playlist refresh, so both formulas
  get used interchangeably several times a minute. Measured 26 s apart on the
  demo rig — the picture was thrown that far and back again. The offset is now
  *derived* from the exact conversion whenever there is one, and the sampler
  stands down while the exact link holds.
* **Nothing may chase the published clock.** Because that offset now tracks the
  playlists, anything watching it for a change sees whatever those clocks do —
  which at the time was ~50 ms on every refresh (edge#139, since fixed; the
  edge now steers a shared epoch, so the movement is 5 ms and monotonic).
  The still's "re-place if the estimate improved" logic did exactly that,
  re-seeking and refetching 2 MB several times a minute. It re-places once when
  the exact link arrives, then stops.

**The still lands on a frame, not between two.** A position taken off one
rendition is a frame boundary there and almost never one on the other, and a
seek to a boundary may present either side — the ambiguity `frameCentre` was
already written for on the jog path. Only the still snaps; on a moving picture
it buys nothing.

**The gap was in the edge, and was fixed there** — edge#139. The CMAF output
stamped `PROGRAM-DATE-TIME` from `Utc::now()` when a segment closed, so the two
renditions placed the same content 31–81 ms apart, moving ~50 ms sample to
sample, and emitted only one tag at the playlist head. It now derives the date
from the media timeline against an epoch shared per flow, and emits a tag per
segment: measured **0 ms between renditions over 2535 shared segments**.

That is why the player does not compensate for a rendition gap, and must not
start: compensating is the empirical-estimate approach this replaced, and it
would have hidden a fault that belonged upstream. The player converts correctly
through what it is given; the job was to give it something correct.

One caveat survives. The published time of day is exact in *relative* terms but
sits about 1.6 s behind the real world — pipeline delay, held constant. An
SRT/MPEG-TS ingest carries no absolute clock to correct it against. Do not read
this player's clock against a station clock without accounting for that.

**How to check any of this.** The page's own `skew` reading proves nothing —
the seek target and the read-back convert through the same code, so they agree
with each other whether or not the frame is right. Hold the still fixed, sweep
the other element past it a frame at a time, and diff downscaled *normalised*
thumbnails; the minimum locates the still and gives the sign of the error.
Normalising matters, because the two encodes decode to different luma ranges
and a raw difference measures the encoder. Check the spread before believing
the minimum: racing footage discriminates, a studio talking head does not.

### Frame stepping on the still

A frame step in Balanced moves the transport on the low-resolution rendition
and re-places the full-resolution still on the new frame. Two things decide
whether that feels immediate, and both were wrong:

**"Already showing this frame" means the same frame.** It was a 50 ms
tolerance, and a frame at 25 fps is 40 ms — so a single step fell inside it and
was discarded, and only every *second* step reached the still. No tolerance in
seconds can express this: any value wide enough to absorb conversion noise is
wider than a frame. Compare frame indices.

**Holding the data is not the same as being ready this instant.** The check for
"is this position already buffered" consulted `readyState`, which drops below 2
while a seek settles — which, during a run of steps, is most of the time. So
the player concluded it did not hold data it plainly did and woke the loader,
paying about a second per step while fetching **zero bytes over the network**.
That last detail is what identified it. `buffered` answers the question
whatever the element is doing.

Measured over 70 consecutive steps across segment boundaries: **70 of 70
advanced, median 19 ms, worst 30 ms, no bytes fetched** — against 4 of 8
advancing at 512 ms alternating with timeouts. A frame is 40 ms, so stepping
runs at real time.

**What was tried and removed:** parking hls.js's loader while a still is up, so
a stopped transport stops streaming. Against a control with the whole mechanism
disabled it made the first still at a cold position **5.09 s against 2.60 s**
and gained nothing on stepping. A stopped transport that keeps a loader running
is not costing anything worth this.

### The two readouts

**Left: the time of day the frame was ingested**, as `HH:MM:SS:FF` in the
viewer's own timezone. **Right: how far behind live.** Between them they answer
the two questions an operator asks of a DVR — "when was that?" and "how far back
am I?"

The time of day comes from `#EXT-X-PROGRAM-DATE-TIME`; there is no other clock
to use, since hls.js zeroes its timeline at whichever fragment it loaded first.
A stream published without the tag, or played through native HLS which exposes
no playlist, falls back to elapsed-since-the-window-started rather than
inventing a time.

**What it is, precisely:** the wall clock the *edge* stamped when it closed that
segment. Two consequences worth knowing before trusting it as a house clock:

* **It lags true capture** by the ingest path — SRT latency, decode, encode,
  segmentation. Fixed for a given deployment, but not zero.
* **It is not frame-exact.** Measured on the live feed, consecutive segments
  arrive 2000.1 ms apart with a 6.6 ms standard deviation and an 18 ms worst
  case, against a 40 ms frame; and the displayed clock tracked real time to
  13 ms over a 20 s interval. So the frame field is right or one out, not
  arbitrary — but it is derived, not carried.

**A source carrying SMPTE 12M timecode would be authoritative** and frame-exact,
and the edge already decodes `pic_timing` SEI
(`engine::content_analysis::timecode`). The feed tested here emits `pic_timing`
on every frame but with 4-byte payloads and no clock timestamp, so there was
nothing to read. Worth revisiting for a plant that does embed it.

Note the right-hand figure is distance from the **playlist's** live edge, which
is itself behind real time by roughly a segment plus upload. So the time of day
at the live edge reads further back than the "behind live" figure suggests, and
both are correct.

### Scrub preview (thumbnail track)

Sprite sheets plus a WebVTT index, published by the edge beside the media
(bilbycast-edge#124). One sheet is about the size of one media segment and
covers a hundred positions, where seeking for a real frame costs a segment fetch
each time.

**Cue times are offsets from a UTC epoch declared in the index's own header**,
because the player and the generator share no other clock — hls.js zeroes its
timeline at whichever fragment it happened to load first, so a cue looked up by
`currentTime` would show a plausible frame from the wrong moment, differently
for every viewer. The player maps position → wall clock via
`#EXT-X-PROGRAM-DATE-TIME` on the playlist → offset from that epoch.

Two things the player must do, both of which were silently wrong first:

* **Fetch sheets with the credential.** A CSS `background-image` cannot carry an
  `Authorization` header, so a style pointed at the sheet URL 401s and paints
  the box's own background colour — every DOM assertion passing while the
  operator sees a black rectangle. Sheets go through `fetch` and the style gets
  a blob URL.
* **Refetch the index.** It is a rolling window like the playlist; fetched once
  and kept, it drifts out from under the bar and every position resolves outside
  its span.

### Prefetching the preview

Fetched only on demand, a sheet lands after the thumb has already passed it, so
the *first* drag across any stretch of bar is the one that shows nothing. The
player pulls them in the background instead, nearest to the playhead outward.

It is affordable in a way caching media is not: ~100 KB a sheet against 2 MB a
media segment, so the imagery for a whole 2h30m event is about 22 MB against
~12 GB of video — 0.2 %.

Three constraints, because this helps most on the connections it could hurt:
one fetch at a time with a gap, never while the operator is dragging (their
fetches have a deadline), and not until playback has started, so it never
competes with the buffering that decides whether there is a picture at all.

Measured on the live feed: **16 sheets, 1.57 MB, fetched during 55 s of sitting
still**, after which a first fast drag across an untouched stretch showed
**20 of 20** positions — where it would previously blank at every sheet
boundary.

The cache is bounded by **bytes, not count**, and evicts least-recently-used. A
count is a guess about sheet size, and the twenty-slot version it replaced could
be evicted end to end by a single drag, which is worse than useless once
anything has been prefetched into it.

The background prefetcher stops once the cache is within one sheet of that
budget, and never resumes until an eviction makes room. Past that point every
prefetch necessarily evicts something, and the "nearest sheet not held" search
immediately picks the sheet just evicted — so the two loop, re-downloading the
window every few seconds for as long as the tab is open, on exactly the
connections the prefetcher exists to be gentle with. Eviction is left to the
operator's own drags, which have a deadline behind them.

### Self-test (`?selftest=1`, or Settings → Run the player self-test)

The player carries its own measurement, because the question "what can this
device present?" cannot be answered from a workstation — and on this project the
workstation's answer was the opposite of the tablet's. The query flag decides
only whether the panel is *shown* on load; it is also reachable from Settings,
and either way the run itself waits for a deliberate tap. Close it with its
own **×** or with Escape — it covers the picture while it is open. It runs and
prints plainly enough to photograph: shuttle rate main vs proxy, scrub preview
coverage across the bar, the real drag path (including which element the picture
ended up on), and a token renewal.

The instrument is `requestVideoFrameCallback` — frames actually put on screen —
not `droppedVideoFrames`, which counts only what was discarded and reads clean
while the picture is frozen.

For a *reported* scrub or handover fault, ask for the **debug overlay**
(`?debug=1`, or Settings) before this: it is a static readout of what the player
already knows, where the self-test actually drives the player.

**Retention must exceed the window the edge advertises.** The playlist is a
sliding window; if `origin_retention_secs` is shorter than the edge's
`dvr_window_secs`, the manifest lists segments the origin has already evicted
and a viewer seeking to the back of the window gets 404s.

**A relay restart no longer needs an edge restart.** It used to: the origin
wiped its root on startup while the manifest addressing it was produced by the
*edge* and survived, so the playlist and the thumbnail index went on naming
objects that had been deleted until the window rolled over — 2h30m of broken
scrub bar for a 2h30m window, with nothing on screen to say why. That is #6,
and this is what closes it: startup adopts the segments already on disk.

What an operator should expect across a relay restart now is a gap of a
segment or two, not of a window. Media segments survive it — they were on disk
and readable throughout. Manifests and `init.mp4` do not: they are memory-only
and die with the process, so until the edge re-publishes them (it does, within
a segment or two) a viewer's manifest fetch 404s. The page asks again, after a
second and then doubling up to fifteen, and at once when the browser comes
back online or the tab back to the foreground, under "This feed is not
available right now — retrying…"; it starts by itself once the manifest is
back, and the head-trim above keeps the playlist honest while the two catch
up. Two things do still need care:

* **Point `origin_storage_dir` at the same directory across the restart.**
  Adoption is what makes the restart cheap, and it can only adopt what it
  finds. Moving the root, or hand-clearing it between runs, restores exactly
  the old failure — with the edge still running and still advertising the
  window it deleted.
* **Leave the `.bilbycast-origin` marker alone.** It is how the store tells a
  root it owns — and may therefore adopt from, and evict within — from one an
  operator pointed it at by mistake. A directory that exists, is not empty and
  carries no marker is refused rather than adopted (unless it has the shape of
  a store written before the marker existed — see `origin_storage_dir` under
  "Configuration" below). That refusal costs distribution and nothing else
  (see [When distribution fails, the relay keeps
  forwarding](#when-distribution-fails-the-relay-keeps-forwarding)): the relay
  logs `viewer-distribution subsystem stopped: distribution origin storage dir
  <root>: origin storage dir … is not empty and was not created by the relay`,
  raises a Critical `relay_distribution_stopped` event, stops advertising
  `viewer-distribution`, `origin-policy`, `token-keyring` and `live-streams`,
  reports `"distribution": "stopped"` on `/health`, and keeps forwarding
  tunnels. Distribution is not retried in-process: restore the marker or point
  `origin_storage_dir` at a directory of its own, then restart the relay.
  (Before relay#15 the refusal ended the whole process, which under
  `Restart=always` came back every 3 s and refused again.)

**Sizing a whole-event window.** The window costs relay disk, not device
memory — a viewer holds only `backBufferLength`, whatever the window. Measured
on live 1080p: main ~8 Mbit/s (2.0 MB per 2 s segment), proxy ~2.6 Mbit/s
(656 KB), sprite sheets negligible. A 2h30m event is therefore roughly **12 GB
per session**, and `origin_max_bytes_per_stream` must be raised to match or the
window silently truncates into the 404 case above. At 2 s segments that window
is also a ~4500-entry playlist, around 200 KB, refetched and reparsed by every
viewer on each reload.

hls.js is **vendored** and served from `/dvr/hls.js` rather than a CDN: relays
are often deployed where viewers have no route to the public internet, and
Android Chrome has no native HLS, so the page cannot function without it. See
`src/distribution/vendor/README.md`.

## Observability

`GET /metrics` on the REST listener (`:4480`, Bearer-gated when `api_token` is
set; without one it answers anyone, with these series, and leaves out only the
per-tunnel ones for a caller off the relay's host) exposes seven distribution
series. They are emitted only once the subsystem
has published a sample, so a plain forwarder build — or a relay with
distribution disabled — exposes none of them, and a dashboard should treat their
absence as "not running", not as zero.

| Metric | Type | Meaning |
|---|---|---|
| `bilbycast_relay_distribution_streams` | gauge | Streams currently published to the hub |
| `bilbycast_relay_distribution_viewers` | gauge | Connected WHEP viewers across all streams |
| `bilbycast_relay_distribution_bytes_out_total` | counter | Media bytes fanned out to WHEP viewers, what goes to str0m, on every stream since the relay started |
| `bilbycast_relay_distribution_origin_bytes` | gauge | Bytes currently held in the LL-HLS origin cache |
| `bilbycast_relay_distribution_offpath_sessions` | counter | WHEP sessions that had an off-path datagram refused by the media source pin — a spoofed ICE reflection attempt, or a viewer whose IP changed mid-session; a multi-homed viewer's other paths are not off-path inside their grace ([Media source pin](#media-source-pin)). Counted once per session, on every stream since the relay started |
| `bilbycast_relay_distribution_other_path_datagrams_total` | counter | Datagrams the media source pin dropped from an address with a claim to the session inside its grace, which raised no alarm — WHEP, WHIP and cascade sessions alike. Steady growth with no `offpath_sessions` is multi-homed peers; a session past its grace counts in `offpath_sessions` instead |
| `bilbycast_relay_distribution_superseded_frames_total` | counter | Frames a live ingest published while a newer ingest held its stream, dropped ([When the stream ends](#when-the-stream-ends)). Non-zero while two publishers push one stream id |

The same figures ride to the manager on the health and stats payloads'
`distribution` object (`other_path_datagrams` and `superseded_frames` are
additive fields there; an older manager ignores them). A
relay is headless: `offpath_sessions` has no other local channel, and it is the
counter to look at first when a viewer reports going black.

The four counters are the hub's (`DistributionHub`), counted once for the whole
relay, so a restart is the only thing that resets them: none falls when a
viewer leaves, a stream ends or another push takes it over
([When the stream ends](#when-the-stream-ends)). Each stream keeps its own
`bytes_out` and `offpath_sessions` beside them (`StreamState`, read in-process
through `StreamSnapshot`; nothing exports the breakdown). Those restart with
the stream, at a take-over and a take-back too, where the viewers of the closed
stream end with it: one still counts into the closed stream until it has ended,
so what it counted stays there and is not carried into the new one.

**Upgrading from relay v0.20.0 or earlier.** `bytes_out_total` and
`offpath_sessions` were a sum over the streams the hub held, so each fell when
a stream ended: `rate()` / `increase()` read that as a counter reset, and an
event whose stream had since ended left the figure. Both now only grow, names
and types unchanged. An alert on the value (`offpath_sessions > 0`) used to
clear when the stream ended; it now stays until the relay restarts, so alert on
the increase (`increase(bilbycast_relay_distribution_offpath_sessions[5m]) > 0`).
A panel that read `bytes_out_total` as the bytes of the streams now live shows a
total since the relay started, as the manager's relay card ("Fanned out") does;
take its `rate()`.

### Capability bits

The same health payload carries a `capabilities` array of up to six strings.
`udp-relay` and `udp-peer-liveness` belong to the opaque forwarder: the manager
(v0.89.0+) refuses a native-UDP tunnel or a relayed bond leg through a relay
whose capabilities lack `udp-relay` (422 `relay_lacks_udp_plane`). Of the four
distribution bits, `viewer-distribution`, `origin-policy` and `token-keyring`
gate the distribution pushes, and `live-streams` decides who may claim a name
nobody holds.

| Bit | Set when | What it gates |
|---|---|---|
| `udp-relay` | `udp_relay_enabled` (default true) and the plane is running — withdrawn while its bind is failing (`udp_relay_error` on health) | The native SRT/RIST plain-UDP plane — unrelated to distribution |
| `udp-peer-liveness` | same condition as `udp-relay` (after v0.20.0) | That the plane's `Ack`s carry `peer_live`, `live_ms`, `relay_id` and `seq`, and a departed slot is cleared — what lets edges after v0.117.0 follow their peer between a tunnel's two relays and fail back together. Gates nothing: the manager's tunnel modal shows a note for a relay without it (`docs/ARCHITECTURE.md` § Liveness, Standby and Slot Clearing) |
| `viewer-distribution` | the subsystem has published a telemetry sample, and has not stopped since (`distribution_error` on health) | The WHEP SFU + LL-HLS/CMAF origin surfaces |
| `origin-policy` | same condition as `viewer-distribution` | That this build understands `require_origin_token`, `origin_policy` and `origin_stream_policies` on `configure_distribution` — the three keys the manager checks for before it pushes. `drop_origin_streams` arrived later (v0.13.0) and is not covered by the bit, nor gated on it |
| `token-keyring` | same condition as `viewer-distribution` | That this build understands `previous_token_secret` / `previous_token_until`: it verifies with its own key first and the previous one until its deadline, and reports `distribution.legacy_tokens` and `distribution.token_key` ([The previous key](#the-previous-key-during-the-managers-grace)). The manager starts its move off the old key only once every distribution relay's last health carries this bit, and moves a relay that existed when the move started, and has never acknowledged its own key, onto it during the grace only on a connection whose health carries it; one without it (a super admin can start the move without such a relay) is sent the old key until the deadline |
| `live-streams` | same condition as `viewer-distribution` | That health names every stream an ingest publishes into the hub — `distribution.live_streams: [{stream, idle_secs}]` (a WHIP push, a QUIC ES ingest, a cascade; never a name only viewers opened), sorted, at most 1024, the rest counted in `distribution.live_streams_overflow`. The manager reads it beside `origin_streams` as what is live on the relay: a live name nobody holds is the relay owner's to claim, since the newest push of a name takes its viewers. Without the bit, or with an overflow, the manager cannot tell a free name from a live one, so only the relay's owner group claims a name nobody holds |

The last one exists because the failure it prevents is silent. A relay that
predates those keys advertises `viewer-distribution` exactly the same, and
**ACKs the push anyway** — unknown keys are ignored — so the manager would
record an origin gate or a retention window as applied when nothing was. Because
the origin gate fails *open*, that reads as a session gated for WHEP and open
for CMAF. So the manager **refuses rather than warns** on both paths that push
storage policy: the DVR reconciler, and the Configure-distribution API handler,
which returns `409` with `error_code: relay_lacks_origin_policy`. An operator
who hits that message is being told to upgrade the relay.

All three distribution bits appear only once `RelayStats::distribution_snapshot()`
returns a sample — that is, once the subsystem is actually running, not merely
once the feature is compiled in — which matches the `/metrics` series above.

## Scaling beyond one relay

A single relay handles roughly **hundreds to low-thousands** of concurrent WHEP
viewers per ~3 Mbps stream before NIC bandwidth or per-viewer SRTP CPU saturates
(order-of-magnitude — run a load test before committing capacity). Past that:

- **WHEP**: cascade origin-relay → regional-relay SFUs (reuses the manager's
  existing ordered primary/backup relay topology; see `distribution` cascade).
- **LL-HLS**: front the origin with any CDN — it inherits HTTP caching and scales
  to millions with zero per-viewer state.

There is **no** "no extra infrastructure at scale" free lunch — high viewer
counts need either a relay cascade (WHEP) or a CDN (LL-HLS).

### Cascade

A WHEP cascade adds regional relays that **pull** a stream from an upstream
origin-relay and re-fan-out locally — an origin feeds N regionals, each serving
nearby viewers. **Implemented** (`src/distribution/cascade.rs`):

- A downstream relay runs a **WHEP client** (the vendored `WebrtcSession` in the
  non-ICE-Lite role) that POSTs an SDP offer to the upstream relay's
  `/whep/{stream}`, completes ICE/DTLS/SRTP, receives media, and republishes it
  to its own [`hub::DistributionHub`] under a local stream name — the downstream
  relay is "just another viewer" of the upstream, then an SFU to its own viewers.
  Its own viewers, LL-HLS origin, and keyframe cache all work unchanged. It
  reconnects automatically if the upstream stream isn't live yet, and when the
  upstream's stream ends: the upstream closes the pull's session, the pull's
  local stream closes with it, ending its viewers, and the pull tries again
  3 s later ([When the stream ends](#when-the-stream-ends)).
- Configure per source in the `distribution.cascade_sources` list:

  ```json
  "cascade_sources": [
    { "upstream_whep_url": "http://origin-relay:4485/whep/big-game",
      "local_stream": "big-game",
      "token": "<upstream viewer token, if the origin is gated>" }
  ]
  ```

  Relay-to-relay signalling uses plain `http://` on a trusted network in v1.
  The upstream token can go in `token` (sent as a Bearer header) or in the URL
  as `?token=`; either way `get_config` and the relay's log show it redacted.
  Each `local_stream` may appear once: pulls are keyed by it, so of two entries
  only the last would run. A `configure_distribution` push naming one twice is
  refused; a config file that does is still loaded, with a warning. Otherwise a
  pushed list is checked exactly as the config file is (`http://` or
  `https://`, URL at most 2048 chars, `local_stream` 1–128 chars of
  `[A-Za-z0-9._-]`, at most 64 entries — one validator for both), and a list
  that fails refuses the whole push.
- **Upgrade the upstream end first.** A relay of this version pulling from a
  relay released through v0.15.0 panics the upstream on every attempt and,
  retrying every 3 s, leaks one of the upstream's per-IP viewer slots each
  time, until its address is locked out of that upstream. Pulling the other
  way round works. Upgrade the origin relay, then each tier below it — see
  [Upgrade order](#upgrade-order-edges-first-then-relays-upstream-first).
- A pull whose upstream answers but never completes ICE and DTLS is abandoned
  after 30 s (`SETUP_DEADLINE`) and retried, like any other failed attempt.

**Nearest-relay assignment** (which regional relay a given viewer connects to)
is manager orchestration — today the operator points viewers at the nearest
relay's `/watch/{stream}` (reusing the same relay-selection the manager already
does for tunnels). Automatic geo/latency-based viewer assignment is a follow-up
(it needs real multi-region relays + latency data to tune).

*(Historical note: the cascade WHEP-client offering audio previously tripped a
str0m PT-collision — an `add_h264` workaround reused PT 111, which is Opus's
default. That workaround, four level-5.1 H.264 entries added on top of str0m's
default codec set, is gone too: on str0m 0.22 to 0.24 it made every Chrome
WHEP offer panic str0m ("Pt locked multiple times: 102"), and the default set
it sat on had the send loop label H.264 as VP8. Every WebRTC session — WHEP,
WHIP ingest and the cascade pull — now registers Opus plus str0m's own H.264
entries at level 5.1 and nothing else; see `H264_LEVEL_5_1` in
`webrtc/session.rs`.)*

### Late-join & keyframes

The relay caches the last IDR access unit per stream (`hub.rs`), so a
late-joining viewer is primed immediately — this covers the common case
**without** any upstream signalling. The hub also keeps the stream's latest
SPS and PPS and puts them back ahead of every IDR that arrives without its own
(a sender need not repeat them, and an encoder with global headers sends them
once), live and in the cache alike — otherwise a viewer that joined after the
IDR that carried them has slices it cannot decode, and a browser asks for a
keyframe forever. Its limits (`es::restore_param_sets`):

- **One SPS and one PPS** — the last of each the stream carried, whatever their
  ids. A stream that uses several (separate CABAC / CAVLC or field PPSs, from
  some broadcast and hardware encoders) gets only the last back, so a late
  joiner cannot decode slices that reference the others until an IDR carries
  its own. str0m's packetizer puts at most one SPS and one PPS ahead of a
  slice in any case, so extra sets in one unit are lost on the wire anyway.
- **Bounded.** A set over 1024 bytes (`MAX_PARAM_SET_BYTES`; a real one is tens
  of bytes, a few hundred at most) is never cached, and retires the cached one
  so a stale set is not put back. Nothing is inserted when the SPS and PPS the
  IDR would then carry exceed 1115 bytes (`MAX_PARAM_SETS_ON_THE_WIRE`): str0m
  sends them as one STAP-A within its 1120-byte payload MTU and silently drops
  a larger one, so they would never arrive. An insertion therefore adds at
  most 1115 bytes to an IDR, where an unbounded cache once turned one
  megabyte-sized "SPS" and a run of seven-byte IDRs into megabytes per frame.

An optional enhancement forwards a viewer
PLI to the WHIP-ingest source (the edge encoder) over an RTCP feedback channel
to force an on-demand IDR; it is not required given the cache and is a follow-up.

### Broadcast quality gates

The relay's fan-out depacketizes and re-packetizes the same H.264 + Opus
elementary streams with **no transcode, no PCR regeneration, no A/V remux** —
and no change to any timestamp or coded picture. It is not byte-for-byte
passthrough, though: the hub puts a stream's last SPS and PPS back ahead of an
IDR that arrives without them (`es::restore_param_sets`, see
[Late-join & keyframes](#late-join--keyframes)), which rewrites those access
units. The broadcast quality gates (wallclock rate, decode round-trip, A/V
drift, PCR_AC) therefore apply to the **edge's** WHIP-client output (which does
the AAC→Opus / HEVC→H.264 transcode and is already gated on ship), not to the
relay; what the insertion can affect is only which IDR a mid-stream viewer
starts decoding on, which `tests/distribution.rs` checks with str0m at both
ends.

## Configuration — manager-managed

A `-distribution` binary **starts the subsystem by default** (opt out with
`distribution.enabled: false`) and comes up **idle + secure** (no streams, ingest
closed) until configured. In a managed deployment you don't hand-edit
`config.json` at all: from the manager's relay detail page, the **Configure
distribution** panel pushes the public IP/URL, auth gates, and cascade sources
(and this relay's token key) over the WS `configure_distribution` command. The
relay applies them to a live runtime cell **and persists them to `config.json`**,
so they survive a restart; the manager also re-pushes on reconnect. The save
writes the manager identity the relay authenticates with now beside them, and
a save that fails leaves the file as it was (short of an I/O error or a power
loss while the file is overwritten in place, as a packaged install's is), so a
failed write is logged and retried at the next push rather than leaving a file
the next start refuses (relay#20; how the file is written is under `Credential
persistence failed` in [`events-and-alarms.md`](events-and-alarms.md)). Up to v0.21.0 a push over a
file the relay could not re-read wrote back the startup config's registration
token, or a secret from before a rotation, which the next restart presented
and was refused with; and a save that failed part-way left a file the next
start refused.

The config block below is therefore only a **bootstrap** (or for standalone,
manager-less use). Ports/listeners, `enabled`, `max_viewers_per_ip`,
`origin_storage_dir` and `origin_min_free_bytes` are the settings not
runtime-changeable; everything else in the block can be pushed.
See `../../testbed/configs/relay-distribution.json`:

```json
{
  "distribution": {
    "enabled": true,
    "http_addrs": ["0.0.0.0:4485", "[::]:4485"],
    "public_ip": "203.0.113.10",
    "public_base_url": "https://relay.example.com",
    "portal_url": "https://viewer.example.com",
    "ingest_addrs": ["0.0.0.0:4486", "[::]:4486"],
    "token_secret": "<64 hex chars: this relay's own key, pushed by the manager>",
    "require_viewer_token": false,
    "require_origin_token": false,
    "require_ingest_token": true,
    "max_viewers_per_ip": 256,
    "origin_window_segments": 8,
    "origin_retention_secs": 60,
    "origin_idle_grace_secs": 60,
    "origin_max_bytes_per_stream": 8589934592,
    "origin_min_free_bytes": 5368709120,
    "origin_storage_dir": "/var/lib/bilbycast/relay/origin"
  }
}
```

- `public_ip` is advertised as the ICE host candidate in every WHEP answer — set
  it to the relay's reachable IP or viewers off the relay's host/LAN can't
  connect the media socket.
- `token_secret` is this relay's own key: the manager generates it for this
  relay and pushes it, and signs every token for this relay with it, so there
  is nothing to set by hand in a managed deployment. (A standalone relay with
  no manager uses whatever 64-hex key the operator mints its tokens with.)
  During the manager's grace the file may also hold `previous_token_secret`
  and `previous_token_until`, written only while the grace is ahead — see
  [The previous key](#the-previous-key-during-the-managers-grace).
  The relay never reports either key back: `get_config` shows a set secret as
  `"***REDACTED***"` (and each cascade source's `token` likewise, plus a
  `?token=` or userinfo inside its `upstream_whep_url`), because the manager
  serves a node's config to anyone with View on it. `get_config` reads the
  config the relay started with, so a secret first pushed after start shows as
  absent until the next restart. The marker pushed back on
  `configure_distribution` keeps the current value: a `token_secret` (or
  `previous_token_secret`) of `"***REDACTED***"` leaves that key as it is and
  applies the rest of the push, and a cascade source carrying the marker (in `token` or its URL) gets
  the real URL and token of the source the relay runs for that `local_stream`
  whose redacted URL is the one pushed — or, when there is none, the push is
  refused rather than pulling upstream with the marker as its credential.
  A refused push applies nothing, live or on disk.
- `portal_url` is where the DVR player renews a viewer token. Leaving it blank
  disables renewal outright — `scheduleRenewal()` returns immediately — which
  turns the token's lifetime into a hard limit, silently. It is also pushable
  from the manager. Full account under
  [Renewing without signing in again](portal.md#renewing-without-signing-in-again)
  in `portal.md` — the portal end needs `player_origins` set as well.
- `origin_retention_secs` sets **DVR depth** — how far back a browser can seek.
  Size it to the window the edge advertises in its playlist **plus headroom**.
  The playlist is a sliding window, so retaining less than the edge advertises
  produces 404s on seek for anyone parked mid-window. 60 s is a live-only
  default; a scrub-back surface wants minutes to hours.
- `origin_idle_grace_secs` is how long past `origin_retention_secs` a stream may
  sit without a PUT before its media is reclaimed — segments, manifest and init
  go, and the directory with them unless it still holds exported clips or a
  shared marks list (anything in `clips/` or `marks/`), which are kept (the
  stream is *retired*, not removed; see "Clip export" and "Marks"). Default 60. It is the fourth node-wide storage knob, and unlike
  `origin_min_free_bytes` the manager **can** override it live (`origin_policy`'s
  `idle_grace_secs`), which the relay then persists back here.
- `origin_max_bytes_per_stream` is the safety bound, not the policy. A bitrate
  spike must not fill the volume just because the retention window has not
  elapsed. Hitting it evicts oldest-first and silently shortens the DVR window,
  so size it above what the retention window is expected to cost — roughly
  `bitrate × origin_retention_secs / 8`.
- `origin_min_free_bytes` is the guard of last resort, and one of the two
  origin knobs the manager cannot override (the other is `origin_storage_dir`):
  it is read from the config file, never from `configure_distribution`.
  Default 5 GiB; `0` disables it. Bounded at
  `0` or 16 MiB to 1 TiB — outside that the relay **refuses to start**, naming
  the field. See "The free-space floor" above for what each bound catches.
- `origin_window_segments` is now a **floor**, not the window: the minimum
  number of recent segments kept whatever the other two say. It stops a stalled
  or very-low-bitrate stream having its whole window aged out from under a live
  player.
- **Retention is manager-owned at runtime, and can be set per stream.** The
  four values above are only the node's starting policy;
  `configure_distribution` carries a live replacement plus per-stream
  overrides:

  ```jsonc
  {
    "origin_policy": { "retention_secs": 3900 },          // node default
    "origin_stream_policies": {                            // per stream
      "match-feed":       { "retention_secs": 7200 },
      "match-feed-proxy": { "retention_secs": 7200 }
    }
  }
  ```

  Every field within a policy is optional, and a per-stream entry is applied
  **on top of the resulting default** — so an override naming only
  `retention_secs` still inherits the node's byte bound and floor rather than
  zeroing them. This is what makes a DVR session possible without taxing the
  whole node: a 60-minute window on one feed, minutes on everything else.

  `origin_stream_policies` **replaces** the whole override set rather than
  merging into it. A merge would leave an ended session's window in force for
  the life of the relay, holding that stream's disk with nothing on any surface
  to say why. An empty object therefore means "clear every override", and is
  honoured as such.

  Values are bounded at the command handler, and `min_segments` is floored at 1
  in the store as well. Not decoration: a `max_bytes_per_stream` below one
  segment evicts each segment as it lands, and a `min_segments` of 0 lets a
  live stream be evicted to nothing between a player's manifest fetch and its
  segment fetch. Both present as a stream that accepts PUTs, serves a manifest,
  and cannot be played.

  Health reports the result per stream on `distribution.origin_streams[]` —
  segments, bytes, idle seconds, and whether an override is in force — because
  `origin_bytes` alone says the node is full but not which stream filled it.
  `idle_secs` is the time since the stream's last PUT, across a restart: a
  stream adopted at startup counts from its newest segment on disk until its
  first PUT (see "A relay restart keeps the window"). Up to v0.21.0 it counted
  from the restart.

- **`drop_origin_streams` removes streams outright, and is destructive.** The
  same `configure_distribution` action takes an array of stream names:

  ```jsonc
  { "drop_origin_streams": ["match-feed", "match-feed-proxy"] }
  ```

  Each name is queued on an unbounded channel the origin task drains, calling
  `remove_stream`: the stream leaves the registry, its bytes are subtracted from
  the node total, and its directory is renamed to `removing+{stream}` and then
  `remove_dir_all`'d — segments, manifest and init together, immediately, not
  aged out. Only the rename is made under the store's marks and clip-admission
  locks, so a write under way lands before it and goes with the stream, or
  finds the stream gone; the delete runs after they are released, so a window
  of thousands of segments holds up no other session's marks or exports. If the
  rename fails (a full volume, or an unfinished earlier removal of the same
  stream in the way), the directory is deleted where it stands, under the
  locks. There is no undo, and nothing re-adopts the directory on the next
  restart: a `removing+…` directory the relay stopped in the middle of
  deleting, or failed to delete, is finished at the next start and by the
  30 s sweep, and never adopted as a stream.

  Applied **after** `origin_policy` / `origin_stream_policies` in the same push,
  so a manager that both re-states the override set and drops a session's
  streams gets those in the order it meant them. A name that fails the origin's
  own stream-id check is dropped silently. A name for a stream this relay no
  longer tracks is **not**: its directory under the origin root is removed
  anyway, which is exactly how a retired stream's `clips/` and `marks/` are
  reclaimed once the manager's clock runs out. Only a name with no directory at all is a
  silent no-op — a `NotFound` on the delete is swallowed, and any other
  filesystem error is logged at warn.

  It is the delete counterpart to `origin_stream_policies`, whose empty-object
  form only clears overrides. The manager sends it from two places:
  `DELETE /api/v1/dvr/sessions/{id}`, and the clip-expiry sweep, on the
  reconciler's retention tick once a session has been stopped for a day
  (`run_clip_expiry_pass` — one command per relay naming every expired
  session's streams, with the session rows deleted only once the relay acks; a
  relay that does not take it keeps the rows for the next pass). Stopping a
  session sends the gentler `retire_origin_streams`
  instead — the same array shape — which takes the media (segments, manifests,
  init) and leaves `clips/` and `marks/`, so an export cut near full time, and
  the marks it was cut around, survive the broadcast ending; a retired stream
  whose `clips/` and `marks/` are both empty loses its directory too. By the
  time a session can be deleted (never while `active`, and not while its relay
  still holds an unreleased window — `409 session_active` / `409
  release_pending`) its window is therefore normally already gone and what the
  drop reclaims is the clips and the marks, which the retention sweep never
  touches. Normally, not always: the retire is sent once from the
  stop path and never retried, so a relay that was unreachable at stop keeps
  that media until its own sweep retires it at `retention + idle_grace`, or
  until this drop lands — without it those streams would sit until the *node
  default* retention expired, a window that has nothing to do with the one
  that session asked for (2h40m on the demo rig, for streams an operator
  deleted to reclaim space).

  The delete sends it before the row goes, because the stream names come off
  that row, and it is best-effort only while there is nothing to strand. If
  the relay cannot be reached and the session's clip-retention clock is still
  running (`clips_expire_at`, armed for 24 h on every stop whether or not a
  clip was ever cut — the manager does not know what the relay holds), the
  delete is refused with `409 relay_unreachable` rather than logged: `clips/`
  (and `marks/` beside it) sits outside the relay's restart adoption,
  retention sweep and byte accounting, so short of the relay's own seven-day
  `reclaim_clip_debris` backstop a drop naming the stream is the only thing
  that ever removes it,
  and deleting the row would leave those clips unreachable to every mechanism
  on either side until that backstop fires. Once the clock has run out — or
  the session's relay row is gone (`relay_node_id` is `ON DELETE SET NULL`, so
  there is nobody to ask) — the delete goes through and an unreachable relay
  ages the streams out on the node default instead.

- `origin_storage_dir` is **adopted on startup**, not wiped: the segments left
  by a previous run are indexed back into the window, so a relay restart costs
  a segment or two rather than the whole DVR depth. Give it a directory of its
  own — everything under it becomes evictable, and a non-empty directory
  carrying no `.bilbycast-origin` marker is refused rather than adopted — and
  the refusal stops the distribution subsystem until the path is fixed and the
  relay restarted, while the relay keeps forwarding (see [When distribution
  fails, the relay keeps
  forwarding](#when-distribution-fails-the-relay-keeps-forwarding)). The one exception is a
  directory with the shape of a store written by a relay that predates the
  marker (`looks_like_origin_store` in `origin.rs`, read deliberately
  narrowly): every top-level entry is a stream directory; inside, nothing but
  `.m4s` / `.mp4` / `.jpg` / `.part` files and the `clips/` and `marks/`
  subdirectories; every
  stream directory that holds files holds at least one packager-named
  `seg-NNNNN.m4s` / `aud-NNNNN.m4s`; and there are at least two such segments
  in the tree. That is adopted with a warning and given the marker, so the
  next start needs no shape check. Point it at a volume with room for
  `origin_max_bytes_per_stream` times the number of live streams; the default
  is inside the packaged unit's `ReadWritePaths`.

A config block present on a plain (feature-off) build parses fine and is logged
as ignored at startup.

## Module layout (`src/distribution/`)

| File | Responsibility |
|------|----------------|
| `mod.rs` | Subsystem assembly, axum router, per-IP viewer cap + session reaper, `run_distribution` |
| `hub.rs` | Per-stream fan-out (`tokio::broadcast`) + lock-free keyframe cache + SPS / PPS restored ahead of every IDR; an ingest claims its stream (`claim` → `Publisher`) and the stream closes with it; the newest live ingest owns a stream id, and a live older one takes it back when that one ends; an unclaimed stream leaves with its last viewer |
| `es.rs` | Elementary-frame types + Annex-B NAL splitter + parameter-set restore |
| `whep.rs` | Per-viewer WHEP session + send loop (one whole access unit per str0m write; str0m packetizes → SRTP) |
| `whip_ingest.rs` | WHIP-in: terminate DTLS/SRTP, str0m depacketizes whole frames → access units → hub |
| `cascade.rs` | Relay-to-relay: WHEP-client pull from an upstream relay → local hub |
| `ingest.rs` | QUIC ES ingest (future lower-overhead edge path) |
| `origin.rs` | LL-HLS/CMAF HTTP origin; manifests in memory, segments on disk, age- and size-bounded |
| `token.rs` | Short-lived HMAC token mint/verify (viewer + ingest scopes), and the `Keyring` — this relay's key, then the previous one until its deadline — every gated surface verifies through (`TokenKeys` in `mod.rs`); the count of what the previous key admits is `src/distribution_control/legacy.rs`, always compiled because the health builder reads it |
| `webrtc/` | Vendored str0m session wrapper (str0m does the RFC 6184 packetizing) |
| `player.html` | Built-in browser WHEP player (live only); reconnects with a back-off. Its jsdom suite is `tests/player_page.test.cjs` |
| `dvr.html` | Browser DVR player — main + all-intra proxy, jog / shuttle / reverse |
| `vendor/` | Vendored browser assets (hls.js); see `vendor/README.md` |

## Testing

`cargo test --features viewer-distribution` runs unit tests plus
`tests/distribution.rs`, which includes **real-network** end-to-end coverage:

- **QUIC ES ingest** → hub → subscriber (`ingest_over_quic_delivers_frames_to_hub`).
- **WHEP** viewer completing ICE + DTLS + SRTP and receiving decrypted media
  from the hub (`whep_viewer_receives_encrypted_media_end_to_end`).
- **WHIP-in → hub**: a str0m WHIP client pushing H.264 over DTLS/SRTP, the relay
  depacketizing + reassembling access units
  (`whip_ingest_depacketizes_h264_into_hub`).
- **H.264 over str0m's own packetizer**, with the offer cut to H.264 so neither
  side can fall back to the VP8 payload type a full str0m offer leads with: a
  WHEP viewer joining after the IDR that carried the parameter sets receives
  every frame as one whole access unit at its own timestamp, each IDR behind
  the SPS and PPS
  (`whep_viewer_receives_whole_h264_access_units_it_can_start_decoding_on`);
  WHIP-in publishes each frame unchanged and flags every IDR a keyframe
  (`whip_ingest_publishes_whole_h264_access_units_and_flags_every_idr`).
  The STAP-A budget the hub's parameter-set insertion respects is pinned
  against str0m's real packetizer: SPS + PPS at 1115 bytes arrive, a byte
  over do not (`parameter_sets_past_the_stap_a_budget_never_reach_a_viewer`).
- **Session ends, through the real router**: viewers that leave without a
  `DELETE` — on a live stream and on a stalled one — are reaped once ICE has
  given up on them for the ICE grace, and give their per-IP slot back
  (`a_viewer_that_leaves_without_a_delete_is_reaped_and_gives_its_slot_back`,
  about 30 s); a viewer whose ICE pauses for 17 s and resumes is kept, and is
  still receiving what is published once it has been back for longer than
  the grace (`a_viewer_whose_ice_pauses_and_comes_back_is_kept`, about 37 s);
  a viewer and a WHIP publisher that close their connection without a
  `DELETE` end at once
  (`a_peer_that_closes_without_a_delete_ends_at_once`); a WHEP viewer and a
  WHIP publisher that never connect are closed at the 30 s setup deadline
  (`an_offer_that_never_connects_is_closed_at_the_setup_deadline`, 30 s).
- **A stream ends with its ingest, through the real router**: a viewer's
  session ends with a close_notify when its WHIP push goes, its slot comes
  back, and a viewer that comes back plays the next push
  (`a_viewer_ends_with_its_ingest_and_one_that_comes_back_plays_the_next_push`);
  a push for a stream an earlier push still holds ends the earlier one's
  viewers (`a_push_that_takes_a_stream_over_ends_the_earlier_ones_viewers`),
  and the earlier push's late end leaves the newer one's viewers playing
  (`an_older_ingests_late_end_leaves_a_newer_ones_viewers_playing`); a QUIC
  ingest's viewer sees its broadcast close at the ingest's end
  (`ingest_over_quic_delivers_frames_to_hub`), and a QUIC ingest a newer one
  took the stream from says so as it closes
  (`a_superseded_quic_ingest_says_so_when_it_closes`), or that no ingest holds
  the stream once the newer one has gone too
  (`a_superseded_quic_ingest_ending_after_the_newer_one_says_none_holds_the_stream`).
- **Two live pushes, through the real router**: when the newer one leaves
  first, the older one takes the stream back and a viewer that comes back
  plays it (`a_live_older_push_takes_its_stream_back_when_the_newer_one_leaves`);
  when the older one leaves first, the newer one's viewer plays on
  (`a_live_older_push_that_leaves_first_leaves_the_newer_ones_viewers_playing`).
  The hub's own tests cover the rest: no trading between two live pushes, the
  newest of several holding the stream, a push that is ending never taking it
  back, a take-back going out behind the parameter sets sent while
  superseded, what an ingest's end reports, and an unclaimed stream leaving
  with its last viewer, raced against a claim on three threads
  (`distribution::hub::tests`).
- **The previous key, through the real router**: segment PUTs and WHEP offers
  carrying tokens signed with the previous key are admitted while its grace
  lasts, raise one `legacy_token_accepted` each per stream and scope, and are
  counted on what health reports; a token signed with the relay's own key is
  not counted, a token from a key the relay does not hold is refused, and once
  `previous_token_until` has passed the old tokens are refused `401` / `403`
  (`previous_key_tokens_are_admitted_and_counted_until_their_deadline`); old
  tokens for 300 streams leave 256 entries, an overflow count and 257 events
  (`previous_key_tokens_for_300_streams_stay_bounded`); the QUIC ingest takes
  a previous-key token with the key read from the config file, as a restarted
  relay has it (`quic_ingest_admits_a_previous_key_token_and_reports_it`).
  The keyring's own rules are `distribution::token::tests`, and the push's
  parsing, refusals and persistence are in `manager::client`'s tests.
- **The media source pin's grace, through the real router**: a WHEP viewer's
  datagrams from another address it named count on the other-path counter and
  raise nothing for the first 64, then raise one `webrtc_offpath_source` event
  (`a_viewers_named_address_counts_inside_the_grace_and_alarms_past_it`); the
  time bound is a unit test
  (`distribution::webrtc::session::tests::a_claim_lapses_with_the_grace`).
- **The `/watch` player** (`src/distribution/tests/player_page.test.cjs`, jsdom,
  run by CI's `dvr-page` job, not by cargo): the page's real script against a
  fake `RTCPeerConnection`, `fetch` and clock — a session the relay closes or
  whose connection fails is asked for again, the back-off doubles to 30 s and
  stays there, a session that stayed up 10 s starts it over, Stop cancels a
  pending retry, a `4xx` other than `429` stops, and events from a dropped
  session are ignored.
- **The relay-wide counters**: neither `bytes_out_total` nor
  `offpath_sessions` falls when a viewer leaves, a stream ends, or a push takes
  it over or back, and each is the sum over every stream there has been
  (`distribution::hub::tests`); `/metrics` and the health and stats payloads
  read the same (`manager::client::distribution_counter_tests`).
- **H.264 filler**: a WHEP viewer of a stream padded with filler data
  receives every access unit without it, and an Opus frame whose first byte
  reads as a filler header untouched (`a_whep_viewer_is_sent_no_h264_filler`),
  and what goes to str0m is what bytes-out counts
  (`a_viewers_bytes_out_leave_the_filler_out`).
- **Payload type by profile**: a Main-profile stream reaches a viewer on its
  Main PT (`a_whep_viewer_is_sent_a_main_stream_on_its_main_pt`).
- **Refused negotiations**: the offer str0m 0.24.1 panicked on (one RTX PT
  repairing two PTs), and an offer that is not SDP at all, is a `400` on WHEP
  and WHIP that raises no event and whose body is exactly `WHEP setup failed:
  failed to accept SDP offer` (`WHIP ingest setup failed: failed to accept
  WHIP offer`) (`an_offer_str0m_refuses_is_a_400_that_raises_no_event`);
  str0m's reason, the conflict named, is in the relay's log record
  `WebRTC: the offer is not valid SDP: …`, told apart from the warning str0m
  logs naming the same conflict
  (`distribution::webrtc::session::tests::accept_offer_refuses_an_offer_str0m_cannot_reconcile`).
  A str0m panic, if one appears, still raises one rate-limited
  `webrtc_negotiation_panic` event, found under the context the WHEP and WHIP
  setup puts on the error
  (`distribution::tests::a_negotiation_panic_raises_a_warning_naming_the_peer`,
  a unit test, since no offer that panics str0m 0.26 is known).
- **Cascade**: an upstream relay serving WHEP + a downstream relay pulling it
  (real HTTP signalling + real ICE/DTLS/SRTP) and republishing to its own hub
  (`cascade_pulls_upstream_whep_and_republishes`).
- WHEP client offering **audio** no longer panics (PT-111 regression guard).
- Token scope/expiry, origin sliding window, per-IP cap, ingest gating.

Browser interop, cellular-hardware end-to-end, and multi-relay cascade **at
scale** (plus automatic nearest-relay viewer assignment) remain to be verified
on real infrastructure.
