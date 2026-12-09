# bilbycast-relay

> 🌐 Learn more at **[bilbycast.com](https://bilbycast.com)** — the official website for the Bilbycast broadcast media transport suite.

NAT-traversal relay server for bilbycast-edge nodes. The forwarder is **stateless** and generic — an **opaque per-path forwarder**: it pairs the two ends of each path by tunnel ID and forwards encrypted traffic between them, with no ability to read the payload (end-to-end ChaCha20-Poly1305 encryption lives on the edges — the relay sees only `[16-byte tunnel_id][AEAD ciphertext]`). It carries every path type the same way:

- **QUIC tunnels** — TCP streams + UDP datagrams over QUIC/TLS 1.3 (`:4433`).
- **Native SRT/RIST over relay** — plain UDP, no QUIC (`:4434`), so SRT/RIST run their own ARQ + congestion control without QUIC's per-packet overhead or a second congestion controller fighting theirs.
- **Individual bond legs** — a relayed bond leg is just a native plain-UDP tunnel as far as the relay is concerned. The relay forwards each leg's packets opaquely; bond aggregation, cross-leg ARQ, FEC, and reordering all run end-to-end edge↔edge. **The relay never terminates or combines a bond** — there is no "bond bridge".

Each path can go direct or over any relay, in any combination (and a path may use a primary + backup relay), and both ends can be behind NAT — both edges dial out.

A **`-distribution`** build is not stateless, and `install-relay.sh` installs that artefact by default. It keeps a DVR origin under `origin_storage_dir` — startup **adopts** the segments already on disk rather than rebuilding the window — and it persists manager-pushed distribution config back into `relay.json`. See [Viewer Distribution](#viewer-distribution-optional).

## Quick Start

### Install as a service (recommended for production)

`packaging/install-relay.sh` creates the `bilbycast-relay` system user, drops the binary into `/opt/bilbycast/relay/`, writes `/etc/bilbycast/relay.json`, installs the systemd unit, and starts the service. Sigstore-verified Sigstore-keyless trust chain — same trust path the `upgrade-relay.sh` script uses.

```bash
# Standalone (no manager connection):
curl -fsSL https://github.com/Bilbycast/bilbycast-relay/releases/latest/download/install-relay.sh \
  | sudo bash

# With manager connection:
curl -fsSL https://github.com/Bilbycast/bilbycast-relay/releases/latest/download/install-relay.sh \
  | sudo bash -s -- \
      --manager wss://manager.example.com:8443/ws/node \
      --registration-token <token-from-manager-ui> \
      [--api-token <32-128-char-secret>] \
      [--require-bind-auth]
```

Without `--api-token` the installer generates one (64 random hex characters), writes it to `/etc/bilbycast/relay.json` as `api_token` and says so; read it back with `sudo jq -r .api_token /etc/bilbycast/relay.json`. Every REST route but `/health` wants it (see [REST API](#rest-api)). `--upgrade-installer` keeps an existing `relay.json` as it is and, when that file has no `api_token`, says so once the relay answers `/health`, as `upgrade-relay.sh` does.

Service controls after install:

```bash
sudo systemctl status bilbycast-relay
sudo journalctl -u bilbycast-relay -f
curl http://127.0.0.1:4480/health
```

Uninstall with `sudo packaging/uninstall-relay.sh` (preserves config + persisted node credentials) or `--purge` (wipes everything including the service user).

### From source (development / standalone testing)

```bash
cargo build --release
./target/release/bilbycast-relay
```

Starts with defaults: QUIC on `0.0.0.0:4433`, native SRT/RIST plain-UDP on `0.0.0.0:4434`, REST API on `0.0.0.0:4480`, self-signed TLS certificate. No config file needed.

To build a relay that can also reach browser viewers (see [Viewer Distribution](#viewer-distribution-optional) below), add the feature — releases ship this as the separate `*-linux-distribution` binary:

```bash
cargo build --release --features viewer-distribution   # str0m + OpenSSL
```

### With manager connection (manual config)

1. In the manager UI, create a new node with device type **relay** and copy the registration token.

2. Create `relay.json`:

   ```json
   {
     "quic_addr": "0.0.0.0:4433",
     "api_addr": "0.0.0.0:4480",
     "manager": {
       "enabled": true,
       "urls": ["wss://manager-host:8443/ws/node"],
       "registration_token": "<token-from-manager>"
     }
   }
   ```

3. Start:

   ```bash
   ./target/release/bilbycast-relay -c relay.json
   ```

   The relay registers with the manager on first connect. Credentials are saved automatically — the registration token is consumed and cleared.

## Configuration

All fields are optional. Defaults are used for any omitted field.

```json
{
  "quic_addr": "0.0.0.0:4433",
  "quic_addrs": ["0.0.0.0:4433", "[::]:4433"],
  "api_addr": "0.0.0.0:4480",
  "api_addrs": ["0.0.0.0:4480", "[::]:4480"],
  "public_quic_addr": "relay.example.com:4433",
  "udp_relay_enabled": true,
  "udp_relay_addrs": ["0.0.0.0:4434", "[::]:4434"],
  "public_udp_addr": "relay.example.com:4434",
  "tls_cert_path": "/path/to/cert.pem",
  "tls_key_path": "/path/to/key.pem",
  "api_token": "<api-token>",
  "require_bind_auth": false,
  "max_connections_per_ip": 64,
  "max_tunnels_per_connection": 100,
  "logging": {
    "json_target": { "kind": "stdout", "format": "raw" }
  },
  "manager": {
    "enabled": true,
    "urls": ["wss://manager-host:8443/ws/node"],
    "accept_self_signed_cert": false,
    "cert_fingerprint": "ab:cd:ef:01:23:...",
    "registration_token": "<one-time-token>"
  }
}
```

A `<…>` value is a placeholder to replace. `od -An -N32 -tx1 /dev/urandom | tr -d ' \n'` makes an `api_token` (64 hex characters; the relay takes 32-128). The relay refuses the placeholder itself at startup (`api_token must be 32-128 characters`), so a copied example never runs with a token this page publishes, which would let anyone who has read it list tunnels and tear them down.

| Field | Default | Description |
|-------|---------|-------------|
| `quic_addr` | `0.0.0.0:4433` | QUIC listen address for edge connections (legacy single-address; ignored when `quic_addrs` is set) |
| `quic_addrs` | `["0.0.0.0:4433", "[::]:4433"]` | Dual-stack QUIC listener addresses. v6 entries get `IPV6_V6ONLY=1` so they coexist with v4 on the same port |
| `api_addr` | `0.0.0.0:4480` | REST API listen address (legacy single-address; ignored when `api_addrs` is set) |
| `api_addrs` | `["0.0.0.0:4480", "[::]:4480"]` | Dual-stack REST API listener addresses (same semantics as `quic_addrs`) |
| `public_quic_addr` | (none — falls back to `quic_addr`) | Publicly-reachable QUIC address remote edges dial (IP literal or DNS `host:port`). Advertised to the manager and surfaced in the tunnel-creation dropdown. Unspecified addresses (`0.0.0.0`/`[::]`) are rejected |
| `udp_relay_enabled` | `true` | Enable the native SRT/RIST plain-UDP data plane (no QUIC). Set `false` for a QUIC-only relay. Bind failures are non-fatal: the relay logs, raises a Critical `relay_udp_plane_stopped` event, drops the `udp-relay` and `udp-peer-liveness` capabilities, reports `"udp_relay": "stopped"` on `/health`, retries the bind (5 s doubling to 60 s), and continues |
| `udp_relay_addrs` | `["0.0.0.0:4434", "[::]:4434"]` | Dual-stack listener addresses for the native SRT/RIST path (same semantics as `quic_addrs`) |
| `public_udp_addr` | (none — manager falls back to `public_quic_addr`'s host + the UDP port) | Publicly-reachable address remote edges dial for the native SRT/RIST path. Advertised to the manager. Unspecified addresses are rejected |
| `tls_cert_path` | (auto-generated) | Path to TLS certificate PEM. Self-signed cert generated if absent |
| `tls_key_path` | (auto-generated) | Path to TLS private key PEM |
| `api_token` | (none; `install-relay.sh` generates one) | Bearer token for REST API auth (32-128 chars). If set, all endpoints except `/health` require `Authorization: Bearer <token>`. Without it a caller on the relay's own host reads every route but the DELETEs, and any other caller only what names no tunnel and no edge — see [REST API](#rest-api) |
| `require_bind_auth` | `false` | Reject binds from edges without a manager-registered HMAC token, on **both** planes — QUIC `TunnelBind` *and* native-UDP `Register`. Recommended `true` for production, but only on a relay driven by a manager that pushes bind secrets: strict mode fails closed for every tunnel with no pushed `authorize_tunnel` entry, so on a manager-less relay it refuses every bind and takes the relay off air. On the native plane the permissive default is worse than on QUIC — an unauthenticated `Register` for an unauthorized tunnel can **move** a slot and redirect live media to the sender (media hijack), not merely join a tunnel |
| `max_connections_per_ip` | `64` | DoS mitigation: max simultaneous QUIC connections per source IP. Excess connections are dropped at handshake. An edge after v0.117.0 can have one for each QUIC tunnel that names this relay, as primary or backup: size it for those that come from one address. The same number caps the native-UDP sessions one IP may create (`server.rs`, `UdpSessionRouter::new`), a `Register` past it is dropped (`relay_dos_suspect`), and an edge after v0.117.0 holds a native session on both of a tunnel's relays while it searches for its peer or stands by on the primary: count native tunnels and relayed bond legs that name this relay, as primary or backup, too. With `require_bind_auth: true` it is also how many binds one IP may have held while a restarted relay waits for its manager to send their tunnels' authorizations again (`docs/ARCHITECTURE.md`, "Binds Held for Their Tokens"); one past it is refused at once, as without the hold (`relay_dos_suspect`) |
| `max_tunnels_per_connection` | `100` | DoS mitigation: max tunnel sides one connection may have bound at a time. Excess `TunnelBind` messages are rejected |
| `logging` | (none) | Optional structured-JSON log shipper for SIEM/NMS pickup. `json_target.kind`: `stdout` / `file` / `syslog`; `format`: `raw` / `splunk` / `dataminer`. Mirrors the edge's shape |
| `manager.enabled` | `false` | Enable outbound WebSocket connection to bilbycast-manager |
| `manager.urls` | — | Ordered list of manager WebSocket URLs (1-16, each `wss://`). Rotates on every WS close |
| `manager.accept_self_signed_cert` | `false` | Accept self-signed TLS from manager (requires `BILBYCAST_ALLOW_INSECURE=1` env var) |
| `manager.cert_fingerprint` | (none) | SHA-256 certificate pin for the manager (hex with colons) |
| `manager.registration_token` | (none) | One-time registration token from manager |

## Viewer Distribution (optional)

Built with `--features viewer-distribution` (the `*-linux-distribution` release
binary), a relay can also reach **browser viewers directly** — a **WHEP SFU**
for sub-second WebRTC plus an **LL-HLS/CMAF origin** for CDN-scale audiences —
with no external streaming server and no ports opened on the edge. The **Cargo
feature** is default-off and hard-isolated from the opaque forwarder — but the
shipped `-distribution` artefact comes up with the subsystem **enabled**:
`DistributionConfig::default()` sets `enabled: true` and `main.rs` reads the
block with `unwrap_or_default()`, so it binds `0.0.0.0:4485` / `[::]:4485`
(signalling + origin) and `:4486` (ingest) with no `distribution` block in
`relay.json` at all. `install-relay.sh` installs that artefact by default; for
the lean forwarder pass `--variant default` at install, or set
`"distribution": { "enabled": false }`.

Point the edge's existing WebRTC (WHIP) output at `http(s)://<relay>/whip/<stream>`,
then share `http(s)://<relay>/watch/<stream>`. Front the HTTP listener (`:4485`)
with a TLS-terminating proxy for the browser secure context. **Upgrade the edges
first**: every edge released through v0.113.0 panics in its WHIP output against
this relay and stops publishing, and in a cascade the upstream relay goes before
the ones that pull from it — see the upgrade order in
[`docs/distribution.md`](docs/distribution.md#upgrade-order-edges-first-then-relays-upstream-first).

`http(s)://<relay>/dvr/<stream>` is the scrub-back player (live, frame jog,
shuttle), and the optional `bilbycast-portal` binary is the sign-in front door
that lands entitled viewers in it — see [`docs/portal.md`](docs/portal.md).

```json
{
  "distribution": {
    "enabled": true,
    "http_addrs": ["0.0.0.0:4485", "[::]:4485"],
    "public_ip": "203.0.113.10",
    "public_base_url": "https://relay.example.com",
    "ingest_addrs": ["0.0.0.0:4486", "[::]:4486"],
    "token_secret": "<64 hex chars: this relay's own key, pushed by the manager>",
    "require_viewer_token": false,
    "require_ingest_token": true,
    "max_viewers_per_ip": 256,
    "origin_window_segments": 8,
    "origin_retention_secs": 60,
    "origin_max_bytes_per_stream": 8589934592,
    "cascade_sources": []
  }
}
```

Scale past one relay with a **cascade** (regional relays pull from an origin via
`cascade_sources`) or by fronting the LL-HLS origin with a CDN. Full reference:
[`docs/distribution.md`](docs/distribution.md) and the
[website guide](https://docs.bilbycast.com/relay/viewer-distribution/).

## CLI Options

```
bilbycast-relay [OPTIONS]

Options:
  -c, --config <PATH>            Path to config file (JSON)
      --quic-addr <ADDR>         Override QUIC listen address (legacy single-address)
      --api-addr <ADDR>          Override API listen address (legacy single-address)
      --quic-addrs <ADDRS>       Override QUIC dual-stack listeners (comma-separated,
                                 e.g. 0.0.0.0:4433,[::]:4433). Takes precedence over --quic-addr
      --api-addrs <ADDRS>        Override API dual-stack listeners (comma-separated).
                                 Takes precedence over --api-addr
      --public-quic-addr <ADDR>  Override the publicly-reachable QUIC address advertised
                                 to remote edges (e.g. relay.example.com:4433)
      --udp-relay-addrs <ADDRS>  Override native SRT/RIST plain-UDP listeners
                                 (comma-separated, e.g. 0.0.0.0:4434,[::]:4434)
      --public-udp-addr <ADDR>   Override the publicly-reachable native SRT/RIST address
                                 advertised to remote edges (e.g. relay.example.com:4434)
      --no-udp-relay             Disable the native SRT/RIST data plane (QUIC tunnels only)
  -h, --help                     Print help
  -V, --version                  Print version
```

## Upgrading

Run `packaging/upgrade-relay.sh` on the relay host. It downloads the latest signed `manifest.json` + `manifest.sig.bundle`, verifies the Sigstore signature against the publishing workflow's identity (auto-installing cosign with checksum verification if missing), pulls the matching arch-specific tarball (x86_64 / aarch64), verifies SHA-256, atomically swaps the binary with a `.previous` backup, restarts the systemd unit, polls `/health`, and **auto-rolls back** to the previous binary on health-check failure.

```bash
sudo ./packaging/upgrade-relay.sh                       # latest stable, default service name
sudo ./packaging/upgrade-relay.sh --dry-run             # download + verify only; print plan
sudo ./packaging/upgrade-relay.sh --target-version 0.8.0   # pin to a specific release tag
```

It writes nothing to `relay.json`; when that file has no `api_token` it says so once the new binary is healthy, with a command that makes one. The opaque forwarder is stateless — a restart drops connected edges, which all reconnect automatically. For zero-disruption upgrades, run multiple relay instances behind a load balancer and roll them through one at a time. A **distribution** relay carries state across the restart: point it at the same `origin_storage_dir` and startup adopts the DVR window already on disk instead of rebuilding it — a fresh or moved directory costs the whole window (see [`docs/distribution.md`](docs/distribution.md) § "A restart keeps the window"). Pass `--help` for every flag.

## REST API

| Endpoint | Auth | Description |
|----------|------|-------------|
| `GET /health` | Public | Health check (always unauthenticated). Includes `udp_sessions_total` / `udp_sessions_active` for the native SRT/RIST plane — `udp_sessions_active` counts the sessions whose two sides have both been heard (a `Register` or media) in the last 16 s and are not both standing by, so a tunnel whose edges moved to its other relay, or that only stands by here, is not counted (up to v0.20.0 it counted every session with both sides latched) — plus a `manager` object (`connected`, `disconnected_secs`, `reconnecting`) when a manager is configured — the only unauthenticated way to alert on a lost manager link. `distribution` reads `"running"` or `"stopped"` on a relay that runs (or ran) the viewer-distribution subsystem, and `udp_relay` reads `"stopped"` once the native-UDP plane has stopped: either one stopping leaves the relay forwarding and `status` at `"ok"`, so alert on these fields, not on the status code. The reason is in the log and the manager's Critical event, not here |
| `GET /metrics` | Token | Prometheus metrics. The relay-wide byte, stream and datagram counters only grow while the relay runs ([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) § Relay-Wide Counters; up to v0.20.0 they fell when a tunnel went). Includes `bilbycast_relay_manager_connected` (gauge, 1 = link up, 0 = down) and `bilbycast_relay_manager_disconnected_seconds` (gauge, 0 while connected), both emitted only when a manager is configured. The per-tunnel series (`bilbycast_relay_tunnel_*`, labelled `tunnel_id`) are left out for a caller off the relay's host when no `api_token` is set |
| `GET /api/v1/tunnels` | Token, or on the host | List active QUIC tunnels, with each edge's post-NAT address |
| `DELETE /api/v1/tunnels/{id}` | Token (required) | Administrative teardown of a QUIC tunnel when the manager is unavailable. **Fail-closed**: returns `403` unless `api_token` is set |
| `GET /api/v1/udp-sessions` | Token, or on the host | List native SRT/RIST plain-UDP relay sessions, with each edge's post-NAT address. `status` goes by which sides have been heard in the last 16 s: `active`, `standby` (both heard, both edges standing by here while their media goes through the tunnel's other relay), `waiting_ingress` / `waiting_egress` (only the side not named heard), `empty` (neither) |
| `DELETE /api/v1/udp-sessions/{id}` | Token (required) | Administrative teardown of a native-UDP session. **Fail-closed** (same as the tunnel DELETE) |
| `GET /api/v1/edges` | Token, or on the host | List connected edges and their addresses |
| `GET /api/v1/stats` | Token | Bandwidth, the QUIC tunnels' relay-wide counters, peaks, uptime |

"Token" auth means `Authorization: Bearer <api_token>` is required when `api_token` is configured (`401` without it), from any caller, on the relay's host too. "Token, or on the host" is the same when `api_token` is configured; the difference is what happens without one. If no `api_token` is set:

- A caller **on the relay's host** — a loopback peer (`127.0.0.0/8`, `::1`) whose request carries none of `Forwarded`, `X-Forwarded-For` or `X-Real-IP` — reads every `GET`.
- **Any other caller** gets only what names no tunnel and no edge: `/health`, `/api/v1/stats`, and `/metrics` without its per-tunnel series. The three listings ("Token, or on the host") refuse it with `403`, because a tunnel id is what a bind or a native-UDP `Register` names and an edge's address is where its media goes. Up to v0.21.0 they answered anyone who reached the port.
- The destructive `DELETE` routes refuse to run (`403`) wherever the caller is — a destructive route must never be reachable unauthenticated.

A reverse proxy on the relay's host connects from loopback for every caller it serves: one that sets a forwarding header is not taken for a local caller, but one that sets none makes everyone it serves local, so put an `api_token` on a relay behind one. A relay with no `api_token` whose API listens beyond loopback (the default `0.0.0.0:4480` / `[::]:4480`) says so at startup in a warning and a Warning `relay_api_token_unset` event ([`docs/events-and-alarms.md`](docs/events-and-alarms.md)); one whose API listens on loopback alone logs a warning that such a proxy passes the listings to everyone it serves, and raises no event. The manager reads none of these routes — it gets the same data over its own link — so a managed relay loses nothing by having one.

## Security

| Layer | Mechanism |
|-------|-----------|
| Transport | TLS 1.3 via QUIC (all edge-relay traffic encrypted) |
| End-to-end | ChaCha20-Poly1305 between edges (relay sees only ciphertext) |
| REST API | Bearer token (`api_token`, generated by the installer); without one, tunnel ids and edge addresses only on the relay's own host |
| Tunnel binding | Optional per-tunnel HMAC-SHA256 bind tokens (managed via manager). Only a connection that has bound a side of a QUIC tunnel can send into it |
| Distribution tokens | Short-lived HMAC tokens verified with this relay's own key, which the manager generates per relay — a token minted for one relay does not verify on another. During the manager's move to per-relay keys the old installation-wide key is also accepted until a deadline (`previous_token_secret` / `previous_token_until`), and every use of it is reported (`legacy_token_accepted`, `distribution.legacy_tokens`) |
| Config read-back | The manager's `get_config` shows every credential the relay holds (API token, registration token, node secret, distribution token keys, cascade upstream tokens, and a credential carried in a manager or cascade URL) as `***REDACTED***` |
| ALPN | `bilbycast-relay` protocol enforced |

## Testing

```bash
cargo test                   # All tests (unit + integration)
cargo test --lib             # Unit tests only
cargo test --test integration # Integration tests only
```

## Licensing

bilbycast-relay is **dual-licensed**:

- **AGPL-3.0-or-later** for open-source users — free for review, private use, and any use where you are comfortable releasing the source of your modifications (and any modified network service built on top of the relay) under AGPL terms. See [LICENSE](LICENSE).
- **Commercial licence** from Softside Tech Pty Ltd for OEMs, hardware integrators, SaaS providers, and commercial customers who need to operate the relay without AGPL § 13's source-release obligation. Contact **contact@bilbycast.com** for terms. See [LICENSE.commercial](LICENSE.commercial).

Contributions are accepted under the Developer Certificate of Origin — see [DCO.md](DCO.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
