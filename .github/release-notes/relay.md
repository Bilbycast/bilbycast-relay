Release of bilbycast-relay version {{VERSION}}.

## Changes

{{CHANGES}}

## Upgrading from v0.21.0 or earlier

<!-- Static text: remove once no supported upgrade starts at v0.21.0 or earlier. -->
- **A stopping relay closes every edge's connection, so edges are back in about a second, not 25.** On SIGTERM (a systemd stop or restart) or SIGINT the relay now closes each edge's QUIC connection with the application close code 2 (`CLOSE_SHUTTING_DOWN`) and the reason `relay shutting down`, refuses new connections, lets the REST API answer what it was asked, and exits 0: as a rule within 2 s, and within 4 s whatever is still running. Up to v0.21.0 SIGTERM killed it with every connection open, and a restarted relay could not tell an edge that its old connection was gone, so each QUIC tunnel through it stayed down until the edges' 25 s idle timeout, even across a quick restart. An edge after v0.118.0 connects to a tunnel's other relay at once, or with one relay to this one a second later; an older edge connects again about a second later, to this relay first. Connections closed this way raise no `Edge disconnected` or `Tunnel down: edge disconnected` event, and a handshake the stop cuts short no `QUIC connection accept failed`. The native-UDP plane needs nothing; viewer distribution closes what it holds within the same bound (below). The manager link stays up through the stop, but refuses a `rotate_secret` that arrives once the stop has begun (`success: false`, so the manager keeps the old secret), since the process may exit before the answer leaves. `bilbycast-portal` also stops on SIGTERM, answering the requests in flight for up to 2 s and exiting 0, where it was killed mid-request.
- **A relay that is killed and started again resets its edges' connections, so they are back at once, not after 25 s.** A relay killed by SIGKILL, the out-of-memory killer or a crash still closes nothing as it goes. But one whose config file holds a node secret (every relay that has registered with a manager) now derives its QUIC stateless-reset and connection-ID keys from that secret and each listener's address, instead of drawing new ones at every start. So the restarted relay answers each edge's next packet with a stateless reset, the connection ends at once, and the edge connects again about a second later. Up to v0.21.0 the edges waited out their 25 s idle timeout after a crash. The same goes for a QUIC ES ingest client of the distribution listener. An edge takes a reset as a lost connection, not as the relay's restart: it connects to the same relay again even when its tunnel has another, and an edge after v0.118.0 does not give itself the 15 s it gives a stopping relay before alarming on a refused bind. A relay with no node secret behaves as before. The keys change, and the next start after the change goes without the reset, when the relay first registers, when the manager rotates its secret, and when a listener moves to another address. The restart onto this release resets nothing, because the binary it replaces drew random keys. Nothing needs upgrading first.
- **A strict relay with a manager now holds a bind it has no tokens for, instead of refusing it, until the manager has had time to send them.** A relay keeps bind tokens in memory only, so after any start, a stop or a crash, it has none until the manager has sent each tunnel's authorization again. With `require_bind_auth: true`, up to v0.21.0, it refused every bind until then, with a Warning `Tunnel bind rejected: invalid token` for each. The 25 s idle timeout used to hide this, and now that edges are back within a second or two (above), most would arrive before their tokens. So a relay with `require_bind_auth: true` and a manager configured now holds such a bind and answers it when the authorization arrives: the tunnel is up within a round trip of it, with no warning, on every edge release. Binds are held from the relay's start until 30 s after it first authenticates with the manager (60 s after the start if it has not). A connection's first bind of a tunnel side is held until then and for 12 s at least, and a bind of a side the connection already had answered for 12 s at most, because an edge from v0.118.0 on gives that one up after 15 s. A bind of a tunnel the relay has tokens for is answered at once, as before, and refused at once if its token is wrong. At most 4096 binds are held on the relay, 16 on one connection and `max_connections_per_ip` from one address. A bind past those is refused at once, as before, with a new Warning `Tunnel bind not held for its tokens: no room` (error code `relay_dos_suspect`, at most one every 10 s). A relay without a manager, or without `require_bind_auth`, holds nothing and behaves as before. A bind whose authorization has not come when its hold ends is refused as before. An edge after v0.118.0 that a stopping relay closed takes a refusal in its first 15 s for the restart and binds again every second; later, or after a reset, it raises its Critical `Tunnel bind rejected by relay` and tries again, as an edge at v0.118.0 does: at once on a tunnel's other relay, or after its doubling wait (1, 2, 4 s and on, to 60 s) with one relay. **An edge up to v0.117.0 does not read the refusal: its tunnel stays `connecting` on this relay, with no event on the edge, until its connection ends (an edge restart, the manager's disconnect of that edge, or this relay's next stop).** That now happens only when the authorization does not come in time: the manager cannot be reached within a minute of the relay's start, the tunnel was deleted while the relay was down, the bind found no room, or a manager up to v0.93.0, which sends a relay its authorizations one at a time, each waiting for the last to be answered, has several hundred tunnels to send over a long round trip (about 500 at 50 ms fill the 30 s). A manager after v0.93.0 sends sixteen at a time. So the edges no longer have to be upgraded before a strict relay is restarted on this release, but upgrade the manager before a strict relay with several hundred tunnels far from it. See [ARCHITECTURE.md § Binds Held for Their Tokens](https://github.com/Bilbycast/bilbycast-relay/blob/main/docs/ARCHITECTURE.md#binds-held-for-their-tokens).
- **Viewer distribution closes its sessions as the relay stops, instead of ending with the process.** On SIGTERM or SIGINT a relay running viewer distribution sends every WHEP viewer, WHIP publisher and cascade pull an RTCP BYE and a DTLS close_notify, closes each QUIC ES ingest connection with code 2 (`CLOSE_SHUTTING_DOWN`) and stops its HTTP listeners, within the same 2 s as the rest of the stop. Up to v0.21.0 a viewer or publisher found out when ICE gave up on the relay, about 30 s later, a cascade's upstream held the pull's slot as long, and an ES ingest waited out its 25 s idle timeout. The stop raises no `Viewer-distribution subsystem stopped` Critical. When distribution stops on its own while the relay runs (a listener that fails, say), its ES ingest connections are closed with code 0 and the reason `distribution stopped`.
- **Upgrade both edges of a two-relay tunnel together.** The move at once to the other relay needs both of the tunnel's edges after v0.118.0. While only one is, a restart of the relay the tunnel is on splits it for about 10 s: the newer edge goes to the other relay at once, the older one dials the relay it was on again and binds there once it is back, and the two meet when the edge that has waited binds the other relay too. A relay up to v0.21.0 sends no close as it stops, so upgrading the edges before the relays avoids the split altogether. A relay that is killed does not split a tunnel: both edges take the reset as a lost connection and come back to it. On a strict relay whose manager cannot be reached they then wait there for their bind's hold to run out, up to 60 s after the relay's start, before an edge from v0.118.0 on moves to the tunnel's other relay.
- **A config save that fails leaves the config file as it was (relay#20).** The relay rewrites its config file (`/etc/bilbycast/relay.json` in a packaged install) at registration, on a secret rotation, after an authentication that settles which secret the manager holds, and on every `configure_distribution` push. It used to truncate the file first, so a write that failed part-way (a full disk, a quota, the file-size limit) left a fragment, and the relay would not start again until the file was repaired by hand. Where the file's directory takes new files, the relay now writes a temporary file beside it and renames it over the file. Where it does not (the packaged `/etc/bilbycast` is root's, and only `relay.json` in it the relay's), or the kernel refuses the rename (`relay.json` bind-mounted on its own into a container, or another user's file in a sticky directory), it first sets aside the room the new contents need and then overwrites the file in place, so running out of space fails before a byte changes. An I/O error or a power loss during that overwrite can still damage the file, and so can running out of space on btrfs or ZFS, where the room set aside does not cover the overwrite. A `configure_distribution` push over a config file the relay cannot re-read no longer writes back the registration token or node secret it started with, which the next restart presented and was refused with: it saves the identity the relay authenticates with now, which also repairs a file left stale by an earlier failed credential save. The `Credential persistence failed` event now names the file (`cannot write <path>: <reason>`), and a config file the relay has to create is readable and writable by its owner only (`0600`). No packaging change.
- **A restarted distribution relay no longer takes the windows it adopts from disk for recent ones (relay#23).** Until its first upload after a restart (a segment or a manifest), an adopted stream's `idle_secs` on `distribution.origin_streams[]`, and the origin's idle sweep, count from when its newest segment on disk was written. Up to v0.21.0 both counted from the restart: for two minutes after every restart the manager took each adopted window for a live stream: one under a name nobody held had that name refused to every group but the relay's owner (`409 stream_unclaimed_live`), and a departed DVR session's leftover window held its name (`409 relay_drop_pending`) until the relay retired it, a full retention and idle grace after the restart. A window already silent past its retention and idle grace is still held until the manager names its per-stream policies or the ten-minute adoption hold runs out, and is retired by the first sweep after that. That age is read off the host's wall clock (the newest segment's modification time), so a clock step between that write and the restart moves a stream's idle time by the step until its first upload. A producer still pushing is unaffected once its first upload after the restart sets the clock to now.
- **The relay still reports WebSocket protocol version 1 to the manager, which is correct.** Managers v0.43.0 to v0.93.0 compared it with their own, the edge's, and raised a Warning `compatibility` ("Node WebSocket protocol version (1) differs from manager (4). Consider upgrading.") at every relay login. That is the manager's mistake, and a manager release after v0.93.0 corrects it. Nothing changes on the relay.
- **No new configuration and no protocol version change.** `TUNNEL_PROTOCOL_VERSION` stays 2: the close code is not a message, and an edge that does not know it takes it as any other close. A held bind is answered with the same messages as before, only later.

## Binaries (static musl — no runtime dependencies)

Two formats per architecture:

### Bare binary (the canonical manual-install URL)
- `bilbycast-relay-x86_64-linux` — Linux x86_64 (amd64)
- `bilbycast-relay-aarch64-linux` — Linux ARM64 (aarch64)

```
curl -fsSL -o bilbycast-relay \
    "https://github.com/Bilbycast/bilbycast-relay/releases/latest/download/bilbycast-relay-$(uname -m)-linux"
chmod +x bilbycast-relay
./bilbycast-relay
```

### Tarball (covered by the signed manifest)
- `bilbycast-relay-x86_64-linux.tar.gz` — the binary, `LICENSE`, `LICENSE.commercial`, `README.md`, `relay-config.example.json` and the systemd unit and sysusers files under `packaging/`, in a directory `bilbycast-relay-{{VERSION}}-x86_64-linux/`
- `bilbycast-relay-aarch64-linux.tar.gz` — the same for aarch64

### Viewer-distribution variant (WHEP SFU + LL-HLS origin)
Adds the optional `viewer-distribution` capability (reach browser
viewers natively — see `docs/distribution.md`). str0m + statically
vendored OpenSSL; still a single static binary. The capability is
**runtime opt-in** via the config `distribution` block, so this
binary behaves as a pure forwarder unless configured.
- `bilbycast-relay-x86_64-linux-distribution` (+ `.tar.gz`)
- `bilbycast-relay-aarch64-linux-distribution` (+ `.tar.gz`)

Each of these tarballs also carries `bilbycast-portal`, the viewer portal that runs beside a distribution relay, with its systemd unit, sysusers file and `portal-config.example.json` (see `docs/portal.md`). The bare binary is the relay alone.

## Verify checksums
```
sha256sum -c bilbycast-relay-x86_64-linux.sha256
sha256sum -c bilbycast-relay-aarch64-linux.sha256
```
Each `.sha256` names its asset by the asset's own file name, so check an asset downloaded under that name, beside its `.sha256` (the command above saves the binary as `bilbycast-relay` instead).

## Upgrading an existing install

Run the bundled upgrade script on the relay host. It downloads the latest signed `manifest.json` + `manifest.sig.bundle`, verifies the Sigstore signature against this workflow's identity, pulls the matching arch-specific tarball, verifies SHA-256, atomically swaps the binary with a `.previous` backup, restarts the systemd unit, polls `/health`, and **auto-rolls back** to the previous binary on a failed health probe.

```
curl -fsSL https://github.com/Bilbycast/bilbycast-relay/releases/latest/download/upgrade-relay.sh \
    | sudo bash
```

The opaque forwarder is stateless — a restart ends every edge's connection, and the edges connect again by themselves (the upgrading sections above say which edges a release needs for that). For zero-disruption upgrades, run multiple relay instances behind a load balancer and roll through them one at a time. Pass `--help` for every flag — including `--target-version`, `--dry-run`, `--no-rollback`, and `--no-verify-cosign` (for air-gapped boxes that can't install cosign).

## Verify Sigstore signature (optional)

Every release ships `manifest.json` + `manifest.sig.bundle`. Operators who want stronger supply-chain guarantees than `sha256sum` alone can verify the signed manifest:
```
cosign verify-blob \
    --bundle manifest.sig.bundle \
    --certificate-identity-regexp '^https://github\.com/Bilbycast/bilbycast-relay/\.github/workflows/nightly-release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    manifest.json
```
The manifest then carries the SHA-256 of each tarball, the same value as its `.tar.gz.sha256`. The bare binaries are not in it; each is the same file as the `bilbycast-relay` inside its tarball.
