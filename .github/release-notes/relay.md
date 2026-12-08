Release of bilbycast-relay version {{VERSION}}.

## Changes

{{CHANGES}}

## Upgrading from v0.21.0 or earlier

<!-- Static text: remove once no supported upgrade starts at v0.21.0 or earlier. -->
- **A stopping relay closes every edge's connection, so edges are back in about a second, not 25.** On SIGTERM (a systemd stop or restart) or SIGINT the relay now closes each edge's QUIC connection with the application close code 2 (`CLOSE_SHUTTING_DOWN`) and the reason `relay shutting down`, refuses new connections, lets the REST API answer what it was asked, and exits 0: as a rule within 2 s, and within 4 s whatever is still running. Up to v0.21.0 SIGTERM killed it with every connection open, and since a restarted relay cannot tell an edge that its old connection is gone, each QUIC tunnel through it stayed down until the edges' 25 s idle timeout, even across a quick restart. An edge after v0.118.0 connects to a tunnel's other relay at once, or with one relay to this one a second later; an older edge connects again about a second later, to this relay first. Connections closed this way raise no `Edge disconnected` or `Tunnel down: edge disconnected` event, and a handshake the stop cuts short no `QUIC connection accept failed`. The native-UDP plane needs nothing, and viewer-distribution sessions still end with the process. The manager link stays up through the stop, but refuses a `rotate_secret` that arrives once the stop has begun (`success: false`, so the manager keeps the old secret), since the process may exit before the answer leaves. `bilbycast-portal` also stops on SIGTERM, answering the requests in flight for up to 2 s and exiting 0, where it was killed mid-request.
- **With `require_bind_auth: true`, upgrade every edge that carries QUIC relay tunnels past v0.117.0 before restarting a relay on this release.** A restarted strict relay refuses each tunnel's bind until the manager has sent that tunnel's authorization again, which it does one tunnel at a time once the relay's link to it is up, and raises a Warning `Tunnel bind rejected: invalid token` for each bind it refuses. The 25 s idle timeout used to hide this; now edges are usually back before their tokens. For 15 s after the close, an edge after v0.118.0 takes the refusal for the restart and binds again every second, so it is up within a second of its token. An edge at v0.118.0 raises its Critical `Tunnel bind rejected by relay` and tries again, at once on a tunnel's other relay, or after its doubling wait (1, 2, 4 s and on, to 60 s) with one relay. **An edge up to v0.117.0 does not read the refusal: its tunnel stays `connecting` on this relay, with no event on the edge, until its connection ends (an edge restart, the manager's disconnect of that edge, or this relay's next stop).** Hence the order: managers, then edges, then relays. The restart that upgrades the relay is no more exposed than before, because the binary it stops is the older one, which closes nothing; every restart after it is. See [ARCHITECTURE.md § Stopping](https://github.com/Bilbycast/bilbycast-relay/blob/main/docs/ARCHITECTURE.md#stopping).
- **Upgrade both edges of a two-relay tunnel together.** The move at once to the other relay needs both of the tunnel's edges after v0.118.0. While only one is, a restart of the relay the tunnel is on splits it for about 10 s: the newer edge goes to the other relay at once, the older one dials the relay it was on again and binds there once it is back, and the two meet when the edge that has waited binds the other relay too. A relay up to v0.21.0 sends no close as it stops, so upgrading the edges before the relays avoids the split altogether.
- **A config save that fails leaves the config file as it was (relay#20).** The relay rewrites its config file (`/etc/bilbycast/relay.json` in a packaged install) at registration, on a secret rotation, after an authentication that settles which secret the manager holds, and on every `configure_distribution` push. It used to truncate the file first, so a write that failed part-way (a full disk, a quota, the file-size limit) left a fragment, and the relay would not start again until the file was repaired by hand. Where the file's directory takes new files, the relay now writes a temporary file beside it and renames it over the file. Where it does not (the packaged `/etc/bilbycast` is root's, and only `relay.json` in it the relay's), or the kernel refuses the rename (`relay.json` bind-mounted on its own into a container, or another user's file in a sticky directory), it first sets aside the room the new contents need and then overwrites the file in place, so running out of space fails before a byte changes. An I/O error or a power loss during that overwrite can still damage the file, and so can running out of space on btrfs or ZFS, where the room set aside does not cover the overwrite. A `configure_distribution` push over a config file the relay cannot re-read no longer writes back the registration token or node secret it started with, which the next restart presented and was refused with: it saves the identity the relay authenticates with now, which also repairs a file left stale by an earlier failed credential save. The `Credential persistence failed` event now names the file (`cannot write <path>: <reason>`), and a config file the relay has to create is readable and writable by its owner only (`0600`). No packaging change.
- **A restarted distribution relay no longer takes the windows it adopts from disk for recent ones (relay#23).** Until its first upload after a restart (a segment or a manifest), an adopted stream's `idle_secs` on `distribution.origin_streams[]`, and the origin's idle sweep, count from when its newest segment on disk was written. Up to v0.21.0 both counted from the restart: for two minutes after every restart the manager took each adopted window for a live stream: one under a name nobody held had that name refused to every group but the relay's owner (`409 stream_unclaimed_live`), and a departed DVR session's leftover window held its name (`409 relay_drop_pending`) until the relay retired it, a full retention and idle grace after the restart. A window already silent past its retention and idle grace is still held until the manager names its per-stream policies or the ten-minute adoption hold runs out, and is retired by the first sweep after that. That age is read off the host's wall clock (the newest segment's modification time), so a clock step between that write and the restart moves a stream's idle time by the step until its first upload. A producer still pushing is unaffected once its first upload after the restart sets the clock to now.
- **No new configuration and no protocol version change.** `TUNNEL_PROTOCOL_VERSION` stays 2: the close code is not a message, and an edge that does not know it takes it as any other close.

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

The opaque forwarder is stateless — a restart closes every edge's connection, and the edges connect again by themselves (on a relay with `require_bind_auth: true`, only edges after v0.117.0 do: see [ARCHITECTURE.md § Stopping](https://github.com/Bilbycast/bilbycast-relay/blob/main/docs/ARCHITECTURE.md#stopping)). For zero-disruption upgrades, run multiple relay instances behind a load balancer and roll through them one at a time. Pass `--help` for every flag — including `--target-version`, `--dry-run`, `--no-rollback`, and `--no-verify-cosign` (for air-gapped boxes that can't install cosign).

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
