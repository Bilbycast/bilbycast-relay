// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;

use bilbycast_relay::build_tcp_listener;
use bilbycast_relay::config::RelayConfig;
use bilbycast_relay::distribution_control::{DistributionControl, RuntimeDistConfig};
use bilbycast_relay::stats::RelayStats;
use bilbycast_relay::{api, manager, observability, server, shutdown, supervise, udp_relay};
#[cfg(feature = "viewer-distribution")]
use bilbycast_relay::distribution;

#[derive(Parser)]
#[command(name = "bilbycast-relay", about = "QUIC relay server for bilbycast IP tunneling", version)]
struct Cli {
    /// Path to config file (JSON). Optional — relay can run with defaults.
    #[arg(short, long)]
    config: Option<String>,

    /// Override QUIC listen address (legacy single-address override).
    /// Use `--quic-addrs` for dual-stack / multi-listener overrides.
    #[arg(long)]
    quic_addr: Option<String>,

    /// Override API listen address (legacy single-address override).
    /// Use `--api-addrs` for dual-stack / multi-listener overrides.
    #[arg(long)]
    api_addr: Option<String>,

    /// Override QUIC dual-stack listener addresses (comma-separated, e.g.
    /// `0.0.0.0:4433,[::]:4433`). When set, takes precedence over
    /// `--quic-addr` and the config file. v6 entries get
    /// `IPV6_V6ONLY=1` so they coexist with v4 listeners on the same port.
    #[arg(long)]
    quic_addrs: Option<String>,

    /// Override REST API dual-stack listener addresses (comma-separated, e.g.
    /// `0.0.0.0:4480,[::]:4480`). When set, takes precedence over
    /// `--api-addr` and the config file.
    #[arg(long)]
    api_addrs: Option<String>,

    /// Override the publicly-reachable QUIC address advertised to remote
    /// edges via the manager (e.g. `54.1.2.3:4433` or
    /// `relay.example.com:4433`). This is what edges dial; distinct from
    /// the bind list above. Unspecified addresses (`0.0.0.0`, `[::]`)
    /// are rejected.
    #[arg(long)]
    public_quic_addr: Option<String>,

    /// Override the plain-UDP relay (native SRT/RIST, no QUIC) listener
    /// addresses (comma-separated, e.g. `0.0.0.0:4434,[::]:4434`).
    #[arg(long)]
    udp_relay_addrs: Option<String>,

    /// Override the publicly-reachable plain-UDP relay address advertised to
    /// remote edges for the native SRT/RIST path (e.g. `54.1.2.3:4434`).
    #[arg(long)]
    public_udp_addr: Option<String>,

    /// Disable the plain-UDP relay data plane (native SRT/RIST over relay).
    /// The relay then carries QUIC tunnels only.
    #[arg(long)]
    no_udp_relay: bool,
}

/// Not `#[tokio::main]`, whose runtime waits without limit for a blocking task
/// in flight as the process exits ([`shutdown::run`]).
fn main() -> Result<()> {
    shutdown::run(relay())
}

async fn relay() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bilbycast_relay=info".into()),
        )
        .init();

    let cli = Cli::parse();

    // Load config (optional — defaults used if no config file)
    let mut config = if let Some(ref config_path) = cli.config {
        if std::path::Path::new(config_path).exists() {
            let data = std::fs::read_to_string(config_path)
                .with_context(|| format!("failed to read config: {config_path}"))?;
            serde_json::from_str::<RelayConfig>(&data)
                .with_context(|| format!("failed to parse config: {config_path}"))?
        } else {
            tracing::warn!("Config file '{config_path}' not found, using defaults");
            RelayConfig::default()
        }
    } else {
        RelayConfig::default()
    };

    // CLI overrides
    if let Some(addr) = cli.quic_addr {
        config.quic_addr = addr;
    }
    if let Some(addr) = cli.api_addr {
        config.api_addr = addr;
    }
    if let Some(raw) = cli.quic_addrs {
        let entries: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        config.quic_addrs = Some(entries);
    }
    if let Some(raw) = cli.api_addrs {
        let entries: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        config.api_addrs = Some(entries);
    }
    if let Some(addr) = cli.public_quic_addr {
        config.public_quic_addr = Some(addr);
    }
    if let Some(raw) = cli.udp_relay_addrs {
        let entries: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        config.udp_relay_addrs = Some(entries);
    }
    if let Some(addr) = cli.public_udp_addr {
        config.public_udp_addr = Some(addr);
    }
    if cli.no_udp_relay {
        config.udp_relay_enabled = false;
    }

    config.validate()?;

    tracing::info!("bilbycast-relay v{}", env!("CARGO_PKG_VERSION"));

    // From here SIGTERM (systemd's stop) and SIGINT run the shutdown at the end
    // of this function rather than kill the relay where it stands.
    let asked_to_stop = shutdown::listen().context("cannot listen for SIGTERM / SIGINT")?;
    // What every server below hears when the relay stops.
    let (stop, stop_rx) = tokio::sync::watch::channel(false);

    // Create shared state
    let relay_stats = Arc::new(RelayStats::new());
    let (mut event_sender, event_rx) = manager::event_channel();

    // Optional structured-JSON log shipper. Mirrors the edge: installed
    // before any clone, all clones inherit the value.
    if let Some(ref logging_cfg) = config.logging {
        let relay_id = config
            .manager
            .as_ref()
            .and_then(|m| m.node_id.clone())
            .unwrap_or_else(|| "unknown".to_string());
        match observability::JsonLogShipper::from_config(
            logging_cfg,
            relay_id,
            env!("CARGO_PKG_VERSION"),
        ) {
            Ok(Some(shipper)) => {
                tracing::info!("structured-JSON log shipper enabled");
                event_sender.set_log_shipper(shipper);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!("failed to start structured-JSON log shipper: {e:#}");
            }
        }
    }

    let ctx = server::create_session_context(
        relay_stats.clone(),
        event_sender.clone(),
        config.require_bind_auth,
        config.max_connections_per_ip,
        config.max_tunnels_per_connection,
    );

    // Start REST API. Without an api_token, callers off the relay's host get
    // no tunnel id and no edge address (`api.rs`); say so where they can reach
    // it, in the log and on the manager's Events page. On loopback alone every
    // caller is on the host, a reverse proxy here that names nobody it
    // forwards for included, so that case is logged too.
    if config.api_token.is_none() {
        let beyond_loopback = config.api_addrs_beyond_loopback();
        if beyond_loopback.is_empty() {
            tracing::warn!(
                "No api_token configured and the REST API listens only on loopback: every process \
                 on this host reads the tunnel, native-UDP session and edge listings, and so does \
                 everyone a reverse proxy here serves when it sets no Forwarded, X-Forwarded-For \
                 or X-Real-IP header. Set api_token (32-128 characters) behind such a proxy."
            );
        } else {
            tracing::warn!(
                "No api_token configured and the REST API listens beyond loopback ({}): callers \
                 off this host get /health, /api/v1/stats and /metrics without its per-tunnel \
                 series, and are refused the tunnel, native-UDP session and edge listings. Set \
                 api_token (32-128 characters) to read those from elsewhere.",
                beyond_loopback.join(", ")
            );
            event_sender.emit_with_details(
                manager::events::EventSeverity::Warning,
                manager::events::category::MANAGER,
                "REST API has no api_token: its tunnel and edge listings answer only on the relay's host",
                serde_json::json!({
                    "error_code": "relay_api_token_unset",
                    "api_addrs": beyond_loopback,
                }),
            );
        }
    }
    if !config.require_bind_auth {
        tracing::warn!(
            "require_bind_auth=false — tunnels without a pre-registered authorize_tunnel \
             entry accept unauthenticated binds (backwards-compatible mode). Set \
             require_bind_auth=true for fail-closed bind authentication."
        );
        // The native-UDP plane's consequence is strictly worse than the QUIC
        // plane's and deserves saying out loud. On QUIC, an unauthenticated
        // bind lets a stranger *join* a tunnel. On the native-UDP plane the
        // rendezvous latch turns a source address into a send target, so an
        // unauthenticated Register can *move* a slot — the contribution feed
        // stops reaching the real receiver and is delivered to whoever sent
        // the datagram. A tunnel id is not a secret to rely on: up to v0.21.0
        // GET /api/v1/udp-sessions listed every one to anyone who reached the
        // REST port of a relay with no api_token, and it still does to every
        // process on the relay's host.
        //
        // SCOPE — the qualifier the neighbouring line above already carries
        // applies here too, and dropping it would make this warning false for
        // most managed operators. `TunnelRouter::verify_bind_token` returns
        // `!require_bind_auth` ONLY for a tunnel with no `authorize_tunnel`
        // entry; where an entry exists the exact HMAC is still required, even
        // in permissive mode. The manager pushes one for every relay-mode
        // tunnel it creates, so the genuinely exposed cases are narrower: a
        // relay run with no manager at all (all three testbed relay configs —
        // relay.json, relay-bondtest.json AND relay-distribution.json, the
        // last of which omits `udp_relay_enabled` and so gets the `true`
        // default), a tunnel whose authorize push failed, and the window after
        // a relay restart before the manager re-pushes (`authorized_tokens` is
        // an in-memory DashMap, wiped on restart, while edges re-Register
        // every ~5 s).
        //
        // A slot that is currently carrying media is held down (see
        // udp_relay::SLOT_TAKEOVER_GRACE_MS), which blunts the live hijack —
        // but a slot that has gone quiet, or has not yet carried media, is
        // still first-come-first-served without bind auth.
        if config.native_plane_accepts_unauthenticated() {
            tracing::warn!(
                "require_bind_auth=false AND the native-UDP relay plane is enabled — for any \
                 tunnel the manager has NOT pre-authorized (no authorize_tunnel entry: a relay \
                 run without a manager, a tunnel whose authorize push failed, or the window \
                 after a relay restart before the manager re-pushes), an unauthenticated \
                 Register on that plane can MOVE a tunnel slot and redirect live media to the \
                 sender (media hijack), not merely join a tunnel as on QUIC. Tunnels that DO \
                 carry a pushed authorize_tunnel entry still require the exact HMAC. \
                 Remedies: set require_bind_auth=true — but ONLY on a relay driven by a manager \
                 that pushes bind secrets, because strict mode fails closed for every tunnel \
                 with no pushed authorize_tunnel entry on BOTH planes (QUIC TunnelBind and \
                 native Register), so on a manager-less relay it refuses every bind and takes \
                 the relay off air; or disable the native plane with `udp_relay_enabled: false` \
                 in the relay config (or `--no-udp-relay` on the command line)."
            );
            // A relay is headless — journald is not where an operator looks.
            // Put the posture on the manager's Events page too. Purely
            // additive on an existing message type: no wire change, and the
            // event channel is a bounded mpsc already alive here (drained once
            // the manager client starts), so this cannot block startup.
            event_sender.emit_with_details(
                manager::events::EventSeverity::Warning,
                manager::events::category::TUNNEL,
                "Native-UDP plane accepts unauthenticated registers",
                serde_json::json!({
                    "error_code": "relay_native_plane_unauthenticated",
                    "require_bind_auth": false,
                    "udp_relay_enabled": true,
                }),
            );
        }
    }
    let api_state = Arc::new(api::ApiState {
        ctx: ctx.clone(),
        relay_stats: relay_stats.clone(),
        api_token: config.api_token.clone(),
    });
    let api_router = api::create_router(api_state);
    let api_entries = config.effective_api_addrs();
    if api_entries.is_empty() {
        anyhow::bail!("REST API address list resolved to empty");
    }
    let mut api_addrs: Vec<std::net::SocketAddr> = Vec::with_capacity(api_entries.len());
    for raw in &api_entries {
        let addr: std::net::SocketAddr = raw
            .parse()
            .with_context(|| format!("invalid REST API bind address '{raw}'"))?;
        api_addrs.push(addr);
    }

    let api_stop = stop_rx.clone();
    let mut api_handle = tokio::spawn(async move {
        let mut listeners: Vec<(std::net::SocketAddr, tokio::net::TcpListener)> = Vec::new();
        for addr in &api_addrs {
            match build_tcp_listener(*addr) {
                Ok(listener) => {
                    tracing::info!("REST API listening on {addr}");
                    listeners.push((*addr, listener));
                }
                Err(e) => {
                    tracing::error!("Failed to bind REST API on {addr}: {e}");
                }
            }
        }
        if listeners.is_empty() {
            tracing::error!("No REST API listeners could be bound — aborting");
            return;
        }
        let mut set: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        for (addr, listener) in listeners {
            let router = api_router.clone();
            let stopped = shutdown::stopped(api_stop.clone());
            set.spawn(async move {
                if let Err(e) = api::serve(listener, router, stopped).await {
                    tracing::error!("REST API on {addr}: {e}");
                }
            });
        }
        // First listener to exit collapses the whole REST API task;
        // dropping the JoinSet aborts the rest. When the relay stops, each
        // answers what it has been asked first.
        let _ = set.join_next().await;
        if *api_stop.borrow() {
            while set.join_next().await.is_some() {}
        }
    });

    // Build the shared distribution runtime-config control up front, so the
    // manager client can apply `configure_distribution` pushes onto the same
    // cell the subsystem (below) reads live. Present only on a distribution
    // build (feature on) where the role isn't opted out (`enabled: false`).
    // `enabled` defaults true, so a `-distribution` binary comes up as a
    // distribution node with no config edits and the manager configures it.
    let distribution_control: Option<Arc<DistributionControl>> = {
        let dcfg = config.distribution.clone().unwrap_or_default();
        if cfg!(feature = "viewer-distribution") && dcfg.enabled {
            let public_ip = dcfg.public_ip_parsed();
            let rt = RuntimeDistConfig::from_config(&dcfg, public_ip);
            Some(DistributionControl::new(rt, dcfg.cascade_sources.clone()))
        } else {
            None
        }
    };

    // Start manager client if configured
    let config_path = cli.config.clone().unwrap_or_default();
    let manager_handle = if let Some(ref mgr_config) = config.manager {
        if mgr_config.enabled {
            tracing::info!(
                "Manager client enabled, connecting to {} URL(s): {}",
                mgr_config.urls.len(),
                mgr_config.urls.join(", ")
            );
            // It holds no bind tokens until the manager has sent them again:
            // binds wait for them a while rather than be refused.
            if config.require_bind_auth {
                ctx.router.expect_tokens_from_manager();
                tracing::info!(
                    "require_bind_auth=true — until the manager has sent each tunnel's \
                     authorization again, a bind of a tunnel without one is held for it: \
                     until {:?} after the relay authenticates with the manager ({:?} after \
                     its start if it does not), and {:?} at most for a bind of a side its \
                     connection has had answered",
                    bilbycast_relay::bind_hold::AFTER_MANAGER,
                    bilbycast_relay::bind_hold::BEFORE_MANAGER,
                    bilbycast_relay::bind_hold::HOLD
                );
            }
            Some(manager::client::start_manager_client(
                mgr_config.clone(),
                ctx.clone(),
                relay_stats.clone(),
                config.clone(),
                std::path::PathBuf::from(&config_path),
                event_rx,
                event_sender.clone(),
                distribution_control.clone(),
            ))
        } else {
            None
        }
    } else {
        None
    };

    // Start QUIC server (runs until the relay stops, and closes every edge's
    // connection before it returns)
    let mut quic_handle = tokio::spawn({
        let config = config.clone();
        let ctx = ctx.clone();
        let stopped = shutdown::stopped(stop_rx.clone());
        async move {
            match server::QuicServer::bind(&config) {
                Ok(quic) => quic.run(ctx, stopped).await,
                Err(e) => tracing::error!("QUIC server error: {e:#}"),
            }
        }
    });

    // Start the plain-UDP relay data plane (native SRT/RIST, no QUIC) unless
    // disabled. A listener that cannot bind is skipped; if none binds the
    // supervisor records it, retries the bind with backoff, and the relay
    // continues QUIC-only meanwhile (relay#15) — it must never take the
    // forwarder down with it.
    if config.udp_relay_enabled {
        supervise::supervise_udp_relay(
            udp_relay::bind_udp_relay,
            config.clone(),
            ctx.clone(),
            relay_stats.clone(),
            event_sender.clone(),
        );
    } else {
        tracing::info!("native-UDP relay disabled by config");
    }

    // Start the viewer-distribution subsystem (WHEP SFU + LL-HLS origin) when
    // compiled in AND enabled in config. Isolated behind the feature so a
    // plain opaque-forwarder build carries none of it.
    //
    // A failure here costs distribution and nothing else: the watcher logs
    // it, withdraws the subsystem's capabilities and raises a Critical event,
    // and the forwarder keeps running (relay#15).
    //
    // The relay's stop cancels it (below), and it then closes what it holds.
    #[cfg(feature = "viewer-distribution")]
    let distribution = distribution_control.clone().map(|control| {
        let dist_cfg = config.distribution.clone().unwrap_or_default();
        let hub = Arc::new(distribution::hub::DistributionHub::new());
        let cancel = tokio_util::sync::CancellationToken::new();
        let events = event_sender.clone();
        let dist_stats = relay_stats.clone();
        let keys = server::EndpointKeys::of(&config);
        tracing::info!("viewer-distribution subsystem enabled");
        let run = cancel.clone();
        let handle = tokio::spawn(async move {
            distribution::run_distribution(dist_cfg, control, hub, run, events, dist_stats, keys)
                .await
        });
        let watcher = supervise::watch_distribution(
            handle,
            stop_rx.clone(),
            relay_stats.clone(),
            event_sender.clone(),
        );
        (cancel, watcher)
    });

    #[cfg(not(feature = "viewer-distribution"))]
    if config.distribution.as_ref().map(|d| d.enabled).unwrap_or(false) {
        tracing::warn!(
            "config has distribution.enabled=true but this binary was built WITHOUT the \
             `viewer-distribution` feature — the subsystem will NOT start. Rebuild with \
             `--features viewer-distribution` to enable it."
        );
    }

    // Wait for any to finish. Only these end the process: the forwarder, the
    // REST API, the manager link and a shutdown signal. The optional
    // subsystems are watched above instead — their ending is recorded and
    // reported, never fatal (relay#15).
    tokio::select! {
        _ = &mut api_handle => tracing::info!("API server stopped"),
        _ = &mut quic_handle => tracing::info!("QUIC server stopped"),
        _ = async {
            if let Some(h) = manager_handle {
                let _ = h.await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {
            tracing::info!("Manager client stopped");
        }
        signal = asked_to_stop => {
            tracing::info!("Received {signal}, shutting down");
        }
    }

    // Stop, whatever ended the relay: every edge's QUIC connection is closed
    // with `CLOSE_SHUTTING_DOWN`, so that the edge connects again — to the
    // tunnel's other relay at once, if it has one, or to this one a second
    // later — and the REST API answers what it has been asked. Bounded by
    // `shutdown::GRACE`, well inside the unit's `TimeoutStopSec`, and the
    // runtime after it by `shutdown::RUNTIME_GRACE`. The native-UDP plane
    // needs nothing: an edge's next Register is refused while the relay is
    // down, which brings the ones after it forward. The manager link is not
    // stopped, but from here it refuses `rotate_secret`: the process may exit
    // before a rotation's answer leaves. Said here, and not only by the QUIC
    // server as it closes, so that holds whatever ended the relay.
    //
    // Viewer distribution, when it runs, closes what it holds in the same
    // bound: its WebRTC sessions with a DTLS close_notify, so that players
    // and publishers come back at once rather than when ICE gives up on them;
    // its QUIC ES ingest connections with `CLOSE_SHUTTING_DOWN`; and its HTTP
    // listeners stop accepting and answer what they have been asked. Its
    // watcher, told by `stop` that the relay is stopping, raises nothing.
    ctx.set_stopping();
    stop.send_replace(true);
    #[cfg(feature = "viewer-distribution")]
    let distribution = distribution.map(|(cancel, watcher)| {
        cancel.cancel();
        watcher
    });
    let stopped = async {
        if !quic_handle.is_finished() {
            let _ = quic_handle.await;
        }
        if !api_handle.is_finished() {
            let _ = api_handle.await;
        }
        #[cfg(feature = "viewer-distribution")]
        if let Some(watcher) = distribution {
            let _ = watcher.await;
        }
    };
    // A second past the QUIC server's own bound, as a backstop.
    let limit = shutdown::GRACE + std::time::Duration::from_secs(1);
    if tokio::time::timeout(limit, stopped).await.is_err() {
        tracing::info!("still stopping after {limit:?}, exiting anyway");
    }

    Ok(())
}
