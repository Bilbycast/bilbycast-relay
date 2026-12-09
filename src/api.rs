// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! REST API for relay health, status, and tunnel monitoring.
//!
//! With `api_token` configured, every route except `/health` needs
//! `Authorization: Bearer <token>`. Without one, a caller on the relay's own
//! host reads every route, and any other caller only what names no tunnel and
//! no edge: `/health`, `/api/v1/stats`, and `/metrics` without its per-tunnel
//! series. The tunnel, native-UDP session and edge listings refuse it with
//! `403`. Up to v0.21.0 they answered anyone who reached the port. The two
//! DELETEs need the token wherever the caller is.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Extension, Json, Router};
use serde::Serialize;
use uuid::Uuid;

use crate::session::SessionContext;
use crate::stats::{ManagerLinkStatus, RelayStats};
use crate::tunnel_router::TunnelInfo;

pub struct ApiState {
    pub ctx: Arc<SessionContext>,
    pub relay_stats: Arc<RelayStats>,
    /// Optional Bearer token for API authentication.
    pub api_token: Option<String>,
}

/// What a caller may read, decided by [`auth_middleware`] and put on the
/// request for the routes behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sight {
    /// Every route: a caller that showed the `api_token`, or, with none
    /// configured, one on the relay's own host.
    Full,
    /// What names no tunnel and no edge: any other caller of a relay with no
    /// `api_token`. A tunnel id is what a bind or a native-UDP `Register`
    /// names, and an edge's address is where its media goes.
    Aggregates,
}

/// Request headers by which a proxy says whom it forwards for.
const FORWARDED_HEADERS: [&str; 3] = ["forwarded", "x-forwarded-for", "x-real-ip"];

/// Is the request from a caller on the relay's own host: a loopback peer that
/// does not say it forwards for someone else?
///
/// A reverse proxy on this host connects from loopback for every caller it
/// serves; one that names them in a [`FORWARDED_HEADERS`] header is not taken
/// for a local caller, but one that names nobody makes everyone it serves
/// local, so a relay behind such a proxy needs an `api_token`. A request with
/// no peer address (a router served other than by [`serve`]) is not local.
fn from_this_host(request: &Request) -> bool {
    let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
        return false;
    };
    peer.ip().to_canonical().is_loopback()
        && !FORWARDED_HEADERS.iter().any(|name| request.headers().contains_key(*name))
}

/// Checks the Bearer token on every route except `/health` when one is
/// configured, and puts the caller's [`Sight`] on the request.
async fn auth_middleware(
    State(state): State<Arc<ApiState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let sight = match state.api_token {
        None if from_this_host(&request) => Sight::Full,
        None => Sight::Aggregates,
        Some(ref expected_token) => {
            // Extract Bearer token from Authorization header
            let provided_token = request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|h| h.strip_prefix("Bearer "))
                .unwrap_or("");
            if !crate::util::constant_time_eq(provided_token.as_bytes(), expected_token.as_bytes()) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "Unauthorized — valid Bearer token required"})),
                )
                    .into_response();
            }
            Sight::Full
        }
    };
    request.extensions_mut().insert(sight);
    next.run(request).await
}

/// Refuses the listings, which name tunnels and edges, to a caller that may
/// read only aggregates. Behind [`auth_middleware`], which decides that.
async fn listings_need_full_sight(request: Request, next: Next) -> Response {
    if request.extensions().get::<Sight>() != Some(&Sight::Full) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "tunnel, session and edge listings answer only on the relay's own host \
                          unless api_token is configured"
            })),
        )
            .into_response();
    }
    next.run(request).await
}

pub fn create_router(state: Arc<ApiState>) -> Router {
    // /health is always public
    let public = Router::new().route("/health", get(health));

    // Every route that names a tunnel or an edge. A route layer, not a layer:
    // `layer` would wrap this router's fallback too, which the merges below
    // make the whole API's, and refuse every unknown path as a listing.
    let listings = Router::new()
        .route("/api/v1/tunnels", get(list_tunnels))
        .route("/api/v1/udp-sessions", get(list_udp_sessions))
        .route("/api/v1/edges", get(list_edges))
        .route_layer(middleware::from_fn(listings_need_full_sight));

    // All other routes require auth (if api_token is configured)
    let authenticated = Router::new()
        .route("/metrics", get(prometheus_metrics))
        .route("/api/v1/tunnels/{id}", delete(delete_tunnel))
        .route("/api/v1/udp-sessions/{id}", delete(delete_udp_session))
        .route("/api/v1/stats", get(relay_stats))
        .merge(listings)
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware));

    public.merge(authenticated).with_state(state)
}

/// Serve the REST API on `listener` until `stopped` resolves. Every request
/// carries the caller's address, by which [`auth_middleware`] tells a caller
/// on this host from any other.
pub async fn serve(
    listener: tokio::net::TcpListener,
    router: Router,
    stopped: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(stopped)
        .await
}

// ── /health ──

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    uptime_secs: u64,
    connected_edges: usize,
    total_tunnels: usize,
    active_tunnels: usize,
    /// Native plain-UDP relay sessions (SRT/RIST without QUIC).
    udp_sessions_total: usize,
    /// Those with both sides heard in the last 16 s and not both standing by
    /// (`UdpSessionRouter::active_count`); up to v0.20.0, both sides latched.
    udp_sessions_active: usize,
    /// Manager-link state. Omitted when no manager is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    manager: Option<ManagerLinkStatus>,
    /// `"running"` while the viewer-distribution subsystem publishes
    /// telemetry, `"stopped"` once it has stopped (relay#15 — the relay keeps
    /// forwarding). Omitted when distribution is not running and never ran.
    /// The reason is in the log and the manager event, not on this
    /// unauthenticated endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    distribution: Option<&'static str>,
    /// `"stopped"` once the native-UDP plane has stopped; omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_relay: Option<&'static str>,
}

async fn health(State(state): State<Arc<ApiState>>) -> Json<HealthResponse> {
    let (total, active) = state.ctx.router.counts();
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        uptime_secs: state.relay_stats.uptime_secs(),
        connected_edges: state.ctx.edge_connections.len(),
        total_tunnels: total,
        active_tunnels: active,
        udp_sessions_total: state.ctx.udp_sessions.count(),
        udp_sessions_active: state.ctx.udp_sessions.active_count(),
        manager: state.relay_stats.manager_link_status(),
        distribution: if state.relay_stats.distribution_stopped().is_some() {
            Some("stopped")
        } else if state.relay_stats.distribution_snapshot().is_some() {
            Some("running")
        } else {
            None
        },
        udp_relay: state.relay_stats.udp_relay_stopped().map(|_| "stopped"),
    })
}

// ── /api/v1/stats ──

#[derive(Serialize)]
struct RelayStatsResponse {
    uptime_secs: u64,
    connected_edges: usize,
    total_tunnels: usize,
    active_tunnels: usize,
    total_bytes_ingress: u64,
    total_bytes_egress: u64,
    total_bytes_forwarded: u64,
    total_bandwidth_bps: u64,
    total_tcp_streams: u64,
    active_tcp_streams: u64,
    total_udp_datagrams: u64,
    peak_tunnels: u64,
    peak_edges: u64,
    connections_total: u64,
    /// Manager-link state. Omitted when no manager is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    manager: Option<ManagerLinkStatus>,
}

async fn relay_stats(State(state): State<Arc<ApiState>>) -> Json<RelayStatsResponse> {
    let tunnel_infos = state.ctx.router.list_tunnels();
    let (total_tunnels, active_tunnels) = state.ctx.router.counts();
    let connected_edges = state.ctx.edge_connections.len();

    let totals = state.ctx.router.totals();

    // Update peaks
    state
        .relay_stats
        .update_peaks(active_tunnels as u64, connected_edges as u64);

    let total_forwarded = totals.bytes_forwarded();
    let bandwidth_bps = state.relay_stats.compute_bandwidth_bps(total_forwarded);

    Json(RelayStatsResponse {
        uptime_secs: state.relay_stats.uptime_secs(),
        connected_edges,
        total_tunnels,
        active_tunnels,
        total_bytes_ingress: totals.bytes_ingress,
        total_bytes_egress: totals.bytes_egress,
        total_bytes_forwarded: total_forwarded,
        total_bandwidth_bps: bandwidth_bps,
        total_tcp_streams: totals.tcp_streams_total,
        active_tcp_streams: active_tcp_streams(&tunnel_infos),
        total_udp_datagrams: totals.udp_datagrams_total,
        peak_tunnels: state.relay_stats.peak_tunnels.load(Ordering::Relaxed),
        peak_edges: state.relay_stats.peak_edges.load(Ordering::Relaxed),
        connections_total: state.relay_stats.connections_total.load(Ordering::Relaxed),
        manager: state.relay_stats.manager_link_status(),
    })
}

// ── /api/v1/tunnels ──

#[derive(Serialize)]
struct TunnelsResponse {
    tunnels: Vec<TunnelInfo>,
}

async fn list_tunnels(State(state): State<Arc<ApiState>>) -> Json<TunnelsResponse> {
    Json(TunnelsResponse {
        tunnels: state.ctx.router.list_tunnels(),
    })
}

// ── DELETE /api/v1/tunnels/{id} ──

/// `DELETE /api/v1/tunnels/{id}` — administrative escape hatch to tear down a
/// tunnel directly on the relay, for when the manager (the normal cleanup path
/// over the WS control channel) is unavailable.
///
/// **Fail-closed:** this destructive route only works when `api_token` is
/// configured. With no token `auth_middleware` checks no credential, and an
/// open DELETE would let anyone who reaches the API port tear down tunnels —
/// every process on the relay's host included, which the listings do answer —
/// so it returns `403` when no token is set. When a token *is* set the
/// middleware has already verified the Bearer token before this handler runs.
///
/// Force-removes the live tunnel entry (so it stops showing in
/// `waiting_ingress` / forwarding). Its edges are told, and bind it again if
/// they still have it configured. With `require_bind_auth` the bind
/// authorization is **revoked** first, so that bind is refused until the
/// manager authorizes the tunnel again. Without it the authorization stays:
/// it is what refuses anyone else, and revoking it would let them in instead.
async fn delete_tunnel(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    // Refuse destructive mutation on an unauthenticated API.
    if state.api_token.is_none() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "tunnel deletion requires api_token to be configured"
            })),
        )
            .into_response();
    }

    // Tunnel IDs must be valid UUIDs (per the relay's tunnel-isolation rule).
    let tunnel_id: Uuid = match id.parse() {
        Ok(u) => u,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!("invalid tunnel id (must be a UUID): {e}")
                })),
            )
                .into_response();
        }
    };

    // Block re-bind first, then drop the live entry.
    if state.ctx.router.requires_bind_auth() {
        state.ctx.router.revoke_tunnel(&tunnel_id);
    }
    match state.ctx.router.force_remove_tunnel(&tunnel_id) {
        Some(affected) => {
            let peers_notified = affected.len();
            let reason = "tunnel deleted via relay REST API";
            crate::session::notify_removed(&state.ctx, affected, tunnel_id, reason).await;
            tracing::info!("REST: deleted tunnel '{tunnel_id}' ({peers_notified} peer(s) notified)");
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "deleted": true,
                    "tunnel_id": tunnel_id.to_string(),
                    "peers_notified": peers_notified,
                })),
            )
                .into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("tunnel '{tunnel_id}' not found") })),
        )
            .into_response(),
    }
}

// ── /api/v1/udp-sessions (native SRT/RIST over relay, no QUIC) ──

#[derive(Serialize)]
struct UdpSessionsResponse {
    sessions: Vec<crate::udp_relay::UdpSessionInfo>,
}

async fn list_udp_sessions(State(state): State<Arc<ApiState>>) -> Json<UdpSessionsResponse> {
    Json(UdpSessionsResponse {
        sessions: state.ctx.udp_sessions.list(),
    })
}

/// `DELETE /api/v1/udp-sessions/{id}` — administrative teardown of a native-UDP
/// relay session. Fail-closed (requires `api_token`), mirroring `delete_tunnel`.
async fn delete_udp_session(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if state.api_token.is_none() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "session deletion requires api_token to be configured"
            })),
        )
            .into_response();
    }
    let tunnel_id: Uuid = match id.parse() {
        Ok(u) => u,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!("invalid session id (must be a UUID): {e}")
                })),
            )
                .into_response();
        }
    };
    if state.ctx.udp_sessions.remove(&tunnel_id) {
        tracing::info!("REST: deleted native-UDP session '{tunnel_id}'");
        (
            StatusCode::OK,
            Json(serde_json::json!({ "deleted": true, "tunnel_id": tunnel_id.to_string() })),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("session '{tunnel_id}' not found") })),
        )
            .into_response()
    }
}

// ── /api/v1/edges ──

#[derive(Serialize)]
struct EdgeInfo {
    edge_id: String,
    remote_addr: String,
}

#[derive(Serialize)]
struct EdgesResponse {
    edges: Vec<EdgeInfo>,
}

async fn list_edges(State(state): State<Arc<ApiState>>) -> Json<EdgesResponse> {
    let edges: Vec<EdgeInfo> = state
        .ctx
        .edge_connections
        .iter()
        .map(|entry| EdgeInfo {
            edge_id: entry.key().clone(),
            remote_addr: entry.value().remote_address().to_string(),
        })
        .collect();
    Json(EdgesResponse { edges })
}

// ── /metrics (Prometheus) ──

/// `GET /metrics`. A caller with [`Sight::Aggregates`] gets every series
/// except the per-tunnel ones, which are labelled with tunnel ids.
pub(crate) async fn prometheus_metrics(
    State(state): State<Arc<ApiState>>,
    Extension(sight): Extension<Sight>,
) -> impl IntoResponse {
    use std::fmt::Write;
    let mut out = String::with_capacity(8192);

    let version = env!("CARGO_PKG_VERSION");
    let uptime = state.relay_stats.uptime_secs();
    let edges_connected = state.ctx.edge_connections.len();
    let (total_tunnels, active_tunnels) = state.ctx.router.counts();
    let tunnels = state.ctx.router.list_tunnels();
    let totals = state.ctx.router.totals();

    // Update peaks
    state
        .relay_stats
        .update_peaks(active_tunnels as u64, edges_connected as u64);

    let total_forwarded = totals.bytes_forwarded();

    // ── Relay-level metrics ──

    let _ = writeln!(out, "# HELP bilbycast_relay_info Relay server information.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_info gauge");
    let _ = writeln!(out, "bilbycast_relay_info{{version=\"{version}\"}} 1");
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_uptime_seconds Relay uptime in seconds.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_uptime_seconds gauge");
    let _ = writeln!(out, "bilbycast_relay_uptime_seconds {uptime}");
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_edges_connected Number of connected edge nodes.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_edges_connected gauge");
    let _ = writeln!(out, "bilbycast_relay_edges_connected {edges_connected}");
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_tunnels_total Total number of tunnels (active + pending).");
    let _ = writeln!(out, "# TYPE bilbycast_relay_tunnels_total gauge");
    let _ = writeln!(out, "bilbycast_relay_tunnels_total {total_tunnels}");
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_tunnels_active Number of active tunnels.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_tunnels_active gauge");
    let _ = writeln!(out, "bilbycast_relay_tunnels_active {active_tunnels}");
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_bytes_forwarded_total Total bytes forwarded (ingress + egress) across all tunnels.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_bytes_forwarded_total counter");
    let _ = writeln!(out, "bilbycast_relay_bytes_forwarded_total {total_forwarded}");
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_bytes_ingress_total Total bytes received from ingress edges.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_bytes_ingress_total counter");
    let _ = writeln!(out, "bilbycast_relay_bytes_ingress_total {}", totals.bytes_ingress);
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_bytes_egress_total Total bytes sent to egress edges.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_bytes_egress_total counter");
    let _ = writeln!(out, "bilbycast_relay_bytes_egress_total {}", totals.bytes_egress);
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_tcp_streams_total Total TCP streams forwarded.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_tcp_streams_total counter");
    let _ = writeln!(out, "bilbycast_relay_tcp_streams_total {}", totals.tcp_streams_total);
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_tcp_streams_active Currently active TCP streams being forwarded.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_tcp_streams_active gauge");
    let _ = writeln!(out, "bilbycast_relay_tcp_streams_active {}", active_tcp_streams(&tunnels));
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_udp_datagrams_total Total UDP datagrams forwarded.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_udp_datagrams_total counter");
    let _ = writeln!(out, "bilbycast_relay_udp_datagrams_total {}", totals.udp_datagrams_total);
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_connections_total Total QUIC connections accepted since startup.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_connections_total counter");
    let _ = writeln!(out, "bilbycast_relay_connections_total {}", state.relay_stats.connections_total.load(Ordering::Relaxed));
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_peak_tunnels Peak number of simultaneous active tunnels.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_peak_tunnels gauge");
    let _ = writeln!(out, "bilbycast_relay_peak_tunnels {}", state.relay_stats.peak_tunnels.load(Ordering::Relaxed));
    let _ = writeln!(out);

    let _ = writeln!(out, "# HELP bilbycast_relay_peak_edges Peak number of simultaneous connected edges.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_peak_edges gauge");
    let _ = writeln!(out, "bilbycast_relay_peak_edges {}", state.relay_stats.peak_edges.load(Ordering::Relaxed));
    let _ = writeln!(out);

    // ── Native plain-UDP relay (SRT/RIST without QUIC) ──
    let udp_sessions = state.ctx.udp_sessions.list();
    let udp_active = udp_sessions.iter().filter(|s| s.status == "active").count();
    let udp_totals = state.ctx.udp_sessions.totals();
    let _ = writeln!(out, "# HELP bilbycast_relay_udp_sessions_total Native plain-UDP relay sessions (active, standby, waiting and empty).");
    let _ = writeln!(out, "# TYPE bilbycast_relay_udp_sessions_total gauge");
    let _ = writeln!(out, "bilbycast_relay_udp_sessions_total {}", udp_sessions.len());
    let _ = writeln!(out);
    let _ = writeln!(out, "# HELP bilbycast_relay_udp_sessions_active Native plain-UDP relay sessions with both sides heard in the last 16 s, not both standing by.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_udp_sessions_active gauge");
    let _ = writeln!(out, "bilbycast_relay_udp_sessions_active {udp_active}");
    let _ = writeln!(out);
    let _ = writeln!(out, "# HELP bilbycast_relay_udp_bytes_forwarded_total Total bytes forwarded over the native plain-UDP relay.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_udp_bytes_forwarded_total counter");
    let _ = writeln!(out, "bilbycast_relay_udp_bytes_forwarded_total {}", udp_totals.bytes_forwarded());
    let _ = writeln!(out);
    let _ = writeln!(out, "# HELP bilbycast_relay_udp_datagrams_forwarded_total Total datagrams forwarded over the native plain-UDP relay.");
    let _ = writeln!(out, "# TYPE bilbycast_relay_udp_datagrams_forwarded_total counter");
    let _ = writeln!(out, "bilbycast_relay_udp_datagrams_forwarded_total {}", udp_totals.udp_datagrams_total);
    let _ = writeln!(out);

    // ── Viewer distribution (WHEP SFU + LL-HLS origin) ──
    //
    // Emitted only once the subsystem has published a sample, so a relay built
    // without `viewer-distribution` (or with it disabled) exposes nothing here.
    // A relay is headless — `offpath_sessions` in particular has no other local
    // channel, and it is the one counter an operator needs when a viewer goes
    // black because the WebRTC ingress source pin refused their new IP.
    if let Some(d) = state.relay_stats.distribution_snapshot() {
        let _ = writeln!(out, "# HELP bilbycast_relay_distribution_streams Streams currently published to the distribution hub.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_distribution_streams gauge");
        let _ = writeln!(out, "bilbycast_relay_distribution_streams {}", d.streams);
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_distribution_viewers Connected WHEP viewers across all streams.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_distribution_viewers gauge");
        let _ = writeln!(out, "bilbycast_relay_distribution_viewers {}", d.viewers);
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_distribution_bytes_out_total Media bytes fanned out to viewers.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_distribution_bytes_out_total counter");
        let _ = writeln!(out, "bilbycast_relay_distribution_bytes_out_total {}", d.bytes_out);
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_distribution_origin_bytes Bytes held in the LL-HLS origin cache.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_distribution_origin_bytes gauge");
        let _ = writeln!(out, "bilbycast_relay_distribution_origin_bytes {}", d.origin_bytes);
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_distribution_offpath_sessions Viewer sessions that had a datagram refused by the WebRTC ingress source pin (spoofed ICE reflection attempt, or a viewer whose IP changed mid-session). Counted once per session.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_distribution_offpath_sessions counter");
        let _ = writeln!(out, "bilbycast_relay_distribution_offpath_sessions {}", d.offpath_sessions);
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_distribution_other_path_datagrams_total Datagrams the WebRTC ingress source pin dropped from another of a peer's paths (an address named in its SDP, seen before DTLS completed, or advertised by the session) inside the grace after it armed, which raise no alarm. Past the grace such a datagram is off-path.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_distribution_other_path_datagrams_total counter");
        let _ = writeln!(out, "bilbycast_relay_distribution_other_path_datagrams_total {}", d.other_path_datagrams);
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_distribution_superseded_frames_total Frames live ingests published while a newer ingest held their stream, dropped. Non-zero while two publishers push one stream id; the older takes the stream back when the newer ends.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_distribution_superseded_frames_total counter");
        let _ = writeln!(out, "bilbycast_relay_distribution_superseded_frames_total {}", d.superseded_frames);
        let _ = writeln!(out);
    }

    // Manager-link state (local observability only). Emitted when a
    // manager is configured: 1 = WS link up, 0 = down/reconnecting.
    if let Some(link) = state.relay_stats.manager_link_status() {
        let _ = writeln!(out, "# HELP bilbycast_relay_manager_connected Whether the manager WebSocket link is currently up (1) or down (0).");
        let _ = writeln!(out, "# TYPE bilbycast_relay_manager_connected gauge");
        let _ = writeln!(out, "bilbycast_relay_manager_connected {}", if link.connected { 1 } else { 0 });
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_manager_disconnected_seconds Seconds since the manager link went down (0 while connected).");
        let _ = writeln!(out, "# TYPE bilbycast_relay_manager_disconnected_seconds gauge");
        let _ = writeln!(out, "bilbycast_relay_manager_disconnected_seconds {}", link.disconnected_secs);
        let _ = writeln!(out);
    }

    // ── Per-tunnel metrics ──

    if sight == Sight::Aggregates {
        let _ = writeln!(
            out,
            "# Per-tunnel series are left out: this relay has no api_token, and they name its \
             tunnels to callers off its host."
        );
    } else if !tunnels.is_empty() {
        let _ = writeln!(out, "# HELP bilbycast_relay_tunnel_bytes_ingress Total bytes received for a tunnel.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_tunnel_bytes_ingress counter");
        for t in &tunnels {
            let _ = writeln!(
                out,
                "bilbycast_relay_tunnel_bytes_ingress{{tunnel_id=\"{}\",protocol=\"{}\"}} {}",
                t.tunnel_id, t.protocol, t.stats.bytes_ingress
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_tunnel_bytes_egress Total bytes sent for a tunnel.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_tunnel_bytes_egress counter");
        for t in &tunnels {
            let _ = writeln!(
                out,
                "bilbycast_relay_tunnel_bytes_egress{{tunnel_id=\"{}\",protocol=\"{}\"}} {}",
                t.tunnel_id, t.protocol, t.stats.bytes_egress
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_tunnel_tcp_streams_total Total TCP streams forwarded for a tunnel.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_tunnel_tcp_streams_total counter");
        for t in &tunnels {
            let _ = writeln!(
                out,
                "bilbycast_relay_tunnel_tcp_streams_total{{tunnel_id=\"{}\",protocol=\"{}\"}} {}",
                t.tunnel_id, t.protocol, t.stats.tcp_streams_total
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_tunnel_tcp_streams_active Currently active TCP streams for a tunnel.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_tunnel_tcp_streams_active gauge");
        for t in &tunnels {
            let _ = writeln!(
                out,
                "bilbycast_relay_tunnel_tcp_streams_active{{tunnel_id=\"{}\",protocol=\"{}\"}} {}",
                t.tunnel_id, t.protocol, t.stats.tcp_streams_active
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_tunnel_udp_datagrams_total Total UDP datagrams forwarded for a tunnel.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_tunnel_udp_datagrams_total counter");
        for t in &tunnels {
            let _ = writeln!(
                out,
                "bilbycast_relay_tunnel_udp_datagrams_total{{tunnel_id=\"{}\",protocol=\"{}\"}} {}",
                t.tunnel_id, t.protocol, t.stats.udp_datagrams_total
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "# HELP bilbycast_relay_tunnel_uptime_seconds Tunnel uptime in seconds.");
        let _ = writeln!(out, "# TYPE bilbycast_relay_tunnel_uptime_seconds gauge");
        for t in &tunnels {
            let _ = writeln!(
                out,
                "bilbycast_relay_tunnel_uptime_seconds{{tunnel_id=\"{}\",protocol=\"{}\"}} {}",
                t.tunnel_id, t.protocol, t.stats.uptime_secs
            );
        }
        let _ = writeln!(out);
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    (StatusCode::OK, headers, out)
}

// ── Helpers ──

/// TCP streams open now, on the tunnels held now.
fn active_tcp_streams(tunnels: &[TunnelInfo]) -> u64 {
    tunnels.iter().map(|t| t.stats.tcp_streams_active).sum()
}

#[cfg(test)]
mod tests {
    //! Who reads what. A tunnel id and an edge's address go to a caller that
    //! showed the `api_token`, or, with none configured, to one on the relay's
    //! own host, and to nobody else.
    use super::*;
    use crate::protocol::{
        EdgeMessage, RelayMessage, TunnelDirection, TunnelProtocol, read_message, write_message,
    };
    use crate::session::test_relay::{edge, relayed, start_relay};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TOKEN: &str = "test-api-token-0123456789abcdef0123456789";
    const OFF_HOST: &str = "203.0.113.9:40000";
    const NATIVE_EDGE: &str = "198.51.100.7:5000";

    /// What the relay holds that names tunnels and edges: a QUIC tunnel one
    /// edge has bound (and that edge's connection), and a native-UDP session.
    struct Held {
        ctx: Arc<SessionContext>,
        quic_tunnel: Uuid,
        edge_addr: SocketAddr,
        native_tunnel: Uuid,
        /// The edge, and its control stream: the relay forgets it at its end.
        _edge: (quinn::Endpoint, quinn::Connection, quinn::SendStream, quinn::RecvStream),
    }

    impl Held {
        /// Everything a listing or the per-tunnel series names.
        fn names(&self) -> [String; 4] {
            [
                self.quic_tunnel.to_string(),
                self.edge_addr.to_string(),
                self.native_tunnel.to_string(),
                NATIVE_EDGE.to_string(),
            ]
        }
    }

    async fn held() -> Held {
        let (relay, cert, ctx) = start_relay();
        let (endpoint, connection, mut send, mut recv) = edge(relay, &cert, 100).await;
        let quic_tunnel = Uuid::new_v4();
        let bind = EdgeMessage::TunnelBind {
            tunnel_id: quic_tunnel,
            direction: TunnelDirection::Ingress,
            protocol: TunnelProtocol::Udp,
            bind_token: None,
        };
        write_message(&mut send, &bind).await.unwrap();
        let waiting: RelayMessage = read_message(&mut recv).await.unwrap();
        assert!(matches!(waiting, RelayMessage::TunnelWaiting { .. }), "{waiting:?}");
        let (_, edge_addr) = relayed(&ctx, &connection);

        let native_tunnel = Uuid::new_v4();
        let native_edge: SocketAddr = NATIVE_EDGE.parse().unwrap();
        ctx.udp_sessions.latch(native_tunnel, TunnelDirection::Ingress, native_edge, 0, false, None, None);
        assert_eq!(ctx.udp_sessions.list().len(), 1);

        Held { ctx, quic_tunnel, edge_addr, native_tunnel, _edge: (endpoint, connection, send, recv) }
    }

    /// The REST API of `ctx` on loopback. With `peer`, every request appears to
    /// come from there, as from a caller off the relay's host.
    async fn serve_api(ctx: &Arc<SessionContext>, api_token: Option<&str>, peer: Option<&str>) -> SocketAddr {
        let mut router = create_router(Arc::new(ApiState {
            ctx: ctx.clone(),
            relay_stats: ctx.relay_stats.clone(),
            api_token: api_token.map(str::to_string),
        }));
        if let Some(peer) = peer {
            let peer: SocketAddr = peer.parse().unwrap();
            // Outermost, so it runs before `auth_middleware`, which reads it.
            router = router.layer(middleware::from_fn(move |mut request: Request, next: Next| async move {
                request.extensions_mut().insert(ConnectInfo(peer));
                next.run(request).await
            }));
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, router, std::future::pending()));
        addr
    }

    /// The status and body of `method path`, with `headers` (whole lines).
    async fn ask(api: SocketAddr, method: &str, path: &str, headers: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(api).await.unwrap();
        let request = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{headers}\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let status = response[9..12].parse().unwrap();
        (status, response.split_once("\r\n\r\n").unwrap().1.to_string())
    }

    const LISTINGS: [&str; 3] = ["/api/v1/tunnels", "/api/v1/udp-sessions", "/api/v1/edges"];

    /// Each listing answers a caller on the relay's host, and between them
    /// they name every tunnel and edge, which the per-tunnel series label too.
    async fn reads_everything(api: SocketAddr, held: &Held, headers: &str) {
        let mut listed = String::new();
        for path in LISTINGS {
            let (status, body) = ask(api, "GET", path, headers).await;
            assert_eq!(status, 200, "{path}: {body}");
            listed += &body;
        }
        for name in held.names() {
            assert!(listed.contains(&name), "{name} not listed: {listed}");
        }
        let (status, metrics) = ask(api, "GET", "/metrics", headers).await;
        assert_eq!(status, 200, "{metrics}");
        assert!(metrics.contains(&format!("tunnel_id=\"{}\"", held.quic_tunnel)), "{metrics}");
    }

    /// Nothing that names a tunnel or an edge reaches the caller, and what
    /// names neither still does.
    async fn reads_aggregates(api: SocketAddr, held: &Held, headers: &str) {
        let mut answered = String::new();
        for path in LISTINGS {
            let (status, body) = ask(api, "GET", path, headers).await;
            assert_eq!(status, 403, "{path}: {body}");
            answered += &body;
        }
        for path in ["/metrics", "/api/v1/stats", "/health"] {
            let (status, body) = ask(api, "GET", path, headers).await;
            assert_eq!(status, 200, "{path}: {body}");
            answered += &body;
        }
        for name in held.names() {
            assert!(!answered.contains(&name), "{name} reached the caller: {answered}");
        }
        let (_, metrics) = ask(api, "GET", "/metrics", headers).await;
        assert!(metrics.contains("\nbilbycast_relay_tunnels_total 1\n"), "{metrics}");
        assert!(metrics.contains("\nbilbycast_relay_udp_sessions_total 1\n"), "{metrics}");
        assert!(!metrics.contains("bilbycast_relay_tunnel_bytes_ingress"), "{metrics}");
        // A path the API does not have is not found, not a refused listing.
        for path in ["/", "/api/v1/tunnel", "/api/v1/stats/"] {
            let (status, body) = ask(api, "GET", path, headers).await;
            assert_eq!(status, 404, "{path}: {body}");
        }
    }

    /// Without an `api_token` the listings answer a caller on the relay's host
    /// and refuse any other, which still gets every aggregate. Up to v0.21.0
    /// they answered anyone who reached the port.
    #[tokio::test]
    async fn without_a_token_tunnels_and_edges_are_named_only_on_the_relay_host() {
        let held = held().await;

        let local = serve_api(&held.ctx, None, None).await;
        reads_everything(local, &held, "").await;

        let off_host = serve_api(&held.ctx, None, Some(OFF_HOST)).await;
        reads_aggregates(off_host, &held, "").await;

        // A proxy on the host connects from loopback for whoever it serves.
        for header in [
            "X-Forwarded-For: 203.0.113.9\r\n",
            "Forwarded: for=203.0.113.9\r\n",
            "X-Real-IP: 203.0.113.9\r\n",
        ] {
            reads_aggregates(local, &held, header).await;
        }

        // The DELETEs need the token wherever the caller is, as before.
        let path = format!("/api/v1/tunnels/{}", held.quic_tunnel);
        assert_eq!(ask(local, "DELETE", &path, "").await.0, 403);
        let path = format!("/api/v1/udp-sessions/{}", held.native_tunnel);
        assert_eq!(ask(local, "DELETE", &path, "").await.0, 403);
        assert_eq!(held.ctx.router.counts().0, 1);
        assert_eq!(held.ctx.udp_sessions.list().len(), 1);
    }

    /// With an `api_token` every caller needs it, on the host or off it, and
    /// one that shows it reads everything from anywhere.
    #[tokio::test]
    async fn with_a_token_every_caller_shows_it_and_reads_everything() {
        let held = held().await;
        let bearer = format!("Authorization: Bearer {TOKEN}\r\n");
        for peer in [None, Some(OFF_HOST)] {
            let api = serve_api(&held.ctx, Some(TOKEN), peer).await;
            for path in LISTINGS.iter().chain(&["/metrics", "/api/v1/stats"]) {
                let (status, body) = ask(api, "GET", path, "").await;
                assert_eq!(status, 401, "{path}: {body}");
            }
            assert_eq!(ask(api, "GET", "/health", "").await.0, 200);
            reads_everything(api, &held, &bearer).await;
        }
    }

    /// A caller is on the relay's host when its peer is loopback, in either
    /// family or IPv4-mapped, and it is not a proxy forwarding for another.
    #[test]
    fn a_caller_is_on_this_host_from_loopback_and_not_through_a_proxy() {
        let request = |peer: Option<&str>, header: Option<&str>| {
            let mut builder = Request::builder().uri("/");
            if let Some(peer) = peer {
                builder = builder.extension(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
            }
            if let Some(header) = header {
                builder = builder.header(header, "203.0.113.9");
            }
            builder.body(axum::body::Body::empty()).unwrap()
        };
        for peer in ["127.0.0.1:1", "127.8.9.10:1", "[::1]:1", "[::ffff:127.0.0.1]:1"] {
            assert!(from_this_host(&request(Some(peer), None)), "{peer}");
            for header in FORWARDED_HEADERS {
                assert!(!from_this_host(&request(Some(peer), Some(header))), "{peer} {header}");
            }
        }
        for peer in ["192.0.2.1:1", "[2001:db8::1]:1", "[::ffff:192.0.2.1]:1", "0.0.0.0:1"] {
            assert!(!from_this_host(&request(Some(peer), None)), "{peer}");
        }
        assert!(!from_this_host(&request(None, None)), "no peer address");
    }
}
