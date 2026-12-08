// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The portal over real HTTP, against a stub manager.
//!
//! The unit tests in `portal::tests` pin the identification decision. These
//! pin the things only a real request can be wrong about: whether the peer
//! address reaches the handler at all (it does not, without
//! `into_make_service_with_connect_info`), which URL the manager is called on,
//! whether the service token is actually attached, and which of the manager's
//! answers reach the viewer unchanged.
//!
//! The stub records what it was asked, so a call that goes to the wrong path or
//! arrives without a bearer fails here rather than at deployment.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{Query, State},
    http::HeaderMap,
    routing::{get, post},
};
use bilbycast_relay::portal::{self, PortalConfig, PortalState};
use serde::Deserialize;

const SERVICE_TOKEN: &str = "portal-service-token";

#[derive(Default)]
struct Seen {
    /// Every (path, authorization, query-or-body) the manager was asked.
    calls: Vec<(String, String, String)>,
    /// What the next mint should answer with.
    mint_status: u16,
    /// What the next heartbeat should answer with, and whether it lands.
    beat_status: u16,
    beat_held: bool,
}

type Recorder = Arc<Mutex<Seen>>;

#[derive(Deserialize)]
struct StreamsQuery {
    username: String,
    #[serde(rename = "for")]
    purpose: Option<String>,
}

async fn stub_streams(
    State(rec): State<Recorder>,
    headers: HeaderMap,
    Query(q): Query<StreamsQuery>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // The purpose is part of the recorded path, so a test can tell the
    // watch list from the upcoming list.
    let path = match &q.purpose {
        Some(p) => format!("/api/v1/dvr/portal/streams?for={p}"),
        None => "/api/v1/dvr/portal/streams".into(),
    };
    rec.lock().unwrap().calls.push((path, auth, q.username.clone()));

    // As `dump_portal_contract` prints it: under its own key, a name and a
    // start, nothing that would open the feed.
    if q.purpose.as_deref() == Some("upcoming") {
        let upcoming = match q.username.as_str() {
            "a.smith" => serde_json::json!([
                { "session_id": "s2", "name": "Next match",
                  "starts_at": "2026-10-25T08:35:00Z" }
            ]),
            // A manager too old to know the question answers it as the
            // default: live feeds, under `streams`. Each carries a start
            // time, so a portal that read `streams` as upcoming would list
            // it rather than fail to parse it — the test can tell the keys
            // being kept apart from the answer being misread.
            "old.manager" => {
                return Json(serde_json::json!({ "streams": [
                    { "session_id": "s1", "name": "Match feed",
                      "stream_id": "match-feed", "state": "active", "relay_node_id": "n1",
                      "starts_at": "2026-10-25T08:35:00Z" }
                ]}))
                .into_response();
            }
            "broken.upcoming" => {
                return Json(serde_json::json!({ "upcoming": "not a list" })).into_response();
            }
            // Refused, with a list in the body all the same, so a portal that
            // read past the status would show it.
            "failing.upcoming" => {
                return (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "database error", "upcoming": [
                        { "session_id": "s2", "name": "Next match",
                          "starts_at": "2026-10-25T08:35:00Z" }
                    ]})),
                )
                    .into_response();
            }
            _ => serde_json::json!([]),
        };
        return Json(serde_json::json!({ "upcoming": upcoming })).into_response();
    }

    // The field set here is not invented: it is what
    // `manager-core`'s `dump_portal_contract` test prints, which is the
    // manager's own serialiser rather than a transcription of it. The portal
    // lives in a different repo and cannot import that type, so this is the
    // seam where a fixture would otherwise drift in silence.
    //
    // Only `a.smith` and the users whose upcoming list goes wrong have
    // anything; anyone else gets an empty list, which is what the real
    // manager does for an unknown username.
    let live = matches!(
        q.username.as_str(),
        "a.smith" | "old.manager" | "broken.upcoming" | "failing.upcoming"
    );
    let streams = if live {
        serde_json::json!([
            { "session_id": "s1", "name": "Match feed",
              "stream_id": "match-feed", "state": "active", "relay_node_id": "n1" }
        ])
    } else {
        serde_json::json!([])
    };
    Json(serde_json::json!({ "streams": streams })).into_response()
}

async fn stub_token(
    State(rec): State<Recorder>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let status = {
        let mut g = rec.lock().unwrap();
        g.calls
            .push(("/api/v1/dvr/portal/token".into(), auth, body.clone()));
        g.mint_status
    };
    if status == 403 {
        return (
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "not available to this user" })),
        )
            .into_response();
    }
    Json(serde_json::json!({
        "watch_url": "https://relay.example/dvr/match-feed?token=1800000000.match-feed,match-feed-proxy.abc",
        "expires_in_secs": 10_800,
        "stream_id": "match-feed",
        "name": "Match feed",
    }))
    .into_response()
}

async fn stub_heartbeat(
    State(rec): State<Recorder>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let (status, held) = {
        let mut g = rec.lock().unwrap();
        g.calls
            .push(("/api/v1/dvr/portal/heartbeat".into(), auth, body.clone()));
        (g.beat_status, g.beat_held)
    };
    if status != 200 {
        return (
            axum::http::StatusCode::from_u16(status).unwrap(),
            Json(serde_json::json!({ "error": "refused" })),
        )
            .into_response();
    }
    // The manager's real reply is `{held, next_beat_secs}`. The extra fields
    // are not something it sends today; they stand in for whatever it might
    // add later, to pin that the portal projects rather than forwards.
    Json(serde_json::json!({
        "held": held,
        "next_beat_secs": 60,
        "session_id": "s1",
        "displaced_ip": "203.0.113.9",
    }))
    .into_response()
}

/// Bring up a stub manager and a portal pointed at it. Returns the portal's
/// base URL and the recorder.
async fn harness() -> (String, Recorder) {
    harness_trusting(&["127.0.0.1"]).await
}

/// The same, with a player origin allow-listed, so `/api/renew` is reachable.
async fn harness_with_player_origin(origin: &str) -> (String, Recorder) {
    harness_cfg(&["127.0.0.1"], &[origin]).await
}

/// The same, with the trusted-proxy list under the test's control — the one
/// thing that decides whether a username header means anything.
async fn harness_trusting(trusted: &[&str]) -> (String, Recorder) {
    harness_cfg(trusted, &[]).await
}

async fn harness_cfg(trusted: &[&str], player_origins: &[&str]) -> (String, Recorder) {
    let rec: Recorder = Arc::new(Mutex::new(Seen {
        calls: Vec::new(),
        mint_status: 200,
        beat_status: 200,
        beat_held: true,
    }));

    let manager = Router::new()
        .route("/api/v1/dvr/portal/streams", get(stub_streams))
        .route("/api/v1/dvr/portal/token", post(stub_token))
        .route("/api/v1/dvr/portal/heartbeat", post(stub_heartbeat))
        .with_state(rec.clone());
    let ml = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let maddr = ml.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ml, manager).await;
    });

    let mut cfg = PortalConfig {
        listen_addr: "127.0.0.1:0".into(),
        manager_url: format!("http://{maddr}"),
        manager_token: SERVICE_TOKEN.into(),
        username_header: "remote-user".into(),
        trusted_proxies: trusted.iter().map(|s| s.parse().unwrap()).collect(),
        player_origins: player_origins.iter().map(|s| (*s).to_string()).collect(),
        accounts: None,
        mail: None,
        logout_url: Some("https://auth.example/logout".into()),
    };
    cfg.normalise();

    let state = portal_state(cfg);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let paddr = pl.local_addr().unwrap();
    let app = portal::router(state).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(pl, app).await;
    });

    (format!("http://{paddr}"), rec)
}

/// The portal as the binary builds it, clients included, so every test here
/// runs through the same client policy production does — no redirect
/// followed, the same deadlines.
fn portal_state(cfg: PortalConfig) -> PortalState {
    let clients = portal::clients::Clients::build().unwrap();
    PortalState {
        cfg: Arc::new(cfg),
        http: clients.http,
        media: clients.media,
        last_beat_answer: Default::default(),
        links: Default::default(),
    }
}

/// `reqwest` is built with `rustls-no-provider`, so a client built without an
/// installed provider panics at the first request rather than failing to
/// compile. The portal's own clients carry a finished TLS config and need
/// none; the bare client below, which stands in for a browser, does.
fn install_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn client() -> reqwest::Client {
    install_provider();
    reqwest::Client::new()
}

/// A browser that stops at the redirect instead of following it — the test
/// cares that the button sends somebody to Authelia, not that the host exists.
fn client_no_redirect() -> reqwest::Client {
    install_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// The body a browser sends when the page's button is pressed: the hidden
/// field's value, read out of the HTML and form-urlencoded. The field holds
/// `[A-Za-z0-9-._~]` and `%XX` escapes only, so encoding it touches nothing but
/// the `%`.
fn form_body_from(page: &str) -> String {
    let (_, rest) = page
        .split_once("name=\"u\" value=\"")
        .expect("the page has no hidden field");
    let (value, _) = rest.split_once('"').unwrap();
    assert!(
        !value.contains('&'),
        "an entity in the hidden field this test does not unescape: {value}"
    );
    format!("u={}", value.replace('%', "%25"))
}

/// A body the page never produced, for the refusals: `wrap` encodes the URL
/// once, as the email's query does.
fn forged_body(url: &str) -> String {
    portal::clickthrough::wrap("", url)
        .split_once('?')
        .unwrap()
        .1
        .to_string()
}

/// A portal that sends password links, for the click-through page below.
/// `public_host` is the host Authelia names in them; `None` is a portal with
/// `mail` but no `accounts`, which asks for no links.
async fn mail_harness(base: &str, public_host: Option<&str>) -> String {
    let mut cfg = PortalConfig {
        listen_addr: "127.0.0.1:0".into(),
        manager_url: "http://127.0.0.1:1".into(),
        manager_token: SERVICE_TOKEN.into(),
        username_header: "remote-user".into(),
        trusted_proxies: ["127.0.0.1".parse().unwrap()].into_iter().collect(),
        player_origins: Vec::new(),
        accounts: public_host.map(|h| portal::accounts::AccountSyncConfig {
            users_file: "/etc/authelia/users.yml".into(),
            authelia_url: "http://127.0.0.1:9091/auth".into(),
            public_host: h.into(),
            managed_group: "bilbycast-portal".into(),
            interval_secs: 15,
        }),
        mail: Some(portal::mail::MailConfig {
            listen_addr: "127.0.0.1:2525".into(),
            listen_password_file: "/dev/null".into(),
            relay_host: "smtp.example".into(),
            relay_port: None,
            relay_username: "u".into(),
            relay_password_file: "/dev/null".into(),
            from: "Example <noreply@portal.example>".into(),
            sign_in_url: base.into(),
            click_through_base: None,
            click_through: true,
            authelia_host: None,
            authelia_prefix: String::new(),
            brand: "Example".into(),
            link_lifetime: None,
            invite_subject: None,
            reset_subject: None,
            starttls: None,
            implicit_tls: false,
        }),
        logout_url: None,
    };
    cfg.normalise();
    let state = portal_state(cfg);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let paddr = pl.local_addr().unwrap();
    let app = portal::router(state).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(pl, app).await;
    });
    format!("http://{paddr}")
}

/// Follow an emailed link as its owner would: open it, then press the button.
/// Returns the page and the answer to the button.
async fn press_the_button(portal: &str, emailed: &str) -> (String, reqwest::Response) {
    let query = emailed.split_once('?').unwrap().1;
    let r = client()
        .get(format!("{portal}/set-password?{query}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_guarded(&r);
    let page = r.text().await.unwrap();
    let r = press(portal, form_body_from(&page)).await;
    (page, r)
}

/// `POST /set-password` with `body`, stopping at the redirect.
async fn press(portal: &str, body: String) -> reqwest::Response {
    client_no_redirect()
        .post(format!("{portal}/set-password"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap()
}

/// What every answer from `/set-password` carries: its address can hold a
/// one-time credential, so nothing may cache it, frame it or pass it on.
fn assert_guarded(r: &reqwest::Response) {
    for (name, want) in [
        (
            "content-security-policy",
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        ),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
    ] {
        assert_eq!(
            r.headers().get(name).map(|v| v.to_str().unwrap()),
            Some(want),
            "a {} went out without {name}",
            r.status()
        );
    }
}

/// The page an emailed password link points at.
///
/// The whole point is that fetching it does nothing. Mail security opens links
/// to check them, and Authelia's own link is spent the moment it is opened —
/// measured against a Microsoft 365 mailbox on 2026-10-02, where the scan
/// consumed the token two minutes before its owner clicked. So a `GET` here
/// must be inert, must carry no link onward for a crawler to follow, and must
/// leave the token for a human to press.
#[tokio::test]
async fn the_set_password_page_is_inert_until_somebody_presses_the_button() {
    let base = "https://watch.portal.example";
    let link = format!("{base}/auth/reset-password/step2?token=eyJhbGciOiJIUzI1NiJ9.abc.def");
    let portal = mail_harness(base, Some("watch.portal.example")).await;

    // GET: a page, and nothing a crawler can act on. POST, as the browser
    // sends it: only now does the browser go on to Authelia.
    let (body, r) = press_the_button(&portal, &portal::clickthrough::wrap(base, &link)).await;
    assert!(
        body.contains("<form method=\"post\""),
        "no button to press: {body}"
    );
    assert!(
        !body.contains("<a "),
        "the page offers a link a scanner would follow"
    );
    assert!(!body.contains("<script"), "the page runs script");
    assert!(
        !body.contains("https://") && !body.contains("reset-password/step2?token="),
        "Authelia's link sits in the markup where a crawler can reach it"
    );
    assert_eq!(r.status(), 303, "the button did not redirect");
    assert_eq!(r.headers()["location"], link.as_str());

    // And it is not an open redirect, from the page or from a forged button.
    for bad in [
        "https://evil.test/auth/reset-password/step2?token=x",
        "https://watch.portal.example.evil.test/auth/reset-password/step2?token=x",
        "https://watch.portal.example/api/feeds?next=/reset-password/step2&token=x",
    ] {
        let r = client()
            .get(portal::clickthrough::wrap(&portal, bad))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{bad} was offered a button");
        assert_guarded(&r);
        assert!(!r.text().await.unwrap().contains("<form"));

        let r = press(&portal, forged_body(bad)).await;
        assert_eq!(r.status(), 400, "{bad} was followed");
        assert_guarded(&r);
    }
    let r = press(&portal, forged_body(&link)).await;
    assert_eq!(r.status(), 303);
    assert_guarded(&r);

    // A forged value that cannot be a header is a refusal or a clean
    // redirect, never a 500.
    let r = press(&portal, forged_body(&format!("{link}\r\nSet-Cookie: x=1"))).await;
    assert!(matches!(r.status().as_u16(), 303 | 400), "{}", r.status());
    assert!(r.headers().get("set-cookie").is_none());
}

/// Authelia on its own login host: the link names that host, the page stays
/// on the portal's, and the button goes there.
#[tokio::test]
async fn the_button_reaches_authelia_on_its_own_host() {
    let base = "https://watch.portal.example";
    let link = "https://auth.portal.example/reset-password/step2?token=eyJhbGciOiJIUzI1NiJ9.abc";
    let portal = mail_harness(base, Some("auth.portal.example")).await;
    let (_, r) = press_the_button(&portal, &portal::clickthrough::wrap(base, link)).await;
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], link);
}

/// Without `accounts` the portal asks for no links, so there is no page to
/// show and nothing to follow.
#[tokio::test]
async fn a_portal_that_asks_for_no_links_has_no_set_password_page() {
    let base = "https://watch.portal.example";
    let link = format!("{base}/auth/reset-password/step2?token=abc");
    let portal = mail_harness(base, None).await;
    let r = client()
        .get(portal::clickthrough::wrap(&portal, &link))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    assert_guarded(&r);
    let r = press(&portal, forged_body(&link)).await;
    assert_eq!(r.status(), 404);
    assert_guarded(&r);
}

#[tokio::test]
async fn a_signed_in_user_sees_their_feeds_and_the_manager_is_asked_correctly() {
    let (base, rec) = harness().await;

    let r = client()
        .get(format!("{base}/api/feeds"))
        .header("Remote-User", "a.smith")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();

    assert_eq!(body["username"], "a.smith");
    assert_eq!(body["feeds"].as_array().unwrap().len(), 1);
    assert_eq!(body["feeds"][0]["name"], "Match feed");
    assert_eq!(body["feeds"][0]["session_id"], "s1");

    // The relay a session lives on is the manager's business, not the
    // viewer's, and must not be forwarded.
    assert!(body["feeds"][0].get("relay_node_id").is_none());
    assert!(body["feeds"][0].get("stream_id").is_none());

    // Two questions, asked concurrently, so in either order: what may they
    // watch, and what is coming up.
    let mut calls = rec.lock().unwrap().calls.clone();
    calls.sort();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(calls[0].0, "/api/v1/dvr/portal/streams");
    assert_eq!(calls[1].0, "/api/v1/dvr/portal/streams?for=upcoming");
    for call in &calls {
        assert_eq!(call.1, format!("Bearer {SERVICE_TOKEN}"));
        assert_eq!(call.2, "a.smith", "the manager was asked about the wrong user");
    }
}

/// What is coming up reaches the page as a name and a start, and nothing a
/// viewer could open it with.
#[tokio::test]
async fn upcoming_feeds_are_listed_with_their_start_and_nothing_else() {
    let (base, _rec) = harness().await;
    let body: serde_json::Value = client()
        .get(format!("{base}/api/feeds"))
        .header("Remote-User", "a.smith")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let upcoming = body["upcoming"].as_array().expect("upcoming array");
    assert_eq!(upcoming.len(), 1, "{body}");
    assert_eq!(upcoming[0]["name"], "Next match");
    assert_eq!(upcoming[0]["starts_at"], "2026-10-25T08:35:00Z");
    assert!(upcoming[0].get("session_id").is_none(), "{body}");
    assert!(upcoming[0].get("stream_id").is_none(), "{body}");
    // And it is not offered as something to watch.
    let feeds = body["feeds"].as_array().unwrap();
    assert!(feeds.iter().all(|f| f["name"] != "Next match"), "{body}");
}

/// `/api/feeds` as `user` sees it, and the paths the manager was asked on.
async fn feeds_as(user: &str) -> (serde_json::Value, Vec<String>) {
    let (base, rec) = harness().await;
    let r = client()
        .get(format!("{base}/api/feeds"))
        .header("Remote-User", user)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = r.json().await.unwrap();
    let mut asked: Vec<String> = rec.lock().unwrap().calls.iter().map(|c| c.0.clone()).collect();
    asked.sort();
    (body, asked)
}

/// The live feed every one of the users below has, as the page gets it.
fn the_live_feed(body: &serde_json::Value) -> bool {
    body["feeds"].as_array().is_some_and(|f| f.len() == 1 && f[0]["name"] == "Match feed")
}

/// A manager that predates the question answers it with live feeds under
/// `streams`. Those must not appear as upcoming — and are not merely unread:
/// they carry a start time, so reading them as upcoming would list them.
#[tokio::test]
async fn an_older_manager_yields_nothing_upcoming() {
    let (body, asked) = feeds_as("old.manager").await;
    assert!(
        asked.iter().any(|p| p.ends_with("?for=upcoming")),
        "the upcoming list was never asked for: {asked:?}"
    );
    assert_eq!(body["upcoming"], serde_json::json!([]), "{body}");
    assert!(the_live_feed(&body), "{body}");
}

/// An upcoming list the portal cannot read costs the viewer that list, not
/// the page: the feeds they can watch still load. And it is `null`, not `[]`:
/// the page polls only while something is coming up, so an empty list here
/// would stop it for good on one bad answer.
#[tokio::test]
async fn an_unreadable_upcoming_list_does_not_cost_the_feeds() {
    let (body, _) = feeds_as("broken.upcoming").await;
    assert!(the_live_feed(&body), "the live feeds went with the upcoming list: {body}");
    assert!(body["upcoming"].is_null(), "a failure read as nothing coming up: {body}");
}

/// Nor does a manager that refuses the upcoming question outright.
#[tokio::test]
async fn a_refused_upcoming_list_does_not_cost_the_feeds() {
    let (body, _) = feeds_as("failing.upcoming").await;
    assert!(the_live_feed(&body), "the live feeds went with the upcoming list: {body}");
    assert!(body["upcoming"].is_null(), "a failure read as nothing coming up: {body}");
}

/// The header is a claim, and from an untrusted peer it is the client
/// asserting who it is. The same request that succeeds above must fail here
/// purely because of where it came from — and the manager must not be asked at
/// all, which is what would break if `ConnectInfo` ever stopped reaching the
/// handler and the peer silently read as something trusted.
#[tokio::test]
async fn an_untrusted_peer_is_refused_however_convincing_the_header() {
    let (base, rec) = harness_trusting(&["10.9.9.9"]).await;

    for (path, method) in [("/api/feeds", "GET"), ("/api/watch", "POST")] {
        let req = if method == "GET" {
            client().get(format!("{base}{path}"))
        } else {
            client()
                .post(format!("{base}{path}"))
                .json(&serde_json::json!({ "session_id": "s1" }))
        };
        let r = req.header("Remote-User", "a.smith").send().await.unwrap();
        assert_eq!(r.status(), 401, "{path} admitted an untrusted peer");
    }
    assert!(
        rec.lock().unwrap().calls.is_empty(),
        "the manager was asked on behalf of a username nothing vouched for"
    );
}

/// A trusted peer that carries no username is nobody either — the proxy is
/// what puts the header on, so its absence means the request did not come
/// through sign-in.
#[tokio::test]
async fn a_trusted_peer_with_no_username_is_refused() {
    let (base, rec) = harness().await;
    let r = client()
        .get(format!("{base}/api/feeds"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert!(rec.lock().unwrap().calls.is_empty());
}

#[tokio::test]
async fn watching_mints_through_the_manager_and_returns_the_link() {
    let (base, rec) = harness().await;

    let r = client()
        .post(format!("{base}/api/watch"))
        .header("Remote-User", "a.smith")
        .json(&serde_json::json!({ "session_id": "s1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(
        body["watch_url"]
            .as_str()
            .unwrap()
            .starts_with("https://relay.example/dvr/")
    );
    assert_eq!(
        body["expires_in_secs"], 10_800,
        "the three-hour TTL did not survive"
    );

    let calls = &rec.lock().unwrap().calls;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "/api/v1/dvr/portal/token");
    assert_eq!(calls[0].1, format!("Bearer {SERVICE_TOKEN}"));

    // The username the manager re-checks against must be the one the PROXY
    // asserted, never one the browser could put in the body.
    let sent: serde_json::Value = serde_json::from_str(&calls[0].2).unwrap();
    assert_eq!(sent["username"], "a.smith");
    assert_eq!(sent["session_id"], "s1");
}

/// A viewer cannot name themselves. If the body could carry a username, the
/// entitlement check would be against whatever the browser typed.
#[tokio::test]
async fn a_username_in_the_body_is_ignored() {
    let (base, rec) = harness().await;

    let r = client()
        .post(format!("{base}/api/watch"))
        .header("Remote-User", "a.smith")
        .json(&serde_json::json!({ "session_id": "s1", "username": "admin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let calls = &rec.lock().unwrap().calls;
    let sent: serde_json::Value = serde_json::from_str(&calls[0].2).unwrap();
    assert_eq!(sent["username"], "a.smith", "the browser chose who it was");
}

/// The manager answers one uniform refusal whether the user is not entitled,
/// the session is gone, or it is not running — so this endpoint cannot be used
/// to discover which feeds exist. The portal must pass that through as one
/// message rather than elaborating.
#[tokio::test]
async fn a_refusal_reaches_the_viewer_as_one_message() {
    let (base, rec) = harness().await;
    rec.lock().unwrap().mint_status = 403;

    for session in ["s1", "does-not-exist", "s-someone-elses"] {
        let r = client()
            .post(format!("{base}/api/watch"))
            .header("Remote-User", "a.smith")
            .json(&serde_json::json!({ "session_id": session }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
        let body: serde_json::Value = r.json().await.unwrap();
        let msg = body["error"].as_str().unwrap();
        assert!(
            msg.contains("not available to you"),
            "refusal for {session} said something else: {msg}"
        );
        // Nothing that distinguishes the three cases may leak.
        assert!(!msg.contains(session), "the refusal named the session");
    }
}

/// A user with no entitlements gets an empty list, not an error — the portal
/// has a sentence for that, and an error would send them to support.
#[tokio::test]
async fn an_unentitled_user_gets_an_empty_list() {
    let (base, _rec) = harness().await;
    let r = client()
        .get(format!("{base}/api/feeds"))
        .header("Remote-User", "nobody.special")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["feeds"].as_array().unwrap().len(), 0);
}

/// The page must be servable and must load its script from a route that
/// exists, or the portal is a blank screen with a CSP violation in the console.
#[tokio::test]
async fn the_page_and_its_script_are_both_served() {
    let (base, _rec) = harness().await;

    let r = client().get(format!("{base}/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let csp = r
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let html = r.text().await.unwrap();
    assert!(
        csp.contains("script-src 'self'"),
        "page shipped without a script CSP"
    );
    assert!(
        html.contains("src=\"/portal.js\""),
        "the page does not load the script from the route that serves it"
    );
    // An inline <script> block would be blocked by the CSP the page sets on
    // itself, so it must not appear.
    assert!(
        !html.contains("<script>"),
        "page carries an inline script the CSP forbids"
    );

    let js = client()
        .get(format!("{base}/portal.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(js.status(), 200);
    assert!(js.text().await.unwrap().contains("/api/feeds"));
}

/// A portal whose manager is not there. Returns the portal's base URL.
async fn harness_unreachable(player_origins: &[&str]) -> String {
    let mut cfg = PortalConfig {
        listen_addr: "127.0.0.1:0".into(),
        // Port 1 on loopback: nothing listens, and the connection refusal is
        // immediate rather than a timeout.
        manager_url: "http://127.0.0.1:1".into(),
        manager_token: SERVICE_TOKEN.into(),
        username_header: "remote-user".into(),
        trusted_proxies: ["127.0.0.1".parse().unwrap()].into_iter().collect(),
        player_origins: player_origins.iter().map(|s| (*s).to_string()).collect(),
        accounts: None,
        mail: None,
        logout_url: None,
    };
    cfg.normalise();
    let state = portal_state(cfg);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let paddr = pl.local_addr().unwrap();
    let app = portal::router(state).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(pl, app).await;
    });
    format!("http://{paddr}")
}

/// A portal that cannot reach the manager must say so as a gateway problem —
/// not as the viewer not being signed in, which would send them round a login
/// loop that cannot fix it.
#[tokio::test]
async fn an_unreachable_manager_is_not_reported_as_a_login_problem() {
    let base = harness_unreachable(&[]).await;

    let r = client()
        .get(format!("{base}/api/feeds"))
        .header("Remote-User", "a.smith")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 502);
    assert_ne!(r.status(), 401);
}

/// Health must answer without a username: a check that needed one would be
/// reporting on the proxy rather than on the portal.
#[tokio::test]
async fn health_needs_no_user() {
    let (base, _rec) = harness().await;
    let r = client()
        .get(format!("{base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

/// Renewal answers only an allow-listed origin, and must not mint for others.
///
/// The request carries the viewer's session cookie cross-origin, which is
/// exactly the shape a CSRF wants. The origin is therefore checked **before
/// anything is done**, not before the answer is returned: an un-allowed origin
/// must not be able to cause a mint at all, and asserting the recorder saw no
/// manager call is the only way to tell "refused" from "refused after doing
/// the work".
#[tokio::test]
async fn renewal_answers_only_an_allow_listed_origin() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;

    let r = client()
        .get(format!("{base}/api/renew?stream=match-feed"))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403, "an unlisted origin was answered");
    assert!(
        rec.lock().unwrap().calls.is_empty(),
        "an unlisted origin still caused the manager to be called"
    );
}

/// The allow-listed player gets a fresh token, and the browser may read it.
///
/// Renewal goes through the manager exactly as the first mint did — that
/// re-check is what keeps the three-hour expiry meaningful as revocation
/// latency rather than a countdown, so the manager call is asserted, not just
/// the answer. The CORS headers are asserted too: without them the browser
/// discards a 200 the portal went to the trouble of producing.
#[tokio::test]
async fn an_allow_listed_player_is_given_a_fresh_token() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;

    let r = client()
        .get(format!("{base}/api/renew?stream=match-feed"))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://player.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let h = r.headers().clone();
    assert_eq!(
        h.get("access-control-allow-origin").unwrap(),
        "https://player.example"
    );
    assert_eq!(h.get("access-control-allow-credentials").unwrap(), "true");
    assert_eq!(h.get("vary").unwrap(), "Origin");
    // The body is a credential; nothing should be storing it.
    assert_eq!(h.get("cache-control").unwrap(), "no-store");

    let body: serde_json::Value = r.json().await.unwrap();
    assert!(
        body["token"].as_str().is_some_and(|t| !t.is_empty()),
        "no token in the renewal answer: {body}"
    );

    let calls = rec.lock().unwrap().calls.clone();
    assert!(
        calls
            .iter()
            .any(|(p, a, _)| p == "/api/v1/dvr/portal/token"
                && a == &format!("Bearer {SERVICE_TOKEN}")),
        "renewal did not re-check entitlement through the manager: {calls:?}"
    );
}

/// A feed the viewer is not entitled to is refused, and refused as CORS.
///
/// "Unentitled" and "no such feed" are deliberately the same answer, so a
/// renewal cannot be used to enumerate feeds. The refusal still carries the
/// CORS headers — the origin is already allow-listed by that point, so
/// withholding them only turns a clear 403 into an opaque browser error.
#[tokio::test]
async fn a_feed_the_viewer_does_not_have_is_refused_without_leaking_that_it_exists() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;

    let r = client()
        .get(format!("{base}/api/renew?stream=someone-elses-feed"))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://player.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(
        r.headers().get("access-control-allow-origin").unwrap(),
        "https://player.example",
        "the refusal reaches the browser as an opaque CORS error"
    );
    let calls = rec.lock().unwrap().calls.clone();
    assert!(
        !calls
            .iter()
            .any(|(p, _, _)| p == "/api/v1/dvr/portal/token"),
        "a feed the viewer does not have was still minted: {calls:?}"
    );
}

/// Renewal is off entirely when no player origin is configured.
///
/// Empty means nobody, on purpose: a portal that has not been told which
/// player to trust does not offer renewal at all, rather than trusting
/// whatever asks.
#[tokio::test]
async fn renewal_is_refused_when_no_player_origin_is_configured() {
    let (base, rec) = harness().await;

    let r = client()
        .get(format!("{base}/api/renew?stream=match-feed"))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://player.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert!(
        rec.lock().unwrap().calls.is_empty(),
        "renewal reached the manager with no player origin configured"
    );
}

/// The beat has the renewal's origin gate, and for the same reason.
///
/// It is a credentialed cross-origin POST — the shape a CSRF wants — so an
/// unlisted origin is refused **before anything is done**, and a portal that
/// has not been told which player to trust answers nobody. Asserting the
/// recorder saw no manager call is what tells "refused" from "refused after
/// writing the timestamp".
#[tokio::test]
async fn a_beat_answers_only_an_allow_listed_origin() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;
    let r = client()
        .post(format!("{base}/api/beat?stream=match-feed&held=dev-1"))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403, "an unlisted origin was answered");
    assert!(
        rec.lock().unwrap().calls.is_empty(),
        "an unlisted origin still caused the manager to be called"
    );

    let (base, rec) = harness().await;
    let r = client()
        .post(format!("{base}/api/beat?stream=match-feed&held=dev-1"))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://player.example")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        403,
        "a beat was answered with no player origin configured"
    );
    assert!(rec.lock().unwrap().calls.is_empty());
}

/// Nobody signed in is nobody to count. The refusal still carries the CORS
/// headers — the origin is allow-listed by then — so the player sees a 401
/// rather than an opaque browser error.
#[tokio::test]
async fn a_beat_without_a_session_is_refused_before_the_manager_is_asked() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;
    let r = client()
        .post(format!("{base}/api/beat?stream=match-feed&held=dev-1"))
        .header("Origin", "https://player.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(
        r.headers().get("access-control-allow-origin").unwrap(),
        "https://player.example"
    );
    assert!(rec.lock().unwrap().calls.is_empty());
}

/// A beat that names no holder is malformed, not a fresh watch.
///
/// This is the opposite of the renewal's forgiving reading, on purpose: a
/// renewal that guesses keeps somebody watching, while a beat that guessed
/// would let any signed-in tab keep any row warm. So it must not reach the
/// manager at all — and an empty holder is no holder.
#[tokio::test]
async fn a_beat_without_a_holder_is_malformed() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;
    for q in ["stream=match-feed", "stream=match-feed&held="] {
        let r = client()
            .post(format!("{base}/api/beat?{q}"))
            .header("Remote-User", "a.smith")
            .header("Origin", "https://player.example")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{q} was not refused as malformed");
    }
    assert!(
        rec.lock().unwrap().calls.is_empty(),
        "a beat with no holder reached the manager"
    );
}

/// Junk is refused here, where it is free, not paid for with a manager round
/// trip and a Postgres comparison once a minute. The holder is held to the
/// cap the manager holds a mint's to, and the stream to the relay's own id
/// rule — the same one the player checks before it builds a link.
#[tokio::test]
async fn an_oversized_beat_is_refused_before_the_manager_is_asked() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;
    let long_holder = "h".repeat(65);
    let long_stream = "s".repeat(129);
    for q in [
        format!("stream=match-feed&held={long_holder}"),
        format!("stream={long_stream}&held=dev-1"),
        "stream=match%2Ffeed&held=dev-1".to_string(),
        "stream=...&held=dev-1".to_string(),
    ] {
        let r = client()
            .post(format!("{base}/api/beat?{q}"))
            .header("Remote-User", "a.smith")
            .header("Origin", "https://player.example")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{q} was forwarded");
    }
    assert!(
        rec.lock().unwrap().calls.is_empty(),
        "an unbounded beat reached the manager"
    );
    // And the edge of the rule is inside it, or a real holder is refused.
    let r = client()
        .post(format!(
            "{base}/api/beat?stream=match-feed&held={}",
            "h".repeat(64)
        ))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://player.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

/// A beat reaches the manager on the route it serves, under the service
/// token, naming the viewer the PROXY vouched for — never one the browser put
/// in the query — and the player may read the answer.
#[tokio::test]
async fn a_beat_reaches_the_manager_under_the_proxys_username() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;
    let r = client()
        .post(format!(
            "{base}/api/beat?stream=match-feed&held=dev-1&username=admin"
        ))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://player.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let h = r.headers().clone();
    assert_eq!(
        h.get("access-control-allow-origin").unwrap(),
        "https://player.example"
    );
    assert_eq!(h.get("access-control-allow-credentials").unwrap(), "true");
    assert_eq!(h.get("vary").unwrap(), "Origin");
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["held"], true);
    assert_eq!(
        body["next_beat_secs"], 60,
        "the manager's cadence did not reach the player"
    );
    // Projected, not forwarded: what the player reads and nothing else. The
    // stub answers with two extra fields standing in for whatever the manager
    // may add to this reply later.
    assert_eq!(
        body.as_object().unwrap().len(),
        2,
        "the manager's reply reached the browser unprojected: {body}"
    );

    let calls = rec.lock().unwrap().calls.clone();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].0, "/api/v1/dvr/portal/heartbeat");
    assert_eq!(calls[0].1, format!("Bearer {SERVICE_TOKEN}"));
    let sent: serde_json::Value = serde_json::from_str(&calls[0].2).unwrap();
    assert_eq!(sent["username"], "a.smith", "the browser chose who it was");
    assert_eq!(sent["stream_id"], "match-feed");
    assert_eq!(sent["holder"], "dev-1");
}

/// `held: false` is the one answer that must reach the player unchanged: it
/// is what tells a displaced tab to stop beating rather than retry.
#[tokio::test]
async fn a_displaced_players_beat_is_answered_held_false() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;
    rec.lock().unwrap().beat_held = false;
    let r = client()
        .post(format!("{base}/api/beat?stream=match-feed&held=dev-1"))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://player.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["held"], false, "{body}");
}

/// A lost beat is not worth an error to the viewer. The picture is playing;
/// the only casualty is a number on an operator's screen, and the next beat
/// is a minute away — so a manager that refuses, or is not there, is answered
/// as `held: true` and the player keeps going.
#[tokio::test]
async fn a_lost_beat_is_not_reported_to_the_viewer() {
    let (base, rec) = harness_with_player_origin("https://player.example").await;
    for status in [404u16, 401, 500] {
        rec.lock().unwrap().beat_status = status;
        let r = client()
            .post(format!("{base}/api/beat?stream=match-feed&held=dev-1"))
            .header("Remote-User", "a.smith")
            .header("Origin", "https://player.example")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "a manager {status} reached the viewer");
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["held"], true,
            "a manager {status} stopped the player: {body}"
        );
    }

    let base = harness_unreachable(&["https://player.example"]).await;
    let r = client()
        .post(format!("{base}/api/beat?stream=match-feed&held=dev-1"))
        .header("Remote-User", "a.smith")
        .header("Origin", "https://player.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "an unreachable manager reached the viewer");
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(
        body["held"], true,
        "an unreachable manager stopped the player: {body}"
    );
}

/// systemd stops the portal with SIGTERM (`KillSignal=SIGTERM` in
/// `packaging/bilbycast-portal.service`): it stops gracefully and exits 0.
/// Up to relay v0.21.0 it listened for SIGINT alone, so SIGTERM killed it
/// mid-request.
#[cfg(unix)]
#[test]
fn sigterm_stops_the_portal_cleanly() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let config = dir.path().join("portal.json");
    let cfg = serde_json::json!({
        "listen_addr": format!("127.0.0.1:{port}"),
        "manager_url": "https://manager.example",
        "manager_token": SERVICE_TOKEN,
    });
    std::fs::write(&config, cfg.to_string()).unwrap();
    let mut portal = Command::new(env!("CARGO_BIN_EXE_bilbycast-portal"))
        .arg("--config")
        .arg(&config)
        .env_remove("BILBYCAST_PORTAL_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // A stop is listened for before the portal listens: once it does, SIGTERM
    // is heard.
    let until = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        if let Some(status) = portal.try_wait().unwrap() {
            panic!("the portal did not start: {status}");
        }
        assert!(Instant::now() < until, "the portal did not listen");
        std::thread::sleep(Duration::from_millis(20));
    }

    let pid = portal.id().to_string();
    assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
    let until = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = portal.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > until {
            let _ = portal.kill();
            panic!("the portal did not stop on SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
}
