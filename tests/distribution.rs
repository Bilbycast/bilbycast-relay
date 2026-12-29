// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Integration tests for the viewer-distribution subsystem.
//!
//! Unlike `integration.rs` (which reimplements a minimal relay), these
//! exercise the REAL `bilbycast_relay::distribution` code via the library
//! target. Requires `--features viewer-distribution`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use quinn::{ClientConfig, Endpoint, TransportConfig};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use bilbycast_relay::config::DistributionConfig;
use bilbycast_relay::distribution_control::{DistributionControl, RuntimeDistConfig};
use bilbycast_relay::distribution::es::EsFrame;
use bilbycast_relay::distribution::hub::DistributionHub;
use bilbycast_relay::distribution::ingest::{
    self, encode_eos, encode_frame, encode_hello, IngestHello,
};
use bilbycast_relay::distribution::origin::{OriginConfig, OriginStore};
use bilbycast_relay::distribution::token;
use bilbycast_relay::manager::events::event_channel;
use bilbycast_relay::server::EndpointKeys;

fn idr_au() -> Bytes {
    Bytes::from_static(&[
        0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1f, // SPS
        0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80, // PPS
        0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00, // IDR slice
    ])
}

#[tokio::test]
async fn hub_fans_out_to_multiple_viewers_with_keyframe_cache() {
    let hub = DistributionHub::new();
    let publisher = hub.claim("show");

    // First IDR arrives before anyone is watching → cached.
    publisher.publish(EsFrame::video(0, idr_au(), true));

    // Two late joiners both get the cached keyframe.
    let mut a = hub.subscribe("show");
    let mut b = hub.subscribe("show");
    assert!(a.keyframe.is_some());
    assert!(b.keyframe.is_some());
    assert_eq!(hub.get("show").unwrap().viewer_count(), 2);

    // A live P-frame reaches both.
    publisher.publish(EsFrame::video(3600, Bytes::from_static(&[0, 0, 0, 1, 0x41, 0x9a]), false));
    let fa = a.rx.recv().await.unwrap();
    let fb = b.rx.recv().await.unwrap();
    assert_eq!(fa.pts_90k, 3600);
    assert_eq!(fb.pts_90k, 3600);

    drop(a);
    drop(b);
    assert_eq!(hub.get("show").unwrap().viewer_count(), 0);
}

#[test]
fn viewer_and_ingest_tokens_are_scoped_and_expiring() {
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;

    let vt = token::mint_viewer_token(secret, "show", exp).unwrap();
    assert!(token::verify_viewer_token(secret, "show", &vt).is_ok());
    assert!(token::verify_viewer_token(secret, "other", &vt).is_err());
    assert!(token::verify_ingest_token(secret, "show", &vt).is_err()); // wrong scope

    let it = token::mint_ingest_token(secret, "show", exp).unwrap();
    assert!(token::verify_ingest_token(secret, "show", &it).is_ok());
}

/// A store root that nothing else is using. `OriginStore::new` creates it, and
/// the call count keeps every call's root to itself, so the adoption pass that
/// runs at startup finds an empty directory and each test begins with the
/// window it wrote itself.
///
/// The count, not the clock alone: two tests that start together read the same
/// nanosecond stamp on a host whose clock moves in 100 ns steps (a Hyper-V
/// guest, which is what a CI runner is), and then shared one store. Two clip
/// tests did, and one counted the other's clips against its feed's budget.
fn test_origin_config(min_segments: usize, max_bytes_per_stream: u64) -> OriginConfig {
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    OriginConfig {
        root: std::env::temp_dir().join(format!(
            "bilbycast-relay-test-origin-{}-{unique}-{call}",
            std::process::id()
        )),
        retention: std::time::Duration::from_secs(3600),
        max_bytes_per_stream,
        min_segments,
        // The free-space floor off: these tests are about the retention and
        // byte policies, and the floor is the one bound whose trigger is the
        // *host's* disk rather than anything the test wrote. Leaving it armed
        // would make them pass or fail on how full the runner's volume
        // happens to be. `0` is the disabled value the config layer defines.
        min_free_bytes: 0,
        idle_grace: std::time::Duration::from_secs(60),
    }
}

#[tokio::test]
async fn origin_sliding_window_and_manifest_persistence() {
    // Segment count is only a floor now, so drive eviction with the byte
    // bound: 350 bytes at 100 bytes a segment keeps roughly the last three.
    let store = OriginStore::new(test_origin_config(1, 350)).unwrap();
    store
        .put("s", "index.m3u8", Bytes::from_static(b"#EXTM3U"))
        .await
        .unwrap();
    for i in 0..6 {
        store
            .put("s", &format!("seg{i}.m4s"), Bytes::from(vec![0u8; 100]))
            .await
            .unwrap();
    }
    // Manifest kept; the oldest segments are gone.
    assert!(store.get("s", "index.m3u8").await.is_some());
    assert!(store.get("s", "seg0.m4s").await.is_none());
    assert!(store.get("s", "seg5.m4s").await.is_some());
    assert_eq!(
        store.get("s", "seg5.m4s").await.unwrap().content_type,
        "video/mp4"
    );
    store.remove_stream("s").await;
}

#[test]
fn ingest_wire_frame_and_hello_shapes() {
    let hello = IngestHello { v: 1, stream: "show".into(), token: None, has_audio: true };
    let henc = encode_hello(&hello);
    let len = u32::from_be_bytes(henc[0..4].try_into().unwrap()) as usize;
    let parsed: IngestHello = serde_json::from_slice(&henc[4..4 + len]).unwrap();
    assert_eq!(parsed.stream, "show");

    let frame = EsFrame::video(90_000, idr_au(), true);
    let enc = encode_frame(&frame);
    assert_eq!(enc[0], 1); // video kind
    assert_eq!(enc[1] & 0x01, 1); // keyframe flag
}

/// End-to-end over REAL QUIC: a client edge streams framed ES to the ingest
/// server, and the frames come out the other side of the hub for a viewer.
#[tokio::test]
async fn ingest_over_quic_delivers_frames_to_hub() {
    let hub = Arc::new(DistributionHub::new());
    let (events, mut event_rx) = event_channel();
    let cancel = CancellationToken::new();
    let config = DistributionConfig { require_ingest_token: false, ..Default::default() };

    // Bind the ingest server on an ephemeral port.
    let server_cfg = ingest::build_ingest_server_config().unwrap();
    let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server.local_addr().unwrap();

    let control = DistributionControl::new(RuntimeDistConfig::from_config(&config, None), config.cascade_sources.clone());
    let accept_hub = hub.clone();
    let accept_cancel = cancel.clone();
    tokio::spawn(async move {
        ingest::accept_loop(server, control, accept_hub, events, accept_cancel).await;
    });

    // A viewer subscribes before ingest starts.
    let mut sub = hub.subscribe("show");

    // Client edge connects and streams: hello + IDR + P-frame + Opus + EOS.
    let client = make_ingest_client();
    let conn = client
        .connect(server_addr, "bilbycast-distribution")
        .unwrap()
        .await
        .unwrap();
    let mut uni = conn.open_uni().await.unwrap();
    uni.write_all(&encode_hello(&IngestHello {
        v: 1,
        stream: "show".into(),
        token: None,
        has_audio: true,
    }))
    .await
    .unwrap();
    uni.write_all(&encode_frame(&EsFrame::video(0, idr_au(), true))).await.unwrap();
    uni.write_all(&encode_frame(&EsFrame::video(
        3600,
        Bytes::from_static(&[0, 0, 0, 1, 0x41, 0x9a]),
        false,
    )))
    .await
    .unwrap();
    uni.write_all(&encode_frame(&EsFrame::audio(3600, Bytes::from_static(&[0xfc, 0x11, 0x22]))))
        .await
        .unwrap();
    uni.write_all(&encode_eos()).await.unwrap();
    uni.finish().unwrap();

    // The three frames arrive at the viewer in order.
    let f1 = recv_timeout(&mut sub.rx).await;
    assert_eq!(f1.pts_90k, 0);
    assert!(f1.keyframe);
    let f2 = recv_timeout(&mut sub.rx).await;
    assert_eq!(f2.pts_90k, 3600);
    let f3 = recv_timeout(&mut sub.rx).await;
    assert_eq!(f3.kind, bilbycast_relay::distribution::es::EsKind::AudioOpus);

    // The stream registered audio + primed its keyframe cache. Read through
    // the subscription's Arc — the ingest handler tears the stream out of the
    // hub registry on EOS, but the StreamState stays alive as long as a viewer
    // holds it.
    assert!(sub.state.has_audio());
    assert!(sub.state.keyframe().is_some());

    // And the viewer sees its broadcast close, which is what ends a WHEP
    // session ("stream closed"). Before, the viewer's own hold on the stream
    // kept the broadcast open, so it never closed.
    let closed = tokio::time::timeout(Duration::from_secs(5), sub.rx.recv()).await;
    assert!(
        matches!(closed, Ok(Err(tokio::sync::broadcast::error::RecvError::Closed))),
        "the viewer's broadcast must close when its ingest ends: {closed:?}"
    );
    assert!(hub.get("show").is_none());
    let closed = quic_ingest_closed_event(&mut event_rx).await;
    assert_eq!(closed.message, "distribution ingest closed for stream 'show'");
    let details = closed.details.unwrap();
    assert_eq!(details["superseded"], false);
    assert_eq!(details["held_by"], "this");

    cancel.cancel();
    drop(conn);
}

/// The `distribution ingest closed` event the QUIC ingest raises as it ends.
async fn quic_ingest_closed_event(
    rx: &mut tokio::sync::mpsc::Receiver<bilbycast_relay::manager::events::Event>,
) -> bilbycast_relay::manager::events::Event {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let e = rx.recv().await.expect("the event channel stays open");
            if e.message.starts_with("distribution ingest closed") {
                return e;
            }
        }
    })
    .await
    .expect("the ingest raises its closed event")
}

/// A QUIC ingest whose ES stream is open on a fresh accept loop, holding
/// stream `stream_id` once its first frame has reached the hub.
async fn quic_ingest_holding(
    hub: &Arc<DistributionHub>,
    stream_id: &str,
) -> (
    quinn::Connection,
    quinn::SendStream,
    tokio::sync::mpsc::Receiver<bilbycast_relay::manager::events::Event>,
    CancellationToken,
) {
    let (events, event_rx) = event_channel();
    let cancel = CancellationToken::new();
    let config = DistributionConfig { require_ingest_token: false, ..Default::default() };
    let server_cfg = ingest::build_ingest_server_config().unwrap();
    let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server.local_addr().unwrap();
    let control = DistributionControl::new(
        RuntimeDistConfig::from_config(&config, None),
        config.cascade_sources.clone(),
    );
    let accept_hub = hub.clone();
    let accept_cancel = cancel.clone();
    tokio::spawn(async move {
        ingest::accept_loop(server, control, accept_hub, events, accept_cancel).await;
    });

    let client = make_ingest_client();
    let conn = client.connect(server_addr, "bilbycast-distribution").unwrap().await.unwrap();
    let mut uni = conn.open_uni().await.unwrap();
    uni.write_all(&encode_hello(&IngestHello {
        v: 1,
        stream: stream_id.into(),
        token: None,
        has_audio: false,
    }))
    .await
    .unwrap();
    uni.write_all(&encode_frame(&EsFrame::video(0, idr_au(), true))).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while hub.get(stream_id).is_none_or(|s| s.frames_in() == 0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the QUIC ingest holds the stream");
    (conn, uni, event_rx, cancel)
}

/// A QUIC ingest that a newer ingest took the stream from says so when it
/// ends — the stream plays on under the newer one — rather than reading as
/// the stream going down. Its end leaves the newer stream registered.
#[tokio::test]
async fn a_superseded_quic_ingest_says_so_when_it_closes() {
    let hub = Arc::new(DistributionHub::new());
    let (conn, mut uni, mut event_rx, cancel) = quic_ingest_holding(&hub, "handed").await;

    // A newer ingest takes the stream; then the QUIC ingest ends.
    let newer = hub.claim("handed");
    let newer_stream = hub.get("handed").unwrap();
    uni.write_all(&encode_eos()).await.unwrap();
    uni.finish().unwrap();

    let closed = quic_ingest_closed_event(&mut event_rx).await;
    assert_eq!(
        closed.message,
        "distribution ingest closed for stream 'handed'; another ingest holds the stream, \
         which plays on"
    );
    let details = closed.details.unwrap();
    assert_eq!(details["superseded"], true);
    assert_eq!(details["held_by"], "another");
    assert!(Arc::ptr_eq(&hub.get("handed").unwrap(), &newer_stream), "still registered");
    drop(newer);

    cancel.cancel();
    drop(conn);
}

/// A QUIC ingest a newer ingest took the stream from, which ends after that
/// newer one has ended too and without having sent since, says that no
/// ingest holds the stream: its viewers wait, sent nothing. Before, it said a
/// newer ingest held the stream, which played on, while nothing fed it.
#[tokio::test]
async fn a_superseded_quic_ingest_ending_after_the_newer_one_says_none_holds_the_stream() {
    let hub = Arc::new(DistributionHub::new());
    let (conn, mut uni, mut event_rx, cancel) = quic_ingest_holding(&hub, "dark").await;

    // A newer ingest takes the stream and ends; a viewer comes back for it.
    drop(hub.claim("dark"));
    let waiting = hub.subscribe("dark");
    uni.write_all(&encode_eos()).await.unwrap();
    uni.finish().unwrap();

    let closed = quic_ingest_closed_event(&mut event_rx).await;
    assert_eq!(
        closed.message,
        "distribution ingest closed for stream 'dark'; a newer ingest had taken the stream \
         from it, and no ingest holds the stream now"
    );
    let details = closed.details.unwrap();
    assert_eq!(details["superseded"], true);
    assert_eq!(details["held_by"], "none");
    assert!(Arc::ptr_eq(&hub.get("dark").unwrap(), &waiting.state), "the viewer waits on");

    cancel.cancel();
    drop(conn);
}

/// With `require_ingest_token`, an ingest attempt lacking a valid token is
/// rejected — the hub never sees the stream's frames.
#[tokio::test]
async fn ingest_rejects_missing_token_when_required() {
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let hub = Arc::new(DistributionHub::new());
    let (events, _rx) = event_channel();
    let cancel = CancellationToken::new();
    let config = DistributionConfig {
        require_ingest_token: true,
        token_secret: Some(secret.to_string()),
        ..Default::default()
    };

    let server_cfg = ingest::build_ingest_server_config().unwrap();
    let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server.local_addr().unwrap();
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&config, None), config.cascade_sources.clone());
    let accept_hub = hub.clone();
    let accept_cancel = cancel.clone();
    tokio::spawn(async move {
        ingest::accept_loop(server, control, accept_hub, events, accept_cancel).await;
    });

    let mut sub = hub.subscribe("gated");
    let client = make_ingest_client();
    let conn = client
        .connect(server_addr, "bilbycast-distribution")
        .unwrap()
        .await
        .unwrap();
    let mut uni = conn.open_uni().await.unwrap();
    // No token supplied → server drops the stream.
    let _ = uni
        .write_all(&encode_hello(&IngestHello {
            v: 1,
            stream: "gated".into(),
            token: None,
            has_audio: false,
        }))
        .await;
    let _ = uni.write_all(&encode_frame(&EsFrame::video(0, idr_au(), true))).await;
    let _ = uni.finish();

    // No frame should arrive within the window.
    let got = tokio::time::timeout(Duration::from_millis(400), sub.rx.recv()).await;
    assert!(got.is_err() || got.unwrap().is_err(), "gated ingest must not deliver frames");

    cancel.cancel();
    drop(conn);
}

/// The QUIC ingest takes a token signed with the previous key while its grace
/// lasts — the key here comes from the config file, as a restarted relay has
/// it — and reports it.
#[tokio::test]
async fn quic_ingest_admits_a_previous_key_token_and_reports_it() {
    use bilbycast_relay::manager::events::EventSeverity;

    const OWN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OLD: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let now = unix_now();
    let hub = Arc::new(DistributionHub::new());
    let (events, mut event_rx) = event_channel();
    let cancel = CancellationToken::new();
    let config = DistributionConfig {
        require_ingest_token: true,
        token_secret: Some(OWN.to_string()),
        previous_token_secret: Some(OLD.to_string()),
        previous_token_until: Some(now + 3600),
        ..Default::default()
    };

    let server_cfg = ingest::build_ingest_server_config().unwrap();
    let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server.local_addr().unwrap();
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&config, None), vec![]);
    let accept_hub = hub.clone();
    let accept_cancel = cancel.clone();
    let accept_control = control.clone();
    tokio::spawn(async move {
        ingest::accept_loop(server, accept_control, accept_hub, events, accept_cancel).await;
    });

    let mut sub = hub.subscribe("legacy-feed");
    let client = make_ingest_client();
    let conn = client.connect(server_addr, "bilbycast-distribution").unwrap().await.unwrap();
    let mut uni = conn.open_uni().await.unwrap();
    uni.write_all(&encode_hello(&IngestHello {
        v: 1,
        stream: "legacy-feed".into(),
        token: Some(token::mint_ingest_token(OLD, "legacy-feed", now + 300).unwrap()),
        has_audio: false,
    }))
    .await
    .unwrap();
    uni.write_all(&encode_frame(&EsFrame::video(0, idr_au(), true))).await.unwrap();

    let frame = recv_timeout(&mut sub.rx).await;
    assert_eq!(frame.pts_90k, 0, "a previous-key ingest delivers");
    let raised = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let e = event_rx.recv().await.expect("the event channel stays open");
            if e.details.as_ref().is_some_and(|d| d["error_code"] == "legacy_token_accepted") {
                return e;
            }
        }
    })
    .await
    .expect("the previous key's use is reported");
    assert_eq!(raised.severity, EventSeverity::Warning);
    let details = raised.details.unwrap();
    assert_eq!(details["stream"], "legacy-feed");
    assert_eq!(details["scope"], "ingest");
    assert_eq!(details["until"], now + 3600);
    let report = control.load().legacy_tokens_report(unix_now()).expect("held and live");
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].count, 1);

    cancel.cancel();
    drop(conn);
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// PT-111 regression: a client (ice_lite=false) building an offer WITH audio
/// must not panic. An earlier level-5.1 H.264 workaround reused PT 111 — Opus's
/// PT — as an RTX slot, and str0m panicked "Pt locked multiple times: 111".
/// That workaround is gone: the codec set is now Opus plus str0m's own H.264
/// entries at level 5.1 (`H264_LEVEL_5_1` in `webrtc/session.rs`), whose RTX
/// slots never collide with 111. This keeps the cascade WHEP-client (which
/// pulls video+audio from an upstream relay) covered.
#[tokio::test]
async fn client_offer_with_audio_does_not_panic() {
    use bilbycast_relay::distribution::webrtc::session::{SessionConfig, WebrtcSession};
    let cfg = SessionConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_ip: Some("127.0.0.1".parse().unwrap()),
        ice_lite: false,
    };
    let mut s = WebrtcSession::new(&cfg).await.unwrap();
    let (offer, _pending) = s.create_offer(true, true, false).unwrap();
    assert!(offer.contains("m=video"), "offer must carry video");
    assert!(offer.contains("m=audio"), "offer must carry audio");
}

/// The crown-jewel test: a full WHEP handshake (ICE + DTLS + SRTP over real
/// loopback UDP) between a str0m client (the "browser viewer") and the relay
/// SFU, verifying that media published to the hub is packetized, encrypted,
/// and actually received + decrypted on the far side.
#[tokio::test]
async fn whep_viewer_receives_encrypted_media_end_to_end() {
    use bilbycast_relay::distribution::webrtc::session::{
        SessionConfig, SessionEvent, WebrtcSession,
    };
    use bilbycast_relay::distribution::whep;

    let hub = Arc::new(DistributionHub::new());
    let cancel = CancellationToken::new();
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    // Publisher: keep the stream alive with an IDR then P-frames + Opus so the
    // viewer loop always has something to fan out once DTLS completes.
    let pub_hub = hub.clone();
    let pub_cancel = cancel.clone();
    tokio::spawn(async move {
        let publisher = pub_hub.claim("live");
        let mut pts: u64 = 0;
        // Prime with a keyframe immediately.
        publisher.publish(EsFrame::video(pts, idr_au(), true));
        let mut tick = tokio::time::interval(Duration::from_millis(30));
        loop {
            tokio::select! {
                _ = pub_cancel.cancelled() => break,
                _ = tick.tick() => {
                    pts += 2700; // ~30 fps at 90 kHz
                    // Periodic IDR so a late DTLS completion still decodes.
                    if pts.is_multiple_of(27_000) {
                        publisher.publish(EsFrame::video(pts, idr_au(), true));
                    } else {
                        publisher.publish(EsFrame::video(
                            pts, Bytes::from_static(&[0, 0, 0, 1, 0x41, 0x9a, 0x33]), false));
                    }
                    publisher.publish(EsFrame::audio(pts, Bytes::from_static(&[0xfc, 0x55, 0x66])));
                }
            }
        }
    });

    // The "browser": a str0m client in recvonly mode, negotiating BOTH video
    // and audio (the PT-111 RTX/Opus collision is fixed, so a client offer with
    // audio no longer panics). Exercises the full SFU media path end to end:
    // packetize → SRTP encrypt → loopback → SRTP decrypt → depacketize.
    let client_cfg = SessionConfig { bind_addr: "127.0.0.1:0".parse().unwrap(), public_ip: Some(lo), ice_lite: false };
    let mut client = WebrtcSession::new(&client_cfg).await.unwrap();
    let (offer_sdp, pending) = client.create_offer(true, true, false).unwrap();

    // The relay SFU accepts the offer, answers, and starts fanning out.
    let (whep_events, _whep_rx) = bilbycast_relay::manager::events::event_channel();
    let handle = whep::create_and_spawn_viewer(
        hub.clone(),
        "live".to_string(),
        &offer_sdp,
        Some(lo),
        cancel.clone(),
        &TaskTracker::new(),
        whep_events,
    )
    .await
    .expect("WHEP setup");

    client.apply_answer(&handle.answer_sdp, pending).unwrap();

    // Drive the client until it decrypts a media packet (or time out).
    let client_cancel = CancellationToken::new();
    let got_media = tokio::time::timeout(Duration::from_secs(20), async {
        let mut connected = false;
        loop {
            match client.poll_event(&client_cancel).await {
                SessionEvent::Connected => { connected = true; }
                SessionEvent::MediaData { .. } => return connected,
                SessionEvent::Disconnected => return false,
                _ => {}
            }
        }
    })
    .await;

    cancel.cancel();
    assert!(
        matches!(got_media, Ok(true)),
        "viewer must complete DTLS and receive decrypted media, got {got_media:?}"
    );
}

/// WHIP ingest end-to-end: a str0m WHIP client (standing in for the edge's
/// shipped WHIP-client output) pushes H.264 into the relay's WHIP ingest over
/// real ICE + DTLS + SRTP; the relay depacketizes + reassembles access units
/// and the frames come out the hub for a viewer. Proves the zero-edge-code
/// ingest path.
#[tokio::test]
async fn whip_ingest_depacketizes_h264_into_hub() {
    use bilbycast_relay::distribution::webrtc::session::{
        SessionConfig, SessionEvent, WebrtcSession,
    };
    use bilbycast_relay::distribution::{whep, whip_ingest};

    let hub = Arc::new(DistributionHub::new());
    let cancel = CancellationToken::new();
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    // A viewer-side subscriber to observe what lands in the hub.
    let mut sub = hub.subscribe("live2");

    // WHIP client (the "edge"): sendonly video.
    let whip_cfg = SessionConfig { bind_addr: "127.0.0.1:0".parse().unwrap(), public_ip: Some(lo), ice_lite: false };
    let mut whip = WebrtcSession::new(&whip_cfg).await.unwrap();
    let (offer, pending) = whip.create_offer(true, false, true).unwrap();

    // Relay accepts the WHIP ingest.
    let handle = whip_ingest::create_and_spawn_ingest(
        hub.clone(),
        "live2".to_string(),
        &offer,
        Some(lo),
        cancel.clone(),
        &TaskTracker::new(),
    )
    .await
    .expect("WHIP ingest setup");
    whip.apply_answer(&handle.answer_sdp, pending).unwrap();

    // Drive the WHIP client: reach Connected, then push IDR access units.
    let whip_cancel = cancel.clone();
    tokio::spawn(async move {
        loop {
            match whip.poll_event(&whip_cancel).await {
                SessionEvent::Connected => break,
                SessionEvent::Disconnected => return,
                _ => {}
            }
        }
        let mut pts: u64 = 0;
        let mut tick = tokio::time::interval(Duration::from_millis(30));
        loop {
            tokio::select! {
                _ = whip_cancel.cancelled() => break,
                _ = tick.tick() => {
                    pts += 2700;
                    whep::write_video_au(&mut whip, pts, &idr_au()).await;
                    let _ = whip.drive_udp_io().await;
                }
            }
        }
    });

    // A reassembled keyframe access unit should reach the hub.
    let got = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match sub.rx.recv().await {
                Ok(f) if f.keyframe => {
                    // Reassembled AU carries all 3 NALs (SPS+PPS+IDR).
                    let starts = f.data.windows(4).filter(|w| *w == [0, 0, 0, 1]).count();
                    return starts >= 3;
                }
                Ok(_) => continue,
                Err(_) => return false,
            }
        }
    })
    .await;

    cancel.cancel();
    assert!(matches!(got, Ok(true)), "WHIP ingest must deliver a reassembled keyframe AU, got {got:?}");
}

// ── H.264 over str0m's own packetizer, end to end ──
//
// Every session registers H.264 and Opus and no other codec (`rtc_config`),
// so the two tests above already carry their video through str0m's RFC 6184
// packetizer and depacketizer, but check little of what arrives: that media
// decrypts at all, and that a reassembled keyframe reaches the hub. The tests
// below check what a viewer or the hub gets, frame by frame, and pass their
// offers through `h264_only` — a no-op on that codec set — so they stay on
// H.264 if another codec joins it. None depends on *which* H.264 payload type
// the answer settles on.

/// GOP length and frame spacing (90 kHz) of the streams below.
const GOP: u64 = 10;
const FRAME_90K: u64 = 3000;

/// The parameter sets of the streams below. No zero bytes, so nothing in them
/// reads as a start code.
const TEST_SPS: &[u8] = &[0x67, 0x42, 0xe0, 0x1f, 0x8c, 0x8d, 0x40, 0x50, 0x1e, 0xd0];
const TEST_PPS: &[u8] = &[0x68, 0xce, 0x3c, 0x80];

/// Annex B: every NAL behind a 4-byte start code (the form str0m's
/// depacketizer emits).
fn annex_b(nalus: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for n in nalus {
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(n);
    }
    out
}

/// A NAL of `len` bytes behind `header`, different per `seed`, with no zero
/// byte in it.
fn nal_body(header: u8, len: usize, seed: u64) -> Vec<u8> {
    let mut nal = vec![header];
    nal.extend((0..len).map(|i| 1 + ((i as u64 * 7 + seed * 13) % 250) as u8));
    nal
}

/// The IDR slice: well past str0m's 1120-byte payload MTU, so it goes as
/// FU-A fragments.
fn test_idr_slice() -> Vec<u8> {
    nal_body(0x65, 4000, 1)
}

/// Frame `k` of the stream as a decoder must receive it: every IDR behind the
/// SPS and PPS, a P slice of its own per frame.
fn decodable_frame(k: u64) -> Vec<u8> {
    if k.is_multiple_of(GOP) {
        annex_b(&[TEST_SPS, TEST_PPS, &test_idr_slice()])
    } else {
        annex_b(&[&nal_body(0x41, 300, k)])
    }
}

/// Keep only H.264 — and the RTX that repairs it — in an SDP's video section.
/// A no-op on an offer that already carries only H.264.
fn h264_only(sdp: &str) -> String {
    use std::collections::HashSet;
    let pt_of = |line: &str, attr: &str| -> Option<String> {
        let rest = line.strip_prefix(attr)?;
        Some(rest.split_whitespace().next()?.to_string())
    };
    let h264 = h264_pts(sdp);
    let mut keep: HashSet<String> = h264.iter().map(|pt| pt.to_string()).collect();
    for line in sdp.lines() {
        if let Some(rest) = line.strip_prefix("a=fmtp:")
            && let Some((pt, params)) = rest.split_once(' ')
            && let Some(apt) = params.split(';').find_map(|p| p.trim().strip_prefix("apt="))
            && apt.parse::<u8>().is_ok_and(|apt| h264.contains(&apt))
        {
            keep.insert(pt.to_string());
        }
    }

    let mut out = String::new();
    let mut in_video = false;
    for line in sdp.lines() {
        if line.starts_with("m=") {
            in_video = line.starts_with("m=video");
            if in_video {
                // m=video <port> <proto> <fmt>... — keep the kept formats.
                let mut parts = line.split(' ');
                let head: Vec<&str> = parts.by_ref().take(3).collect();
                let fmts: Vec<&str> = parts.filter(|pt| keep.contains(*pt)).collect();
                out.push_str(&format!("{} {}\r\n", head.join(" "), fmts.join(" ")));
                continue;
            }
        }
        if in_video {
            let pt = ["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"]
                .iter()
                .find_map(|attr| pt_of(line, attr));
            if pt.is_some_and(|pt| !keep.contains(&pt)) {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

/// The payload types an SDP maps to H.264.
fn h264_pts(sdp: &str) -> std::collections::HashSet<u8> {
    sdp.lines()
        .filter_map(|l| l.strip_prefix("a=rtpmap:"))
        .filter_map(|rest| rest.split_once(' '))
        .filter(|(_, enc)| enc.starts_with("H264/"))
        .filter_map(|(pt, _)| pt.parse().ok())
        .collect()
}

/// The fault Chrome showed: relay WHEP video arrived, decoded never, and the
/// browser asked for a keyframe (PLI) forever.
///
/// The viewer joins a stream whose sender carried its SPS / PPS on the first
/// IDR only, after a later IDR. Every frame it receives must be one whole
/// access unit — at its own RTP timestamp, exactly the bytes a decoder needs,
/// with every IDR (the cached one it is primed with, and every live one)
/// behind the SPS and PPS. Before the fix the relay RTP-packetized each NAL
/// itself and wrote every packet to str0m as a frame, which str0m packetized
/// again: the viewer reassembled type-28 "NAL units" from the IDR, each
/// fragment its own frame, and no SPS or PPS ahead of an IDR that had none.
#[tokio::test]
async fn whep_viewer_receives_whole_h264_access_units_it_can_start_decoding_on() {
    use bilbycast_relay::distribution::webrtc::session::{
        SessionConfig, SessionEvent, WebrtcSession,
    };
    use bilbycast_relay::distribution::whep;

    let hub = Arc::new(DistributionHub::new());
    let cancel = CancellationToken::new();
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    // What the sender sends: its parameter sets on frame 0 only.
    let sent = |k: u64| -> (Bytes, bool) {
        let idr = k.is_multiple_of(GOP);
        let au = match k {
            0 => annex_b(&[TEST_SPS, TEST_PPS, &test_idr_slice()]),
            _ if idr => annex_b(&[&test_idr_slice()]),
            _ => decodable_frame(k),
        };
        (au.into(), idr)
    };
    // The history the viewer missed, up to an IDR without parameter sets —
    // the keyframe it is primed with.
    let publisher = hub.claim("mid-join");
    for k in 0..=GOP {
        let (au, idr) = sent(k);
        publisher.publish(EsFrame::video(k * FRAME_90K, au, idr));
    }

    let client_cfg = SessionConfig { bind_addr: "127.0.0.1:0".parse().unwrap(), public_ip: Some(lo), ice_lite: false };
    let mut client = WebrtcSession::new(&client_cfg).await.unwrap();
    let (offer_sdp, pending) = client.create_offer(true, false, false).unwrap();
    let offer_sdp = h264_only(&offer_sdp);
    let (whep_events, _whep_rx) = bilbycast_relay::manager::events::event_channel();
    let handle = whep::create_and_spawn_viewer(
        hub.clone(),
        "mid-join".to_string(),
        &offer_sdp,
        Some(lo),
        cancel.clone(),
        &TaskTracker::new(),
        whep_events,
    )
    .await
    .expect("WHEP setup");
    let h264 = h264_pts(&handle.answer_sdp);
    assert!(!h264.is_empty(), "the answer must carry H.264:\n{}", handle.answer_sdp);
    client.apply_answer(&handle.answer_sdp, pending).unwrap();

    // The live stream, on from where the history stopped, published by the
    // same ingest while the viewer receives.
    let live = async {
        let mut k = GOP;
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        loop {
            tick.tick().await;
            k += 1;
            let (au, idr) = sent(k);
            publisher.publish(EsFrame::video(k * FRAME_90K, au, idr));
        }
    };

    // Every frame the viewer reassembles: (RTP timestamp, bytes).
    let mut frames: Vec<(u64, Vec<u8>)> = Vec::new();
    let client_cancel = CancellationToken::new();
    let receive = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match client.poll_event(&client_cancel).await {
                SessionEvent::MediaData { pt, data, rtp_time, .. } => {
                    assert!(
                        h264.contains(&*pt),
                        "media on PT {pt}, not one of the H.264 PTs {h264:?}"
                    );
                    frames.push((rtp_time.numer(), data.to_vec()));
                    let idrs = frames
                        .iter()
                        .filter(|(t, _)| (t / FRAME_90K).is_multiple_of(GOP))
                        .map(|(t, _)| *t)
                        .collect::<std::collections::HashSet<_>>()
                        .len();
                    if idrs >= 2 && frames.len() > 2 * GOP as usize {
                        return true;
                    }
                }
                SessionEvent::Disconnected => return false,
                _ => {}
            }
        }
    });
    let done = tokio::select! {
        done = receive => done,
        _ = live => unreachable!("the live publisher never ends"),
    };
    cancel.cancel();
    assert!(
        matches!(done, Ok(true)),
        "viewer must receive two IDRs' worth of frames, got {done:?} after {} frames",
        frames.len()
    );

    for (i, (t, data)) in frames.iter().enumerate() {
        assert_eq!(t % FRAME_90K, 0, "frame {i}: RTP timestamp {t} is not a frame's");
        let k = t / FRAME_90K;
        assert!(k >= GOP, "frame {i}: k={k} predates the viewer's join");
        let expected = decodable_frame(k);
        assert!(
            data == &expected,
            "frame {i} (k={k}, {}): {} bytes, NAL types {:?}; expected {} bytes, NAL types {:?}",
            if k.is_multiple_of(GOP) { "IDR" } else { "P" },
            data.len(),
            nal_types(data),
            expected.len(),
            nal_types(&expected),
        );
    }
    assert!(
        frames.windows(2).all(|w| w[0].0 < w[1].0),
        "one frame per access unit, timestamps rising: {:?}",
        frames.iter().map(|(t, _)| t).collect::<Vec<_>>()
    );
}

/// NAL types of an Annex-B buffer, for assertion messages.
fn nal_types(au: &[u8]) -> Vec<u8> {
    bilbycast_relay::distribution::es::split_annex_b_nalus(au)
        .iter()
        .map(|n| n[0] & 0x1f)
        .collect()
}

/// A filler data NAL unit (type 12): its header, `0xff` padding, the RBSP stop
/// bit.
const TEST_FILLER: &[u8] = &[0x0c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x80];

/// A CBR source pads its access units with filler data, and a WHEP viewer is
/// sent every one of them without it: the frames it reassembles are exactly
/// [`decodable_frame`]'s. str0m 0.24 dropped filler in its packetizer, 0.26
/// sends it (#1079), and `WebrtcSession::write_media` takes it out first. An
/// Opus frame whose first byte reads as a filler NAL header reaches the viewer
/// untouched: only an H.264 payload type is stripped.
#[tokio::test]
async fn a_whep_viewer_is_sent_no_h264_filler() {
    use bilbycast_relay::distribution::webrtc::session::{
        SessionConfig, SessionEvent, WebrtcSession,
    };
    use bilbycast_relay::distribution::whep;

    let hub = Arc::new(DistributionHub::new());
    let cancel = CancellationToken::new();
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    // Filler behind the IDR slice; around a P slice, behind 3-byte start
    // codes and a 4-byte one.
    let sent = |k: u64| -> Bytes {
        if k.is_multiple_of(GOP) {
            annex_b(&[TEST_SPS, TEST_PPS, &test_idr_slice(), TEST_FILLER]).into()
        } else {
            [
                &[0, 0, 1][..],
                TEST_FILLER,
                &[0, 0, 1],
                &nal_body(0x41, 300, k),
                &[0, 0, 0, 1],
                TEST_FILLER,
            ]
            .concat()
            .into()
        }
    };
    const OPUS: &[u8] = &[0x0c, 0xff, 0x80];
    let publisher = hub.claim("cbr");
    publisher.publish(EsFrame::video(0, sent(0), true));

    let client_cfg = SessionConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_ip: Some(lo),
        ice_lite: false,
    };
    let mut client = WebrtcSession::new(&client_cfg).await.unwrap();
    let (offer_sdp, pending) = client.create_offer(true, true, false).unwrap();
    let offer_sdp = h264_only(&offer_sdp);
    let (whep_events, _whep_rx) = bilbycast_relay::manager::events::event_channel();
    let handle = whep::create_and_spawn_viewer(
        hub.clone(),
        "cbr".to_string(),
        &offer_sdp,
        Some(lo),
        cancel.clone(),
        &TaskTracker::new(),
        whep_events,
    )
    .await
    .expect("WHEP setup");
    let h264 = h264_pts(&handle.answer_sdp);
    assert!(
        !h264.is_empty(),
        "the answer must carry H.264:\n{}",
        handle.answer_sdp
    );
    client.apply_answer(&handle.answer_sdp, pending).unwrap();

    // The ingest publishes while the viewer receives.
    let live = async {
        let mut k = 0;
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        loop {
            tick.tick().await;
            k += 1;
            let pts = k * FRAME_90K;
            publisher.publish(EsFrame::video(pts, sent(k), k.is_multiple_of(GOP)));
            publisher.publish(EsFrame::audio(pts, Bytes::from_static(OPUS)));
        }
    };

    // Every video frame the viewer reassembles, (RTP timestamp, bytes), and
    // every audio frame's bytes.
    let mut frames: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut audio: Vec<Vec<u8>> = Vec::new();
    let client_cancel = CancellationToken::new();
    let receive = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match client.poll_event(&client_cancel).await {
                SessionEvent::MediaData {
                    pt, data, rtp_time, ..
                } => {
                    if h264.contains(&*pt) {
                        frames.push((rtp_time.numer(), data.to_vec()));
                    } else {
                        audio.push(data.to_vec());
                    }
                    let idrs = frames
                        .iter()
                        .filter(|(t, _)| (t / FRAME_90K).is_multiple_of(GOP))
                        .count();
                    if idrs >= 2 && frames.len() > GOP as usize && !audio.is_empty() {
                        return true;
                    }
                }
                SessionEvent::Disconnected => return false,
                _ => {}
            }
        }
    });
    let done = tokio::select! {
        done = receive => done,
        _ = live => unreachable!("the live publisher never ends"),
    };
    cancel.cancel();
    assert!(
        matches!(done, Ok(true)),
        "viewer must receive two IDRs and audio, got {done:?} after {} video and {} audio frames",
        frames.len(),
        audio.len()
    );

    for (i, (t, data)) in frames.iter().enumerate() {
        assert_eq!(
            t % FRAME_90K,
            0,
            "frame {i}: RTP timestamp {t} is not a frame's"
        );
        let k = t / FRAME_90K;
        assert!(
            data == &decodable_frame(k),
            "frame {i} (k={k}): {} bytes, NAL types {:?}",
            data.len(),
            nal_types(data),
        );
    }
    assert!(audio.iter().all(|a| a == OPUS), "audio frames {audio:02x?}");
}

/// A Main-profile stream goes out to a WHEP viewer on the viewer's Main PT,
/// chosen from the stream's SPS (`h264_pt_for_sps`, shared with
/// bilbycast-edge); it went out on the first packetization-mode=1 PT the
/// viewer accepted, Baseline, whatever the stream's profile. The viewer
/// offers the relay's own H.264 set: Baseline on PT 127, Main on PT 123.
#[tokio::test]
async fn a_whep_viewer_is_sent_a_main_stream_on_its_main_pt() {
    use bilbycast_relay::distribution::webrtc::session::{
        SessionConfig, SessionEvent, WebrtcSession,
    };
    use bilbycast_relay::distribution::whep;

    /// [`TEST_SPS`] as Main profile with constraint_set1, as x264 writes it.
    const MAIN_SPS: &[u8] = &[0x67, 0x4d, 0x40, 0x1f, 0x8c, 0x8d, 0x40, 0x50, 0x1e, 0xd0];
    let frame = |k: u64| -> (Bytes, bool) {
        let idr = k.is_multiple_of(GOP);
        let au = if idr {
            annex_b(&[MAIN_SPS, TEST_PPS, &test_idr_slice()])
        } else {
            annex_b(&[&nal_body(0x41, 300, k)])
        };
        (au.into(), idr)
    };
    let hub = Arc::new(DistributionHub::new());
    let cancel = CancellationToken::new();
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let publisher = hub.claim("main");
    let (au, idr) = frame(0);
    publisher.publish(EsFrame::video(0, au, idr));

    let client_cfg = SessionConfig { bind_addr: "127.0.0.1:0".parse().unwrap(), public_ip: Some(lo), ice_lite: false };
    let mut client = WebrtcSession::new(&client_cfg).await.unwrap();
    let (offer_sdp, pending) = client.create_offer(true, false, false).unwrap();
    let offer_sdp = h264_only(&offer_sdp);
    let (whep_events, _whep_rx) = bilbycast_relay::manager::events::event_channel();
    let handle = whep::create_and_spawn_viewer(
        hub.clone(),
        "main".to_string(),
        &offer_sdp,
        Some(lo),
        cancel.clone(),
        &TaskTracker::new(),
        whep_events,
    )
    .await
    .expect("WHEP setup");
    client.apply_answer(&handle.answer_sdp, pending).unwrap();

    // The live stream, published by the same ingest while the viewer receives.
    let live = async {
        let mut k = 0;
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        loop {
            tick.tick().await;
            k += 1;
            let (au, idr) = frame(k);
            publisher.publish(EsFrame::video(k * FRAME_90K, au, idr));
        }
    };

    let mut pts = Vec::new();
    let client_cancel = CancellationToken::new();
    let receive = tokio::time::timeout(Duration::from_secs(20), async {
        while pts.len() < 2 * GOP as usize {
            match client.poll_event(&client_cancel).await {
                SessionEvent::MediaData { pt, .. } => pts.push(*pt),
                SessionEvent::Disconnected => return false,
                _ => {}
            }
        }
        true
    });
    let heard = tokio::select! {
        heard = receive => heard,
        _ = live => unreachable!("the live publisher never ends"),
    };
    cancel.cancel();
    assert!(matches!(heard, Ok(true)), "the viewer heard {} frames", pts.len());
    assert!(pts.iter().all(|&pt| pt == 123), "video came on PTs {pts:?}");
}

/// `es::MAX_PARAM_SETS_ON_THE_WIRE` is str0m's real limit: an IDR whose SPS
/// and PPS add up to it reaches the viewer behind both, and one a byte over
/// it reaches the viewer bare — str0m's packetizer drops the STAP-A. The hub
/// does not insert parameter sets past that budget, because they would never
/// arrive; this pins the budget against the packetizer rather than against
/// a reading of its source.
#[tokio::test]
async fn parameter_sets_past_the_stap_a_budget_never_reach_a_viewer() {
    use bilbycast_relay::distribution::es::{MAX_PARAM_SET_BYTES, MAX_PARAM_SETS_ON_THE_WIRE};
    use bilbycast_relay::distribution::webrtc::session::{
        SessionConfig, SessionEvent, WebrtcSession,
    };
    use bilbycast_relay::distribution::whep;

    let hub = Arc::new(DistributionHub::new());
    let cancel = CancellationToken::new();
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    // Even frames: SPS + PPS exactly at the budget. Odd: one byte over. Each
    // carries its own, so the hub inserts nothing and str0m gets them as sent.
    let frame = |k: u64| -> Vec<u8> {
        let pps_len = MAX_PARAM_SETS_ON_THE_WIRE - MAX_PARAM_SET_BYTES + (k % 2) as usize;
        annex_b(&[
            &nal_body(0x67, MAX_PARAM_SET_BYTES - 1, k),
            &nal_body(0x68, pps_len - 1, k),
            &test_idr_slice(),
        ])
    };
    let client_cfg = SessionConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_ip: Some(lo),
        ice_lite: false,
    };
    let mut client = WebrtcSession::new(&client_cfg).await.unwrap();
    let (offer_sdp, pending) = client.create_offer(true, false, false).unwrap();
    let (whep_events, _whep_rx) = bilbycast_relay::manager::events::event_channel();
    let handle = whep::create_and_spawn_viewer(
        hub.clone(),
        "budget".to_string(),
        &h264_only(&offer_sdp),
        Some(lo),
        cancel.clone(),
        &TaskTracker::new(),
        whep_events,
    )
    .await
    .expect("WHEP setup");
    client.apply_answer(&handle.answer_sdp, pending).unwrap();

    let pub_hub = hub.clone();
    let pub_cancel = cancel.clone();
    tokio::spawn(async move {
        let publisher = pub_hub.claim("budget");
        let mut k = 0;
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        loop {
            tokio::select! {
                _ = pub_cancel.cancelled() => break,
                _ = tick.tick() => {
                    publisher.publish(EsFrame::video(k * FRAME_90K, frame(k).into(), true));
                    k += 1;
                }
            }
        }
    });

    let mut frames: Vec<(u64, Vec<u8>)> = Vec::new();
    let client_cancel = CancellationToken::new();
    let done = tokio::time::timeout(Duration::from_secs(20), async {
        while frames.len() < 6 {
            match client.poll_event(&client_cancel).await {
                SessionEvent::MediaData { data, rtp_time, .. } => {
                    frames.push((rtp_time.numer() / FRAME_90K, data.to_vec()));
                }
                SessionEvent::Disconnected => return false,
                _ => {}
            }
        }
        true
    })
    .await;
    cancel.cancel();
    assert!(
        matches!(done, Ok(true)),
        "got {} frames: {done:?}",
        frames.len()
    );

    for (k, data) in &frames {
        if k % 2 == 0 {
            assert_eq!(
                data,
                &frame(*k),
                "frame {k}: SPS + PPS at the budget arrive"
            );
        } else {
            assert_eq!(
                nal_types(data),
                vec![5],
                "frame {k}: SPS + PPS a byte past the budget are dropped by str0m"
            );
        }
    }
    assert!(frames.iter().any(|(k, _)| k % 2 == 0) && frames.iter().any(|(k, _)| k % 2 == 1));
}

/// WHIP ingest over str0m's H.264 packetizer: str0m hands the relay one whole
/// Annex-B frame per `MediaData`, and the access unit must reach the hub as
/// it came — no doubled start code — with every IDR flagged a keyframe. The
/// keyframe test used to read the frame's first byte, a start code's zero,
/// so no WHIP-ingested frame was ever flagged.
#[tokio::test]
async fn whip_ingest_publishes_whole_h264_access_units_and_flags_every_idr() {
    use bilbycast_relay::distribution::es::au_is_idr;
    use bilbycast_relay::distribution::webrtc::session::{
        SessionConfig, SessionEvent, WebrtcSession,
    };
    use bilbycast_relay::distribution::{whep, whip_ingest};

    let hub = Arc::new(DistributionHub::new());
    let cancel = CancellationToken::new();
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let mut sub = hub.subscribe("whip-h264");

    let whip_cfg = SessionConfig { bind_addr: "127.0.0.1:0".parse().unwrap(), public_ip: Some(lo), ice_lite: false };
    let mut whip = WebrtcSession::new(&whip_cfg).await.unwrap();
    let (offer, pending) = whip.create_offer(true, false, true).unwrap();
    let offer = h264_only(&offer);
    let handle = whip_ingest::create_and_spawn_ingest(
        hub.clone(),
        "whip-h264".to_string(),
        &offer,
        Some(lo),
        cancel.clone(),
        &TaskTracker::new(),
    )
    .await
    .expect("WHIP ingest setup");
    assert!(!h264_pts(&handle.answer_sdp).is_empty(), "the answer must carry H.264");
    whip.apply_answer(&handle.answer_sdp, pending).unwrap();

    // The publisher: a libwebrtc-like sender, parameter sets on every IDR.
    let whip_cancel = cancel.clone();
    tokio::spawn(async move {
        loop {
            match whip.poll_event(&whip_cancel).await {
                SessionEvent::Connected => break,
                SessionEvent::Disconnected => return,
                _ => {}
            }
        }
        whip.drain_pending_events();
        let mut k = 0;
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        loop {
            tokio::select! {
                _ = whip_cancel.cancelled() => break,
                _ = tick.tick() => {
                    whep::write_video_au(&mut whip, k * FRAME_90K, &decodable_frame(k)).await;
                    let _ = whip.drive_udp_io().await;
                    k += 1;
                }
            }
        }
    });

    let mut frames = Vec::new();
    let done = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match sub.rx.recv().await {
                Ok(f) => {
                    frames.push(f);
                    if frames.iter().filter(|f| au_is_idr(&f.data)).count() >= 2 {
                        return true;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return false,
            }
        }
    })
    .await;
    cancel.cancel();
    assert!(
        matches!(done, Ok(true)),
        "two IDR access units must reach the hub, got {done:?} after {} frames; NAL types of the first: {:?}",
        frames.len(),
        frames.iter().take(12).map(|f| nal_types(&f.data)).collect::<Vec<_>>()
    );

    for f in &frames {
        assert_eq!(f.pts_90k % FRAME_90K, 0, "PTS {} is not a frame's", f.pts_90k);
        let k = f.pts_90k / FRAME_90K;
        let expected = decodable_frame(k);
        assert!(
            f.data[..] == expected[..],
            "k={k}: {} bytes, NAL types {:?}; expected {} bytes, NAL types {:?}",
            f.data.len(),
            nal_types(&f.data),
            expected.len(),
            nal_types(&expected),
        );
        assert_eq!(f.keyframe, k.is_multiple_of(GOP), "k={k}: keyframe flag");
    }
}

/// Runtime config: flipping `require_viewer_token` on the control cell (as the
/// manager's `configure_distribution` push does) changes the live WHEP gate —
/// proving the manager-owned runtime config reaches the request handlers.
#[tokio::test]
async fn runtime_control_flips_viewer_gate() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use bilbycast_relay::config::DistributionConfig;
    use bilbycast_relay::distribution::hub::DistributionHub as Hub;
    use bilbycast_relay::distribution::origin::OriginStore;
    use bilbycast_relay::distribution::{build_router, DistributionState};
    use bilbycast_relay::distribution_control::DistUpdate;
    use bilbycast_relay::manager::events::event_channel;

    let cancel = CancellationToken::new();
    let hub = Arc::new(Hub::new());
    let (events, _rx) = event_channel();
    // Start ungated (no viewer token required).
    let cfg = DistributionConfig { require_viewer_token: false, require_ingest_token: false, ..Default::default() };
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let state = DistributionState::new(hub, Arc::new(OriginStore::new(test_origin_config(8, 1 << 30)).unwrap()), cfg, control.clone(), cancel.clone(), events);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    async fn post(addr: SocketAddr, path: &str, body: &str) -> u16 {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).lines().next().unwrap_or("").split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
    }

    // Gate OFF: a WHEP POST is NOT rejected for a missing token (it fails later
    // on the bogus SDP → 400, not 401).
    let before = post(addr, "/whep/teststream", "v=0\r\n").await;
    assert_ne!(before, 401, "gate should be off initially (got {before})");

    // Manager pushes require_viewer_token=true + a secret.
    control.apply(DistUpdate {
        token_secret: Some("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into()),
        require_viewer_token: Some(true),
        ..Default::default()
    });

    // Gate ON: the same tokenless request is now rejected with 401.
    let after = post(addr, "/whep/teststream", "v=0\r\n").await;
    assert_eq!(after, 401, "viewer gate must be enforced after the runtime push (got {after})");

    // ── The `?token=` form, through the REAL router ──
    //
    // This is the wiring test the helper-level unit tests cannot be. The bug
    // was never in a parser: `whep_offer` had no access to the query string at
    // all. Deleting `RawQuery(query): RawQuery` from the handler's extractor
    // list (and passing `None` at the call site) leaves `token_from_query`
    // fully intact and every unit test green — but turns this assertion red,
    // because the request then presents no credential and 401s.
    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;

    let tok = token::mint_viewer_token(SECRET, "teststream", exp).expect("mint");
    let admitted = post(addr, &format!("/whep/teststream?token={tok}"), "v=0\r\n").await;
    assert_ne!(admitted, 401, "?token= must be accepted by the WHEP gate (got {admitted})");

    // …and it must be checked on merit, not merely present: a token minted for
    // a DIFFERENT stream is rejected, so this is authentication and not a
    // "any token unlocks any stream" hole.
    let wrong_stream = token::mint_viewer_token(SECRET, "otherstream", exp).expect("mint");
    let rejected = post(addr, &format!("/whep/teststream?token={wrong_stream}"), "v=0\r\n").await;
    assert_eq!(rejected, 403, "a token for another stream must be refused (got {rejected})");

    cancel.cancel();
}

/// `require_origin_token` gates the CMAF/LL-HLS tier, through the real router.
///
/// This is the wiring test the helper-level unit tests cannot be. The whole
/// point of the flag is that `GET /origin/...` is otherwise reachable with no
/// credential, so a WHEP viewer gate is bypassable on any stream that also
/// runs the CMAF tier. Deleting the `HeaderMap` / `RawQuery` extractors from
/// `origin_get` leaves every token helper intact and every unit test green,
/// and turns this red.
#[tokio::test]
async fn origin_get_gate_is_off_by_default_and_enforced_when_pushed() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use bilbycast_relay::config::DistributionConfig;
    use bilbycast_relay::distribution::hub::DistributionHub as Hub;
    use bilbycast_relay::distribution::origin::OriginStore;
    use bilbycast_relay::distribution::{build_router, DistributionState};
    use bilbycast_relay::distribution_control::DistUpdate;
    use bilbycast_relay::manager::events::event_channel;

    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    let cancel = CancellationToken::new();
    let hub = Arc::new(Hub::new());
    let (events, _rx) = event_channel();
    let cfg = DistributionConfig {
        require_viewer_token: false,
        require_ingest_token: false,
        ..Default::default()
    };
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let origin = Arc::new(OriginStore::new(test_origin_config(8, 1 << 30)).unwrap());
    // Seed BOTH renditions with a real object, so a 200 means "served" and not
    // "not found" -- the point of the test is which of them a token admits.
    for stream in ["teststream", "teststream-proxy"] {
        origin
            .put(stream, "seg-00000.m4s", axum::body::Bytes::from_static(b"abcd"))
            .await
            .expect("seed segment");
    }
    let state = DistributionState::new(
        hub,
        origin,
        cfg,
        control.clone(),
        cancel.clone(),
        events,
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
            .await;
    });

    async fn get(addr: SocketAddr, path: &str, bearer: Option<&str>) -> u16 {
        let auth = bearer
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\n{auth}Connection: close\r\n\r\n");
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf)
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0)
    }

    const OBJ: &str = "/origin/teststream/seg-00000.m4s";

    // Default OFF: the CDN case. No credential, served.
    assert_eq!(
        get(addr, OBJ, None).await,
        200,
        "the origin must be open by default -- a CDN pulls with no credential"
    );

    control.apply(DistUpdate {
        token_secret: Some(SECRET.into()),
        require_origin_token: Some(true),
        ..Default::default()
    });

    // ON: the same request is now refused.
    assert_eq!(
        get(addr, OBJ, None).await,
        401,
        "origin GET must be gated once the manager pushes require_origin_token"
    );

    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;

    // Both credential forms, because a segment fetch from hls.js can carry a
    // header but the first manifest fetch on native HLS cannot.
    let tok = token::mint_viewer_token(SECRET, "teststream", exp).expect("mint");
    assert_eq!(
        get(addr, OBJ, Some(&tok)).await,
        200,
        "a valid bearer token must be admitted"
    );
    assert_eq!(
        get(addr, &format!("{OBJ}?token={tok}"), None).await,
        200,
        "?token= must be admitted too"
    );

    // Checked on merit: a token for an unrelated stream is refused, so this is
    // authentication and not "any token unlocks any stream".
    let wrong = token::mint_viewer_token(SECRET, "otherstream", exp).expect("mint");
    assert_eq!(
        get(addr, OBJ, Some(&wrong)).await,
        403,
        "a token for an unrelated stream must be refused"
    );

    // ONE token covers the pair. The DVR player fetches `{stream}` and
    // `{stream}-proxy`; requiring a token each made the main rendition play
    // while the first shuttle silently buffered nothing.
    assert_eq!(
        get(addr, "/origin/teststream-proxy/seg-00000.m4s", Some(&tok)).await,
        200,
        "the source's token must also admit its derived rendition"
    );

    // ...but only in that direction. Handing someone the low-resolution
    // rendition must not hand them the full-resolution one.
    let proxy_only = token::mint_viewer_token(SECRET, "teststream-proxy", exp).expect("mint");
    assert_eq!(
        get(addr, OBJ, Some(&proxy_only)).await,
        403,
        "a rendition token must not grant its source"
    );

    // The gate must run BEFORE the store is consulted, or a 404-vs-401 split
    // tells an unauthenticated caller which segments exist.
    assert_eq!(
        get(addr, "/origin/teststream/seg-99999.m4s", None).await,
        401,
        "a missing object must not leak its absence to an unauthenticated caller"
    );

    cancel.cancel();
}

/// Cascade end-to-end: an UPSTREAM relay serves a stream over WHEP; a
/// DOWNSTREAM relay pulls it as a WHEP client (real HTTP signalling + real
/// ICE/DTLS/SRTP) and republishes it into its own hub for its own viewers.
/// Proves the relay-to-relay scale path.
#[tokio::test]
async fn cascade_pulls_upstream_whep_and_republishes() {
    use std::net::SocketAddr;

    use bilbycast_relay::config::{CascadeSource, DistributionConfig};
    use bilbycast_relay::distribution::hub::DistributionHub as Hub;
    use bilbycast_relay::distribution::origin::OriginStore;
    use bilbycast_relay::distribution::{build_router, cascade, DistributionState};
    use bilbycast_relay::manager::events::event_channel;

    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let cancel = CancellationToken::new();

    // ── Upstream relay: a hub + a real WHEP HTTP server ──
    let up_hub = Arc::new(Hub::new());
    let (up_events, _up_rx) = event_channel();
    let up_cfg = DistributionConfig {
        require_viewer_token: false,
        require_ingest_token: false,
        ..Default::default()
    };
    let up_control = DistributionControl::new(
        RuntimeDistConfig::from_config(&up_cfg, Some(lo)),
        up_cfg.cascade_sources.clone(),
    );
    let up_state = DistributionState::new(
        up_hub.clone(),
        Arc::new(OriginStore::new(test_origin_config(8, 1 << 30)).unwrap()),
        up_cfg,
        up_control,
        cancel.clone(),
        up_events,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let router = build_router(up_state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    // Publisher feeding the upstream hub.
    let pub_hub = up_hub.clone();
    let pub_cancel = cancel.clone();
    tokio::spawn(async move {
        let publisher = pub_hub.claim("big-game");
        let mut pts: u64 = 0;
        publisher.publish(EsFrame::video(pts, idr_au(), true));
        let mut tick = tokio::time::interval(Duration::from_millis(30));
        loop {
            tokio::select! {
                _ = pub_cancel.cancelled() => break,
                _ = tick.tick() => {
                    pts += 2700;
                    if pts.is_multiple_of(27_000) {
                        publisher.publish(EsFrame::video(pts, idr_au(), true));
                    } else {
                        publisher.publish(EsFrame::video(pts, Bytes::from_static(&[0,0,0,1,0x41,0x9a]), false));
                    }
                    publisher.publish(EsFrame::audio(pts, Bytes::from_static(&[0xfc,0x22])));
                }
            }
        }
    });

    // ── Downstream relay: cascade pull into a local hub ──
    let down_hub = Arc::new(Hub::new());
    let mut sub = down_hub.subscribe("regional-copy");
    let source = CascadeSource {
        upstream_whep_url: format!("http://{up_addr}/whep/big-game"),
        local_stream: "regional-copy".to_string(),
        token: None,
    };
    let casc_hub = down_hub.clone();
    let casc_cancel = cancel.clone();
    tokio::spawn(async move { cascade::run_cascade(casc_hub, source, Some(lo), casc_cancel.clone(), casc_cancel).await; });

    // A keyframe access unit must reach the DOWNSTREAM hub, having traversed:
    // publisher -> upstream hub -> upstream WHEP viewer (SRTP) -> cascade client
    // -> downstream hub.
    let got = tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            match sub.rx.recv().await {
                Ok(f) if f.keyframe => return true,
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return false,
            }
        }
    })
    .await;

    cancel.cancel();
    assert!(matches!(got, Ok(true)), "cascade must republish a keyframe downstream, got {got:?}");
}

async fn recv_timeout(
    rx: &mut tokio::sync::broadcast::Receiver<Arc<EsFrame>>,
) -> Arc<EsFrame> {
    tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("frame did not arrive in time")
        .expect("broadcast closed")
}

/// A quinn client that trusts any cert, speaking the distribution ALPN.
fn make_ingest_client() -> Endpoint {
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    let mut crypto = bilbycast_relay::tls::client_config_builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"bilbycast-distribution".to_vec()];
    let mut transport = TransportConfig::default();
    transport.max_concurrent_uni_streams(64u32.into());
    let mut client_config =
        ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap()));
    client_config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_config);
    endpoint
}

#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _s: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _n: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, ED25519,
        ]
    }
}

/// The whole clip lifecycle, over HTTP, through the real router.
///
/// Every other clip test drives `OriginStore` directly, which cannot see the
/// three things most likely to break here. The first is route ordering:
/// `/origin/{stream}/clips` and `/origin/{stream}/{file}` both match that
/// path, and if the object route wins, asking for the clip list serves a 404
/// for a segment named "clips" — with the store perfectly correct underneath.
/// The second is that the clips live on their own routers with their own body
/// limits, merged into the object router; a merge that drops them leaves every
/// helper green and every endpoint gone.
///
/// The third is the gate. Every clip verb needs a credential, and none of them
/// rides `require_origin_token` — the *read* flag, which ships off so a CDN can
/// pull a public feed. Hanging the origin's only destructive verb off that
/// switch meant a default-configured relay answered an anonymous
/// `DELETE .../clips/<name>.mp4` with 204, and an anonymous `POST .../clips`
/// with 202 — commissioning decode work on somebody's edge. This test drives
/// the whole lifecycle with credentials AND asserts the refusals, because an
/// earlier version of it pinned the unauthenticated 204 as correct.
#[tokio::test]
async fn the_clip_lifecycle_works_over_http() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use bilbycast_relay::distribution::hub::DistributionHub as Hub;
    use bilbycast_relay::distribution::origin::OriginStore;
    use bilbycast_relay::distribution::{build_router, token, DistributionState};
    use bilbycast_relay::distribution_control::DistUpdate;

    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    let cancel = CancellationToken::new();
    let hub = Arc::new(Hub::new());
    let (events, _rx) = event_channel();
    // Both gates OFF, and the origin read gate at its shipped default — the
    // configuration in which the clip surface used to be wide open.
    let cfg = DistributionConfig {
        require_viewer_token: false,
        require_ingest_token: false,
        ..Default::default()
    };
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let origin = Arc::new(OriginStore::new(test_origin_config(8, 1 << 30)).unwrap());
    let state = DistributionState::new(hub, origin, cfg, control.clone(), cancel.clone(), events);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ =
            axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    control.apply(DistUpdate {
        token_secret: Some(SECRET.into()),
        ..Default::default()
    });
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let viewer = token::mint_viewer_token(SECRET, "feed", exp).unwrap();
    let ingest = token::mint_ingest_token(SECRET, "feed", exp).unwrap();

    /// Returns (status, body). Written by hand rather than with a client crate
    /// so the test depends on nothing the relay does not already carry.
    async fn req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        content_type: &str,
        bearer: Option<&str>,
    ) -> (u16, String) {
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
        if let Some(t) = bearer {
            head.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        if let Some(b) = body {
            head.push_str(&format!(
                "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }
        head.push_str("\r\n");
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(head.as_bytes()).await.unwrap();
        if let Some(b) = body {
            s.write_all(b).await.unwrap();
        }
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status = text
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        // Split head from body on the blank line; the body may be binary, and
        // lossy is fine because every assertion below is on ASCII.
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (status, body)
    }

    const ASK: &str = r#"{"pre_secs":10,"post_secs":20,"clips":[
        {"at":"2026-09-07T10:00:00Z","name":"10-00-00-00 - Goal"}]}"#;
    const CLIP: &str = "/origin/feed/clips/10-00-00-00%20-%20Goal.mp4";

    // 0. With no credential, nothing on the clip surface answers — whatever
    //    `require_origin_token` says. This is the whole point of the gate:
    //    POST commissions work on an edge and DELETE destroys an operator's
    //    footage, and neither may ride a read flag that ships off.
    for (method, path, payload) in [
        ("POST", "/origin/feed/clips", Some(ASK.as_bytes())),
        ("GET", "/origin/feed/clips", None),
        ("GET", CLIP, None),
        ("DELETE", CLIP, None),
        ("PUT", CLIP, Some(b"x".as_slice())),
    ] {
        let (st, _) = req(addr, method, path, payload, "application/json", None).await;
        assert_eq!(st, 401, "{method} {path} was answered without a credential");
    }

    // 0b. A feed the relay holds nothing for — dropped by the manager, under a
    //     token that outlived it — is refused with a sentence the player shows.
    //     Not `404`: the player reads that as a relay without clip export.
    let (st, body) = req(
        addr,
        "POST",
        "/origin/feed/clips",
        Some(ASK.as_bytes()),
        "application/json",
        Some(&viewer),
    )
    .await;
    assert_eq!(
        st, 410,
        "a clip was asked for on a feed the relay does not hold: {body}"
    );
    assert!(
        body.contains("no longer holds this feed"),
        "the refusal does not say why: {body}"
    );

    // The feed is ingested, which gives it the directory clips are filed in.
    let (st, body) = req(
        addr,
        "PUT",
        "/origin/feed/seg-00001.m4s",
        Some(b"x"),
        "video/iso.segment",
        Some(&ingest),
    )
    .await;
    assert_eq!(
        st, 201,
        "the segment PUT that gives the feed its directory failed: {body}"
    );

    // 1. Requesting a clip is accepted, and this is the route-ordering check:
    //    a POST that fell through to the object route could not answer 202.
    let (st, _) = req(addr, "POST", "/origin/feed/clips", Some(ASK.as_bytes()), "application/json", Some(&viewer)).await;
    assert_eq!(st, 202, "POST /origin/feed/clips was not routed to the clip handler");

    // 2. It lists, unfinished. A `clips` swallowed by `{file}` would 404 here.
    let (st, body) = req(addr, "GET", "/origin/feed/clips", None, "", Some(&viewer)).await;
    assert_eq!(st, 200, "GET /origin/feed/clips did not reach the list handler: {body}");
    assert!(body.contains("10-00-00-00 - Goal"), "the requested clip is not listed: {body}");
    assert!(body.contains("\"ready\":false"), "a clip nothing has cut yet reads as ready: {body}");

    // 3. The edge uploads the cut. Percent-encoded, as a browser would send it.
    //    A viewer token is not enough — writing here is the edge's job.
    let (st, _) = req(addr, "PUT", CLIP, Some(b"ftypisomMOOVDATA"), "video/mp4", Some(&viewer)).await;
    assert_eq!(st, 401, "a viewer token was allowed to write a clip");
    let (st, _) = req(addr, "PUT", CLIP, Some(b"ftypisomMOOVDATA"), "video/mp4", Some(&ingest)).await;
    assert_eq!(st, 201, "the edge could not upload a finished clip");

    // 4. Now it is ready, and carries its size.
    let (_, body) = req(addr, "GET", "/origin/feed/clips", None, "", Some(&viewer)).await;
    assert!(body.contains("\"ready\":true"), "an uploaded clip still reads as pending: {body}");
    assert!(body.contains("\"bytes\":16"), "the clip's size was not recorded: {body}");

    // 5. And downloads byte for byte.
    let (st, body) = req(addr, "GET", CLIP, None, "", Some(&viewer)).await;
    assert_eq!(st, 200, "a finished clip would not download");
    assert_eq!(body, "ftypisomMOOVDATA", "the download is not what was uploaded");

    // 5b. An interrupted download resumes instead of starting again: a clip is
    //     up to 256 MiB over whatever link the viewer has.
    let (st, body) = req(addr, "GET", CLIP, None, "", Some(&viewer)).await;
    assert_eq!(st, 200);
    assert_eq!(body, "ftypisomMOOVDATA");
    let ranged = {
        let head = format!(
            "GET {CLIP} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {viewer}\r\n\
             Range: bytes=4-7\r\nConnection: close\r\n\r\n"
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(head.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    };
    assert!(ranged.starts_with("HTTP/1.1 206"), "a Range request was not honoured: {ranged}");
    assert!(ranged.contains("content-range: bytes 4-7/16"), "no Content-Range: {ranged}");
    assert!(ranged.ends_with("isom"), "the wrong bytes came back: {ranged}");

    // 6. Deleting it reclaims the space, and it stops being served.
    let (st, _) = req(addr, "DELETE", CLIP, None, "", Some(&viewer)).await;
    assert_eq!(st, 204, "a clip could not be deleted");
    let (st, _) = req(addr, "GET", CLIP, None, "", Some(&viewer)).await;
    assert_eq!(st, 404, "a deleted clip is still being served");

    // 6b. And the upload that was already in flight when it was deleted is
    //     refused rather than stored: a `.mp4` with no record beside it is in
    //     no listing, in neither ceiling, and reachable by no delete button.
    let (st, _) = req(addr, "PUT", CLIP, Some(b"orphan"), "video/mp4", Some(&ingest)).await;
    assert_eq!(st, 404, "a clip upload nothing asked for was stored anyway");

    // 7. A clip the edge gives up on says so, rather than pending for ever.
    let (st, _) = req(addr, "POST", "/origin/feed/clips", Some(ASK.as_bytes()), "application/json", Some(&viewer)).await;
    assert_eq!(st, 202);
    let (st, _) = req(
        addr,
        "POST",
        "/origin/feed/clips/10-00-00-00%20-%20Goal.mp4/failed",
        Some(br#"{"reason":"that moment is no longer in the window"}"#),
        "application/json",
        Some(&ingest),
    )
    .await;
    assert_eq!(st, 200, "the edge could not report a clip it cannot cut");
    let (_, body) = req(addr, "GET", "/origin/feed/clips", None, "", Some(&viewer)).await;
    assert!(body.contains("\"failed\":true"), "a given-up clip does not read as failed: {body}");
    assert!(
        body.contains("no longer in the window"),
        "the reason the operator needs is not in the listing: {body}"
    );

    // 8. The one-minute ceiling is enforced at the door, with a sentence that
    //    names the limit — the player shows this text verbatim.
    let too_long = r#"{"pre_secs":40,"post_secs":40,"clips":[
        {"at":"2026-09-07T10:00:00Z","name":"long"}]}"#;
    let (st, body) = req(addr, "POST", "/origin/feed/clips", Some(too_long.as_bytes()), "application/json", Some(&viewer)).await;
    assert_eq!(st, 400, "an 80-second clip was accepted");
    assert!(body.contains("60 seconds"), "the refusal does not name the limit: {body}");
}

/// bilbycast-relay#14 over HTTP: export, delete everything, export again — the
/// loop any viewer-token holder could run for ever, each export a decode and an
/// all-intra encode on the edge that cuts the feed. The count and the byte
/// budget come back with the deletes; the feed's export allowance does not, and
/// the refusal is a `429` the player can show. Every delete names the token
/// that made it.
#[tokio::test]
async fn a_clip_export_past_the_feed_allowance_is_429_and_a_delete_does_not_reset_it() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use bilbycast_relay::distribution::hub::DistributionHub as Hub;
    use bilbycast_relay::distribution::{build_router, DistributionState};
    use bilbycast_relay::distribution_control::DistUpdate;
    use bilbycast_relay::manager::events::EventSeverity;
    use sha2::{Digest, Sha256};

    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    let cancel = CancellationToken::new();
    let (events, mut rx) = event_channel();
    let cfg = DistributionConfig::default();
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let origin = Arc::new(OriginStore::new(test_origin_config(8, 1 << 30)).unwrap());
    let hub = Arc::new(Hub::new());
    let state = DistributionState::new(hub, origin, cfg, control.clone(), cancel.clone(), events);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ =
            axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    control.apply(DistUpdate { token_secret: Some(SECRET.into()), ..Default::default() });
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    // Two viewers: a different expiry is a different signature.
    let viewer_a = token::mint_viewer_token(SECRET, "feed", exp).unwrap();
    let viewer_b = token::mint_viewer_token(SECRET, "feed", exp + 1).unwrap();
    let ingest = token::mint_ingest_token(SECRET, "feed", exp).unwrap();

    /// (status, head, body).
    async fn send(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
        bearer: &str,
    ) -> (u16, String, String) {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Authorization: Bearer {bearer}\r\n"
        );
        if let Some(b) = body {
            head.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }
        head.push_str("\r\n");
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(head.as_bytes()).await.unwrap();
        if let Some(b) = body {
            s.write_all(b.as_bytes()).await.unwrap();
        }
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        (status, head.to_ascii_lowercase(), body.to_string())
    }
    fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines()
            .find_map(|l| l.strip_prefix(name).and_then(|v| v.strip_prefix(':')))
            .map(str::trim)
    }
    /// `n` one-minute clips at distinct marks numbered from `from`.
    fn batch(n: usize, from: usize) -> String {
        let clips: Vec<String> = (from..from + n)
            .map(|i| format!(r#"{{"at":"2026-10-29T10:{i:02}:00Z","name":"mark {i}"}}"#))
            .collect();
        format!(r#"{{"pre_secs":30,"post_secs":30,"clips":[{}]}}"#, clips.join(","))
    }
    /// The fingerprint the relay names a token by, worked out from the token's
    /// text the way an operator holding it would.
    fn fingerprint(token: &str) -> String {
        let hex = token.rsplit('.').next().unwrap();
        let raw: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        Sha256::digest(&raw)[..6].iter().map(|b| format!("{b:02x}")).collect()
    }

    // The feed is ingested, which gives it the directory clips are filed in.
    let (st, _, _) = send(addr, "PUT", "/origin/feed/seg-00001.m4s", Some("x"), &ingest).await;
    assert_eq!(st, 201);

    // 1. Fifteen minutes of clips: well inside every bound.
    let (st, _, body) = send(addr, "POST", "/origin/feed/clips", Some(&batch(15, 0)), &viewer_a).await;
    assert_eq!(st, 202, "the first export was refused: {body}");

    // 2. Every one deleted — the count and the byte budget are back to nothing —
    //    and each delete attributed to the token that made it.
    for i in 0..15 {
        let (st, _, _) =
            send(addr, "DELETE", &format!("/origin/feed/clips/mark%20{i}.mp4"), None, &viewer_a).await;
        assert_eq!(st, 204, "mark {i} could not be deleted");
    }
    let (_, _, listed) = send(addr, "GET", "/origin/feed/clips", None, &viewer_a).await;
    assert_eq!(listed, "[]", "fixture: the feed still holds clips");
    let mut deleted = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        let d = ev.details.clone().unwrap_or_default();
        if d["error_code"] == "clip_deleted" {
            assert_eq!(ev.severity, EventSeverity::Info);
            assert_eq!(d["stream"], "feed");
            assert_eq!(d["credential"], "viewer");
            assert_eq!(
                d["token_fingerprint"],
                fingerprint(&viewer_a),
                "the delete names another token"
            );
            deleted.push(d["clip"].as_str().unwrap_or_default().to_string());
        }
    }
    assert_eq!(deleted.len(), 15, "not every delete was attributed: {deleted:?}");

    // 3. Exporting again from another viewer: 900 + 360 clip-seconds is past
    //    the feed's twenty minutes, deletes or no deletes.
    let (st, head, body) =
        send(addr, "POST", "/origin/feed/clips", Some(&batch(6, 20)), &viewer_b).await;
    assert_eq!(st, 429, "the export/delete loop was not bounded: {body}");
    let wait: u64 = header(&head, "retry-after")
        .and_then(|v| v.parse().ok())
        .expect("no Retry-After a client can read");
    assert!(wait > 0);
    assert_eq!(header(&head, "cache-control"), Some("no-store"));
    assert!(body.len() < 300, "the player would not show this as written: {body}");
    assert!(body.contains("20 minutes of clips"), "the refusal does not name the allowance: {body}");
    let (_, _, listed) = send(addr, "GET", "/origin/feed/clips", None, &viewer_a).await;
    assert_eq!(listed, "[]", "a refused export filed clips");

    // 4. One Warning for the episode, not one per refusal.
    let (st, _, _) = send(addr, "POST", "/origin/feed/clips", Some(&batch(6, 20)), &viewer_b).await;
    assert_eq!(st, 429);
    let warnings: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
        .filter(|ev| {
            ev.details.as_ref().is_some_and(|d| d["error_code"] == "clip_export_rate_limited")
        })
        .collect();
    assert_eq!(warnings.len(), 1, "one spent allowance, {} events", warnings.len());
    let d = warnings[0].details.as_ref().unwrap();
    assert_eq!(warnings[0].severity, EventSeverity::Warning);
    assert_eq!(d["stream"], "feed");
    assert_eq!(d["limit"], "feed");
    assert_eq!(d["asked_secs"], 360);
    // The refused request's token is the viewer the loop locked out; the one
    // that spent the feed is named beside it.
    assert_eq!(d["token_fingerprint"], fingerprint(&viewer_b));
    assert_eq!(
        d["top_spender_fingerprint"],
        fingerprint(&viewer_a),
        "the event does not name the token that looped"
    );
    // And how much of its share the loop has spent: fifteen minutes, less what
    // refilled while the test ran (one clip-second every 6 s).
    assert!(
        d["top_spender_outstanding_secs"].as_u64().is_some_and(|s| (890..=900).contains(&s)),
        "the event does not say how much the looping token spent: {d}"
    );
}

/// A clip that fits the room admitted for it is stored, on its first upload
/// and on a retry — and neither upload spends any export allowance.
///
/// The upload's byte check counted the clip being uploaded twice: once as the
/// estimate its pending record reserved, and again as the bytes arriving. On a
/// feed whose budget the admitted clips had all but reserved, a clip inside
/// its own reservation was refused `507`, and the edge re-encoded it from
/// scratch up to three times before giving up on it.
///
/// The allowance half only proves anything if the allowance an upload could
/// be charged to is the one about to run out. That is the feed's, shared by
/// every token — a charge on the upload path would be keyed on the *ingest*
/// token, so the viewer that asked for the clips would never see it. So the
/// feed is brought to exactly a minute short of its twenty minutes before the
/// uploads, partly through clips asked for and deleted (a delete refunds
/// nothing), and the closing request comes on the ingest token the uploads
/// arrived on. A minute, not less: an allowance refuses a charge it cannot
/// take whole and charges nothing, so a feed with less than a clip's length
/// left would swallow a charge on the upload path without a trace.
#[tokio::test]
async fn a_clip_inside_its_own_reservation_is_stored_and_its_uploads_cost_no_allowance() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use bilbycast_relay::distribution::hub::DistributionHub as Hub;
    use bilbycast_relay::distribution::{build_router, DistributionState};
    use bilbycast_relay::distribution_control::DistUpdate;

    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    /// The relay's per-stream clip ceiling, and what it charges a clip still
    /// to be cut: 35 Mbit/s of its requested length.
    const MAX_CLIP_BYTES_PER_STREAM: u64 = 4 * 1024 * 1024 * 1024;
    const ESTIMATE_PER_SEC: u64 = 35_000_000 / 8;

    let cancel = CancellationToken::new();
    let (events, _rx) = event_channel();
    let cfg = DistributionConfig::default();
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let origin_cfg = test_origin_config(8, 1 << 30);
    let root = origin_cfg.root.clone();
    let origin = Arc::new(OriginStore::new(origin_cfg).unwrap());
    let hub = Arc::new(Hub::new());
    let state = DistributionState::new(hub, origin, cfg, control.clone(), cancel.clone(), events);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ =
            axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    control.apply(DistUpdate { token_secret: Some(SECRET.into()), ..Default::default() });
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let viewer = token::mint_viewer_token(SECRET, "feed", exp).unwrap();
    // A different expiry is a different signature, so another credential.
    let other_viewer = token::mint_viewer_token(SECRET, "feed", exp + 1).unwrap();
    let ingest = token::mint_ingest_token(SECRET, "feed", exp).unwrap();

    /// (status, body). The write is allowed to fail: a relay that refuses an
    /// upload answers before it has read the whole body.
    async fn send(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: &[u8],
        bearer: &str,
    ) -> (u16, String) {
        // JSON for the clip requests, which `axum::Json` insists on; the
        // media routes take whatever they are sent.
        let content_type = if method == "POST" { "application/json" } else { "video/mp4" };
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Authorization: Bearer {bearer}\r\nContent-Type: {content_type}\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(head.as_bytes()).await.unwrap();
        let _ = s.write_all(body).await;
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        (status, body.to_string())
    }
    /// `n` clips of `pre + post` seconds at distinct marks named from `from`.
    fn ask(n: usize, from: usize, pre: u32, post: u32) -> String {
        let clips: Vec<String> = (from..from + n)
            .map(|i| format!(r#"{{"at":"2026-10-29T10:{i:02}:00Z","name":"mark {i}"}}"#))
            .collect();
        format!(r#"{{"pre_secs":{pre},"post_secs":{post},"clips":[{}]}}"#, clips.join(","))
    }

    // The feed is ingested, which gives it the directory clips are filed in.
    let (st, _) = send(addr, "PUT", "/origin/feed/seg-00001.m4s", b"x", &ingest).await;
    assert_eq!(st, 201);

    // 1. Another viewer asks for three 53 s clips and deletes them: the feed
    //    has spent 159 of its 1,200 clip-seconds and holds nothing.
    let (st, body) =
        send(addr, "POST", "/origin/feed/clips", ask(3, 30, 26, 27).as_bytes(), &other_viewer)
            .await;
    assert_eq!(st, 202, "fixture: the clips to delete were refused: {body}");
    for i in 30..33 {
        let path = format!("/origin/feed/clips/mark%20{i}.mp4");
        let (st, _) = send(addr, "DELETE", &path, b"", &other_viewer).await;
        assert_eq!(st, 204, "fixture: mark {i} could not be deleted");
    }

    // 2. Sixteen one-minute clips and one of 21 s reserve all but ~3 MB of the
    //    feed's 4 GiB, and take the feed to 1,140 of its 1,200 clip-seconds:
    //    a minute left, so a minute charged to an upload would land, not be
    //    refused and swallowed.
    let (st, body) =
        send(addr, "POST", "/origin/feed/clips", ask(16, 0, 30, 30).as_bytes(), &viewer).await;
    assert_eq!(st, 202, "fixture: the first batch was refused: {body}");
    let (st, body) =
        send(addr, "POST", "/origin/feed/clips", ask(1, 16, 10, 11).as_bytes(), &viewer).await;
    assert_eq!(st, 202, "fixture: the short clip was refused: {body}");
    let reserved = (16 * 60 + 21) * ESTIMATE_PER_SEC;
    let unreserved = MAX_CLIP_BYTES_PER_STREAM - reserved;

    // 3. A clip bigger than the feed's unreserved room, and well inside the
    //    one-minute reservation that is its own.
    let media = vec![0u8; 4 << 20];
    assert!(
        (media.len() as u64) > unreserved && (media.len() as u64) < 60 * ESTIMATE_PER_SEC,
        "fixture: the upload must need its own reservation and fit it"
    );
    let (st, body) = send(addr, "PUT", "/origin/feed/clips/mark%200.mp4", &media, &ingest).await;
    assert_eq!(st, 201, "a clip inside its own reservation was refused: {body}");

    // 4. The edge uploads it again — its answer was lost, say — and the file it
    //    replaces is not charged against it either.
    let (st, body) = send(addr, "PUT", "/origin/feed/clips/mark%200.mp4", &media, &ingest).await;
    assert_eq!(st, 201, "a retried upload was refused: {body}");
    let (_, listed) = send(addr, "GET", "/origin/feed/clips", b"", &viewer).await;
    assert!(
        listed.contains(&format!("\"bytes\":{}", media.len())),
        "the clip did not land whole: {listed}"
    );

    // 5. Neither upload spent any of the export allowance. 55 more seconds,
    //    asked for on the ingest token the uploads came on, take the feed to
    //    1,195 of its 1,200 — so a minute charged to an upload, which is what
    //    the clip it carried cost, would refuse this `429`. (The token's own
    //    share, 1,020, could absorb that; the feed's is what binds here.)
    let (st, body) =
        send(addr, "POST", "/origin/feed/clips", ask(1, 20, 27, 28).as_bytes(), &ingest).await;
    assert_eq!(st, 202, "uploading a clip charged the export allowance: {body}");

    cancel.cancel();
    let _ = std::fs::remove_dir_all(&root);
}

/// The 256 MiB ceiling belongs to the media PUT, not to the JSON routes.
///
/// `clips_request` and `clip_failed` take `axum::Json`, which collects the
/// whole body into heap before a single line of the handler runs — so a body
/// limit raised for a clip upload became the amount of memory an
/// unauthenticated caller could make the relay buffer per connection, on the
/// public listener, before the credential check it would then fail.
#[tokio::test]
async fn the_clip_json_routes_do_not_inherit_the_media_body_limit() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use bilbycast_relay::distribution::hub::DistributionHub as Hub;
    use bilbycast_relay::distribution::origin::OriginStore;
    use bilbycast_relay::distribution::{build_router, DistributionState};

    let cancel = CancellationToken::new();
    let hub = Arc::new(Hub::new());
    let (events, _rx) = event_channel();
    let cfg = DistributionConfig::default();
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let origin = Arc::new(OriginStore::new(test_origin_config(8, 1 << 30)).unwrap());
    let state = DistributionState::new(hub, origin, cfg, control, cancel.clone(), events);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ =
            axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    // Comfortably over the JSON ceiling and a fraction of the media one.
    let big = vec![b'a'; 512 * 1024];
    let body = format!(
        "{{\"pre_secs\":1,\"post_secs\":1,\"clips\":[{{\"at\":\"2026-09-07T10:00:00Z\",\"name\":\"{}\"}}]}}",
        String::from_utf8_lossy(&big)
    );
    let head = format!(
        "POST /origin/feed/clips HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(head.as_bytes()).await.unwrap();
    let _ = s.write_all(body.as_bytes()).await;
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf).into_owned();
    assert!(
        text.starts_with("HTTP/1.1 413"),
        "a half-megabyte of JSON was buffered on an unauthenticated route: {}",
        text.lines().next().unwrap_or("")
    );
}

/// The edge must be able to read its own work queue.
///
/// Two different callers poll `GET /origin/{stream}/clips` holding two
/// different credentials: a viewer's portal, which has a viewer token, and the
/// edge that does the cutting, which is an ingest client and carries the
/// ingest token it pushes segments with. Gating on the viewer token alone
/// admitted the portal and locked out the edge — every poll 403'd, no clip was
/// ever cut, and the poller's `Err(_) => continue` meant not one line of log
/// said so. The feature was inert end to end and every unit test was green.
#[tokio::test]
async fn the_clip_list_admits_the_edge_as_well_as_a_viewer() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use bilbycast_relay::distribution::hub::DistributionHub as Hub;
    use bilbycast_relay::distribution::origin::OriginStore;
    use bilbycast_relay::distribution::{build_router, token, DistributionState};
    use bilbycast_relay::distribution_control::DistUpdate;

    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    let cancel = CancellationToken::new();
    let hub = Arc::new(Hub::new());
    let (events, _rx) = event_channel();
    let cfg = DistributionConfig::default();
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let origin = Arc::new(OriginStore::new(test_origin_config(8, 1 << 30)).unwrap());
    let state = DistributionState::new(hub, origin, cfg, control.clone(), cancel.clone(), events);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ =
            axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    // The gate only exists once the manager turns it on, which is how the
    // demo runs and how this went unnoticed in an ungated test.
    control.apply(DistUpdate {
        token_secret: Some(SECRET.into()),
        require_origin_token: Some(true),
        ..Default::default()
    });

    async fn list(addr: SocketAddr, bearer: Option<&str>) -> u16 {
        let auth = bearer
            .map(|t| format!("Authorization: Bearer {t}
"))
            .unwrap_or_default();
        let req = format!(
            "GET /origin/feed/clips HTTP/1.1
Host: x
{auth}Connection: close

"
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf)
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0)
    }

    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;

    assert_eq!(list(addr, None).await, 401, "the list must still need a credential");

    let viewer = token::mint_viewer_token(SECRET, "feed", exp).unwrap();
    assert_eq!(list(addr, Some(&viewer)).await, 200, "a viewer cannot see their own clips");

    let ingest = token::mint_ingest_token(SECRET, "feed", exp).unwrap();
    assert_eq!(
        list(addr, Some(&ingest)).await,
        200,
        "the edge cannot read its own work queue, so nothing will ever be cut"
    );

    // A token for someone else's stream is still no good, either way round.
    let wrong = token::mint_ingest_token(SECRET, "other", exp).unwrap();
    assert_ne!(list(addr, Some(&wrong)).await, 200, "a token for another stream was accepted");

    // The same applies to the objects themselves. Cutting a clip from whole
    // segments means fetching the manifest and the segments that cover the
    // moment, so an edge locked out of those cannot fall back either — which
    // is exactly what happened once the list was fixed and this was not.
    async fn get_obj(addr: SocketAddr, path: &str, bearer: Option<&str>) -> u16 {
        let auth = bearer
            .map(|t| format!("Authorization: Bearer {t}
"))
            .unwrap_or_default();
        let req =
            format!("GET {path} HTTP/1.1
Host: x
{auth}Connection: close

");
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf)
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0)
    }
    // 404, not 401/403: the credential was accepted and the object simply is
    // not there. Asserting "not refused" is the point.
    assert_eq!(
        get_obj(addr, "/origin/feed/manifest.m3u8", Some(&ingest)).await,
        404,
        "the edge cannot read the manifest it needs to cut a clip from segments"
    );
    assert_eq!(
        get_obj(addr, "/origin/feed/manifest.m3u8", Some(&wrong)).await,
        403,
        "an ingest token for another stream must not open this one"
    );
}

/// Shared marks, over HTTP: one viewer's mark is another viewer's list.
///
/// Three things only a real listener can show. The routes are reached at all —
/// `marks` is a static segment beside the `{file}` capture every segment GET
/// goes through, and a request that fell through to the object route would
/// come back with nothing in the log: 400 to a GET (the object route's name
/// check wants a `.`, and `marks` has none — which is also exactly what a
/// relay predating the list answers, and what the player takes as "no shared
/// marks here"), 405 to a POST (that route has only PUT and GET), and 404 to a
/// PATCH or DELETE of `marks/{id}` (no route has three segments there). The
/// gate holds on a relay whose read gate is at its shipped default (off):
/// marks are a shared write surface, so they must not ride the flag a CDN pull
/// needs open. And a poll with the current validator costs a 304, which is
/// what makes polling affordable.
#[tokio::test]
async fn shared_marks_work_over_http_and_need_a_viewer_token() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use bilbycast_relay::distribution::hub::DistributionHub as Hub;
    use bilbycast_relay::distribution::origin::OriginStore;
    use bilbycast_relay::distribution::{build_router, token, DistributionState};
    use bilbycast_relay::distribution_control::DistUpdate;

    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    let cancel = CancellationToken::new();
    let hub = Arc::new(Hub::new());
    let (events, _rx) = event_channel();
    let cfg = DistributionConfig::default();
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let origin = Arc::new(OriginStore::new(test_origin_config(8, 1 << 30)).unwrap());
    let state = DistributionState::new(hub, origin, cfg, control.clone(), cancel.clone(), events);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ =
            axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    /// (status, head, body).
    async fn req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
        bearer: Option<&str>,
        if_none_match: Option<&str>,
    ) -> (u16, String, String) {
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
        if let Some(t) = bearer {
            head.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        if let Some(e) = if_none_match {
            head.push_str(&format!("If-None-Match: {e}\r\n"));
        }
        if let Some(b) = body {
            head.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }
        head.push_str("\r\n");
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(head.as_bytes()).await.unwrap();
        if let Some(b) = body {
            s.write_all(b.as_bytes()).await.unwrap();
        }
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status = text
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let mut parts = text.splitn(2, "\r\n\r\n");
        let head = parts.next().unwrap_or("").to_string();
        let body = parts.next().unwrap_or("").to_string();
        (status, head, body)
    }
    fn etag_of(head: &str) -> String {
        head.lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("etag").then(|| v.trim().to_string())
            })
            .expect("no ETag on a marks reply")
    }

    const MARK: &str = r##"{"at":1790000000000,"name":"Goal","colour":"#ff4d4f"}"##;

    // 0. No token secret: the surface is closed, not open.
    let (st, _, _) = req(addr, "GET", "/origin/feed/marks", None, None, None).await;
    assert_eq!(st, 500, "a relay that cannot check a credential served the shared marks");

    control.apply(DistUpdate {
        token_secret: Some(SECRET.into()),
        ..Default::default()
    });
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let viewer = token::mint_viewer_token(SECRET, "feed", exp).unwrap();
    let other = token::mint_viewer_token(SECRET, "elsewhere", exp).unwrap();
    let ingest = token::mint_ingest_token(SECRET, "feed", exp).unwrap();

    // The feed is being ingested: marks are written only into a stream the
    // relay holds a directory for.
    let (st, _, body) = req(
        addr,
        "PUT",
        "/origin/feed/seg-00001.m4s",
        Some("x"),
        Some(&ingest),
        None,
    )
    .await;
    assert_eq!(
        st, 201,
        "the segment PUT that gives the feed its directory failed: {body}"
    );

    // 1. No credential, another stream's, or the edge's: refused, every verb.
    for (method, path, payload) in [
        ("GET", "/origin/feed/marks", None),
        ("POST", "/origin/feed/marks", Some(MARK)),
        ("PATCH", "/origin/feed/marks/abc", Some(r#"{"name":"x"}"#)),
        ("DELETE", "/origin/feed/marks/abc", None),
    ] {
        let (st, _, _) = req(addr, method, path, payload, None, None).await;
        assert_eq!(st, 401, "{method} {path} was answered without a credential");
        let (st, _, _) = req(addr, method, path, payload, Some(&other), None).await;
        assert_eq!(st, 403, "{method} {path} took another stream's token");
        let (st, _, _) = req(addr, method, path, payload, Some(&ingest), None).await;
        assert_eq!(st, 403, "{method} {path} took the edge's ingest token");
    }

    // 2. A viewer marks. 201 is only reachable through the marks handler.
    let (st, _, body) = req(addr, "POST", "/origin/feed/marks", Some(MARK), Some(&viewer), None).await;
    assert_eq!(st, 201, "POST /origin/feed/marks was not routed to the marks handler: {body}");
    let id = body
        .split("\"id\":\"")
        .nth(2) // the first is inside `marks`, the second is the reply's own
        .and_then(|s| s.split('"').next())
        .expect("no id in the reply")
        .to_string();

    // 3. Another viewer of the same feed reads it, and a repeat poll is a 304.
    let (st, head, body) = req(addr, "GET", "/origin/feed/marks", None, Some(&viewer), None).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("\"name\":\"Goal\""), "the mark is not in the list: {body}");
    assert!(head.to_ascii_lowercase().contains("cache-control: no-store"), "{head}");
    let etag = etag_of(&head);
    let (st, _, _) = req(addr, "GET", "/origin/feed/marks", None, Some(&viewer), Some(&etag)).await;
    assert_eq!(st, 304, "an unchanged list was sent again in full");

    // 4. An edit changes the validator, so the next poll sees it.
    let (st, _, body) = req(
        addr,
        "PATCH",
        &format!("/origin/feed/marks/{id}"),
        Some(r#"{"name":"Penalty"}"#),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let (st, _, body) = req(addr, "GET", "/origin/feed/marks", None, Some(&viewer), Some(&etag)).await;
    assert_eq!(st, 200, "a changed list answered 304");
    assert!(body.contains("\"name\":\"Penalty\""), "{body}");

    // 5. A refusal names what is wrong, for the player to show.
    let (st, _, body) = req(
        addr,
        "POST",
        "/origin/feed/marks",
        Some(r#"{"at":1790000000}"#),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(st, 400, "a mark in seconds rather than milliseconds was stored");
    assert!(body.contains("milliseconds"), "{body}");

    // 6. Delete, and it is gone for everyone.
    let (st, _, _) = req(addr, "DELETE", &format!("/origin/feed/marks/{id}"), None, Some(&viewer), None).await;
    assert_eq!(st, 200);
    let (_, _, body) = req(addr, "GET", "/origin/feed/marks", None, Some(&viewer), None).await;
    assert!(body.contains("\"marks\":[]"), "a deleted mark is still listed: {body}");

    // 7. A feed the relay holds nothing for — not ingested yet, or dropped by
    // the manager — reads as an empty list and refuses a mark with 404, which
    // the player keeps pending and retries. Its directory is not created.
    let (st, _, body) = req(
        addr,
        "GET",
        "/origin/elsewhere/marks",
        None,
        Some(&other),
        None,
    )
    .await;
    assert_eq!(
        st, 200,
        "a feed with no directory did not read as an empty list: {body}"
    );
    assert!(body.contains("\"marks\":[]"), "{body}");
    let (st, _, _) = req(
        addr,
        "POST",
        "/origin/elsewhere/marks",
        Some(MARK),
        Some(&other),
        None,
    )
    .await;
    assert_eq!(
        st, 404,
        "a mark was written for a feed the relay holds nothing for"
    );
    let (st, _, body) = req(
        addr,
        "GET",
        "/origin/elsewhere/marks",
        None,
        Some(&other),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        body.contains("\"marks\":[]"),
        "a refused mark was stored after all: {body}"
    );

    // 8. The segment route beside it is untouched: what was PUT comes back.
    let (st, _, body) = req(addr, "GET", "/origin/feed/seg-00001.m4s", None, None, None).await;
    assert_eq!(
        st, 200,
        "the object route was disturbed by the marks routes"
    );
    assert_eq!(body, "x");
}

// ── Codec negotiation against real peers' SDP ──────────────────────────────
//
// Every WebRTC test above negotiates a `WebrtcSession` against another
// `WebrtcSession`. Both ends register the same codec set, so each offered PT
// matches exactly one local entry by construction — and the suite stayed green
// while every Chrome WHEP viewer panicked str0m ("Pt locked multiple times:
// 102") and the WHEP send loop labelled H.264 as VP8. These drive the session
// with SDP that real peers produce.

/// HeadlessChrome 124.0.6367.78's WHEP offer (`recvonly` video + audio,
/// default codec preferences), as POSTed to the relay in the 2026-10-07 str0m
/// 0.24.1 interop run and logged by `accept_offer`. That log line is taken
/// after `normalise_sdp_offer_for_str0m`, which leaves this offer unchanged:
/// its `s=` is already `-` and both BUNDLE mids exist.
const CHROME_WHEP_OFFER: &str = include_str!("fixtures/webrtc/chrome124-whep-recvonly-offer.sdp");

/// A HeadlessChrome 124 WHEP offer narrowed by `setCodecPreferences` to its
/// packetization-mode=0 H.264 entries (PTs 104, 108, 39, 43), from the same
/// interop run — bilbycast-edge's `testdata/chrome124-whep-recvonly-pm0.sdp`,
/// byte for byte.
const CHROME_WHEP_MODE_0_OFFER: &str =
    include_str!("fixtures/webrtc/chrome124-whep-recvonly-pm0.sdp");

/// A Chrome publisher's offer (`sendonly` audio + video, plus the data channel
/// that page also opened), captured 2022-08-18 and shipped by str0m 0.24.1 as
/// `docs/chrome-sdp.json`: the shape a browser WHIP client POSTs to
/// `/whip/{stream}`.
const CHROME_SENDONLY_OFFER: &str = include_str!("fixtures/webrtc/chrome-sendonly-offer.sdp");

/// ffmpeg 8.1's WHIP offer for a libx264 High@4.0 + Opus source, rendered from
/// the format string in `generate_sdp_offer` (`libavformat/whip.c`, n8.1): a
/// real session name, `setup:passive`, Opus on 111 and one H.264 PT (106) with
/// its RTX (105). Not a capture — ffmpeg is not installed here — but every
/// line is that function's.
const FFMPEG_WHIP_OFFER: &str = include_str!("fixtures/webrtc/ffmpeg81-whip-offer.sdp");

/// The codec facts the negotiation tests need from one `m=` section.
#[derive(Debug, Default)]
struct MSection {
    pts: Vec<u8>,
    /// PT -> encoding name as written (`H264`, `rtx`, `opus`, `VP8`, ...).
    codec: std::collections::HashMap<u8, String>,
    /// PT -> the `a=fmtp` value.
    fmtp: std::collections::HashMap<u8, String>,
    direction: Option<String>,
    mid: Option<String>,
}

/// The first `m=<kind>` section of `sdp`.
fn m_section(sdp: &str, kind: &str) -> Option<MSection> {
    let mut found: Option<MSection> = None;
    for line in sdp.lines().map(str::trim_end) {
        if let Some(rest) = line.strip_prefix("m=") {
            if found.is_some() {
                break;
            }
            if rest.split(' ').next() == Some(kind) {
                found = Some(MSection {
                    pts: rest
                        .split(' ')
                        .skip(3)
                        .filter_map(|p| p.parse().ok())
                        .collect(),
                    ..Default::default()
                });
            }
            continue;
        }
        let Some(m) = found.as_mut() else { continue };
        let pt_and_value = |rest: &str| {
            let (pt, value) = rest.split_once(' ')?;
            Some((pt.parse::<u8>().ok()?, value.to_string()))
        };
        if let Some((pt, value)) = line.strip_prefix("a=rtpmap:").and_then(pt_and_value) {
            m.codec
                .insert(pt, value.split('/').next().unwrap_or_default().to_string());
        } else if let Some((pt, value)) = line.strip_prefix("a=fmtp:").and_then(pt_and_value) {
            m.fmtp.insert(pt, value);
        } else if let Some(mid) = line.strip_prefix("a=mid:") {
            m.mid = Some(mid.to_string());
        } else if matches!(
            line,
            "a=sendonly" | "a=recvonly" | "a=sendrecv" | "a=inactive"
        ) {
            m.direction = Some(line[2..].to_string());
        }
    }
    found
}

/// One `key=value` out of an `a=fmtp` value.
fn fmtp_param<'a>(fmtp: &'a str, key: &str) -> Option<&'a str> {
    fmtp.split(';')
        .find_map(|kv| kv.trim().strip_prefix(key)?.strip_prefix('='))
}

/// The answer carries H.264 (with its RTX) and Opus and nothing else, and only
/// on PTs the offer gave those codecs to — never a PT the offer did not list,
/// never another codec's — with the offer's packetization mode and profile.
/// The level is the one thing allowed to differ: str0m answers with its own.
fn assert_h264_and_opus_on_offered_pts(offer: &str, answer: &str) {
    for name in ["VP8", "VP9", "AV1", "H265"] {
        assert!(
            !answer.contains(&format!(" {name}/")),
            "the answer offers {name}, which the relay can neither send nor depacketize:\n{answer}"
        );
    }
    let offered = m_section(offer, "video").expect("offer has video");
    let answered = m_section(answer, "video").expect("answer has video");
    assert!(!answered.pts.is_empty(), "video was rejected:\n{answer}");
    for pt in &answered.pts {
        assert!(
            offered.pts.contains(pt),
            "answer video PT {pt} is not in the offer's m-line {:?}:\n{answer}",
            offered.pts
        );
        let codec = answered.codec.get(pt).map(String::as_str);
        assert_eq!(
            codec,
            offered.codec.get(pt).map(String::as_str),
            "PT {pt} was relabelled"
        );
        match codec {
            Some("H264") => {
                let (o, a) = (&offered.fmtp[pt], &answered.fmtp[pt]);
                assert_eq!(
                    fmtp_param(a, "packetization-mode"),
                    fmtp_param(o, "packetization-mode"),
                    "PT {pt}: packetization mode changed"
                );
                let profile = |f: &str| {
                    fmtp_param(f, "profile-level-id").map(|p| p[..4].to_ascii_lowercase())
                };
                assert_eq!(profile(a), profile(o), "PT {pt}: profile changed");
            }
            Some("rtx") => assert_eq!(
                fmtp_param(&answered.fmtp[pt], "apt"),
                fmtp_param(&offered.fmtp[pt], "apt"),
                "RTX PT {pt} repairs a different PT than offered"
            ),
            other => panic!("answer video PT {pt} carries {other:?}, not H.264 or its RTX"),
        }
    }
    let offered = m_section(offer, "audio").expect("offer has audio");
    let answered = m_section(answer, "audio").expect("answer has audio");
    assert!(!answered.pts.is_empty(), "audio was rejected:\n{answer}");
    for pt in &answered.pts {
        assert!(
            offered.pts.contains(pt),
            "answer audio PT {pt} is not in the offer"
        );
        assert_eq!(
            answered.codec.get(pt).map(String::as_str),
            Some("opus"),
            "audio PT {pt}"
        );
        assert_eq!(
            offered.codec.get(pt).map(String::as_str),
            Some("opus"),
            "audio PT {pt}"
        );
    }
}

/// A relay-side (ICE-Lite) session, exactly as WHEP and WHIP ingest build one.
async fn ice_lite_session() -> bilbycast_relay::distribution::webrtc::session::WebrtcSession {
    use bilbycast_relay::distribution::webrtc::session::{SessionConfig, WebrtcSession};
    WebrtcSession::new(&SessionConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_ip: Some("127.0.0.1".parse().unwrap()),
        ice_lite: true,
    })
    .await
    .expect("bind")
}

/// The `(video, audio)` PTs `s` writes on — `get_pt`, as `whep::viewer_loop`
/// calls it — for the tracks `sdp` (the offer or the answer: the mids are the
/// same) describes. `viewer_loop` learns those mids from str0m's `MediaAdded`
/// events, which str0m holds back until DTLS completes; the writer and its
/// negotiated PTs exist as soon as the SDP exchange does.
fn send_pts(
    s: &mut bilbycast_relay::distribution::webrtc::session::WebrtcSession,
    sdp: &str,
) -> (u8, u8) {
    let mid = |kind: &str| {
        let mid = m_section(sdp, kind)
            .and_then(|m| m.mid)
            .unwrap_or_else(|| panic!("no {kind} mid"));
        str0m::media::Mid::from(mid.as_str())
    };
    (
        *s.get_pt(mid("video")).expect("a video PT was negotiated"),
        *s.get_pt(mid("audio")).expect("an audio PT was negotiated"),
    )
}

/// A real Chrome WHEP offer: answered without a panic, H.264 and Opus only,
/// and the send loop writes video on one of Chrome's H.264 PTs — the
/// packetization-mode=1 one, because the packetizer emits FU-A — and audio on
/// Chrome's Opus PT.
///
/// Before the codec set was rebuilt this panicked str0m in `accept_offer`:
/// Chrome's PT 102 (Baseline, mode 1, level 3.1) matched both str0m's
/// built-in Baseline entry and the extra level-5.1 Baseline entry, and since
/// str0m 0.22 a level mismatch only lowers the match score, so both locked 102.
#[tokio::test]
async fn a_real_chrome_whep_offer_negotiates_h264_and_opus() {
    let mut s = ice_lite_session().await;
    let answer = s
        .accept_offer(CHROME_WHEP_OFFER)
        .expect("Chrome's WHEP offer must be answered");
    assert_h264_and_opus_on_offered_pts(CHROME_WHEP_OFFER, &answer);

    let (video_pt, audio_pt) = send_pts(&mut s, &answer);
    let offered = m_section(CHROME_WHEP_OFFER, "video").unwrap();
    assert_eq!(
        offered.codec.get(&video_pt).map(String::as_str),
        Some("H264"),
        "video is written on PT {video_pt}, which Chrome did not offer as H.264"
    );
    assert_eq!(
        fmtp_param(&offered.fmtp[&video_pt], "packetization-mode"),
        Some("1"),
        "video is written on a packetization-mode=0 PT, which cannot carry FU-A"
    );
    assert_eq!(
        video_pt, 102,
        "Chrome's first packetization-mode=1 H.264 PT"
    );
    assert_eq!(audio_pt, 111, "Chrome's Opus PT");
}

/// `sdp` with its video section narrowed to the payload types in `keep` — what
/// `setCodecPreferences` does to a browser's offer.
fn keep_video_pts(sdp: &str, keep: &[u8]) -> String {
    let kept = |pt: &str| pt.parse::<u8>().is_ok_and(|pt| keep.contains(&pt));
    let mut out = String::new();
    let mut in_video = false;
    for line in sdp.lines() {
        if line.starts_with("m=") {
            in_video = line.starts_with("m=video");
            if in_video {
                let mut parts = line.split(' ');
                let head: Vec<&str> = parts.by_ref().take(3).collect();
                let fmts: Vec<&str> = parts.filter(|pt| kept(pt)).collect();
                out.push_str(&format!("{} {}\r\n", head.join(" "), fmts.join(" ")));
                continue;
            }
        }
        let pt = ["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"]
            .iter()
            .find_map(|attr| line.strip_prefix(attr)?.split_whitespace().next());
        if in_video && pt.is_some_and(|pt| !kept(pt)) {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

/// A viewer that accepts Baseline only in packetization mode 0 (PT 104) and
/// Constrained Baseline in mode 1 (PT 106) is sent video on 106: str0m
/// packetizes into STAP-A and FU-A, which mode 0 forbids. One that accepts
/// only mode 0 still gets video, on its mode-0 PT.
///
/// Before, `get_pt` took the first negotiated H.264 entry in codec-config
/// order, Baseline before Constrained Baseline, and wrote on 104.
/// bilbycast-edge's `send_pt` already picked 106.
#[tokio::test]
async fn video_goes_out_on_a_packetization_mode_1_pt_whenever_the_viewer_took_one() {
    let offer = keep_video_pts(CHROME_WHEP_OFFER, &[104, 105, 106, 107]);
    let mut s = ice_lite_session().await;
    let answer = s.accept_offer(&offer).expect("answered");
    assert_eq!(
        m_section(&answer, "video").unwrap().pts,
        vec![104, 105, 106, 107]
    );
    let (video_pt, audio_pt) = send_pts(&mut s, &answer);
    assert_eq!(
        (video_pt, audio_pt),
        (106, 111),
        "Constrained Baseline in mode 1, and Opus"
    );

    let mut s = ice_lite_session().await;
    let answer = s.accept_offer(CHROME_WHEP_MODE_0_OFFER).expect("answered");
    let (video_pt, _) = send_pts(&mut s, &answer);
    assert_eq!(video_pt, 104, "only mode 0 was offered: its first PT");
}

/// A real Chrome publisher's (`sendonly`) offer, as a browser WHIP client POSTs
/// it: answered with H.264 and Opus only, on Chrome's own PTs.
///
/// Before, the answer listed VP8, VP9 and AV1 (str0m's default set, which the
/// relay can neither depacketize nor republish) plus H.264 PTs Chrome never
/// offered (the level-5.1 extras, remapped onto their own numbers).
#[tokio::test]
async fn a_real_chrome_publisher_offer_is_answered_with_h264_and_opus_only() {
    let mut s = ice_lite_session().await;
    let answer = s
        .accept_offer(CHROME_SENDONLY_OFFER)
        .expect("Chrome's publisher offer must be answered");
    assert_h264_and_opus_on_offered_pts(CHROME_SENDONLY_OFFER, &answer);
    assert_eq!(
        m_section(&answer, "video").unwrap().direction.as_deref(),
        Some("recvonly")
    );
}

/// ffmpeg's WHIP muxer sends on the PTs it offered whatever the answer says,
/// so the answer must keep them: 106 (+ RTX 105) for H.264, 111 for Opus, at
/// every level ffmpeg offers.
///
/// Before, a level-5.1 (4K) offer was answered on PT 118 — the extra High entry
/// outscored the built-in one and, the relay being the controlling side for a
/// `sendonly` offer, answered with its own number — so the relay listened on
/// 118 for a stream arriving on 106.
#[tokio::test]
async fn ffmpeg_whip_offers_are_answered_on_ffmpegs_own_pts() {
    for profile_level_id in ["640028", "640033", "42e01f"] {
        let offer = FFMPEG_WHIP_OFFER.replace(
            "profile-level-id=640028",
            &format!("profile-level-id={profile_level_id}"),
        );
        let mut s = ice_lite_session().await;
        let answer = s
            .accept_offer(&offer)
            .unwrap_or_else(|e| panic!("{profile_level_id}: {e:#}"));
        assert_h264_and_opus_on_offered_pts(&offer, &answer);
        assert_eq!(
            m_section(&answer, "video").unwrap().pts,
            vec![106, 105],
            "{profile_level_id}:\n{answer}"
        );
        assert_eq!(
            m_section(&answer, "audio").unwrap().pts,
            vec![111],
            "{profile_level_id}"
        );
    }
}

/// Between two `WebrtcSession`s — a WHEP viewer of this relay and a cascade
/// pull, or the edge's WHIP output and this relay's ingest — the sender writes
/// video on an H.264 PT and audio on Opus.
///
/// Before, both ends registered str0m's whole default set, whose first entry
/// is VP8, and `get_pt` takes the first negotiated entry: video went out on
/// PT 96, labelled VP8, and the far end depacketized H.264 as VP8.
#[tokio::test]
async fn between_two_sessions_video_is_written_as_h264() {
    use bilbycast_relay::distribution::webrtc::session::{SessionConfig, WebrtcSession};

    let client = || async {
        WebrtcSession::new(&SessionConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_ip: Some("127.0.0.1".parse().unwrap()),
            ice_lite: false,
        })
        .await
        .unwrap()
    };

    // The relay sends: a `recvonly` client offer (a cascade pull) to WHEP.
    let mut puller = client().await;
    let (offer, _pending) = puller.create_offer(true, true, false).unwrap();
    let mut relay = ice_lite_session().await;
    let answer = relay.accept_offer(&offer).unwrap();
    let (video_pt, audio_pt) = send_pts(&mut relay, &answer);
    let offered = m_section(&offer, "video").unwrap();
    assert_eq!(
        offered.codec.get(&video_pt).map(String::as_str),
        Some("H264"),
        "WHEP video PT {video_pt}"
    );
    assert_eq!(audio_pt, 111);
    assert_h264_and_opus_on_offered_pts(&offer, &answer);

    // The client sends: a `sendonly` offer (a WHIP publisher) to the ingest.
    let mut publisher = client().await;
    let (offer, pending) = publisher.create_offer(true, true, true).unwrap();
    let mut ingest = ice_lite_session().await;
    let answer = ingest.accept_offer(&offer).unwrap();
    publisher.apply_answer(&answer, pending).unwrap();
    let (video_pt, audio_pt) = send_pts(&mut publisher, &answer);
    let answered = m_section(&answer, "video").unwrap();
    assert_eq!(
        answered.codec.get(&video_pt).map(String::as_str),
        Some("H264"),
        "WHIP video PT {video_pt}"
    );
    assert_eq!(audio_pt, 111);
    assert_h264_and_opus_on_offered_pts(&offer, &answer);
}

/// An answer to one of our offers that keeps a single H.264 PT, as a WHIP or
/// WHEP server that picks one codec writes it. `direction` is the answerer's.
fn single_pt_answer(
    offer: &str,
    direction: &str,
    pt: u8,
    rtx: u8,
    profile_level_id: &str,
) -> String {
    const FP: &str = "5B:7E:0A:26:41:91:C4:7F:33:D8:12:6E:A0:5C:B9:E4:08:71:2D:9F:C6:3A:55:EB:10:84:7D:F2:69:0C:A3:1E";
    let video = m_section(offer, "video")
        .expect("offer has video")
        .mid
        .expect("video mid");
    let audio = m_section(offer, "audio")
        .expect("offer has audio")
        .mid
        .expect("audio mid");
    let common = |mid: &str| {
        format!(
            "c=IN IP4 0.0.0.0\r\na=ice-ufrag:srvu\r\na=ice-pwd:serverpasswordserverpw\r\n\
             a=fingerprint:sha-256 {FP}\r\na=setup:passive\r\na=mid:{mid}\r\na={direction}\r\n\
             a=rtcp-mux\r\n"
        )
    };
    format!(
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE {video} {audio}\r\n\
         a=ice-lite\r\n\
         m=video 9 UDP/TLS/RTP/SAVPF {pt} {rtx}\r\n{}\
         a=rtpmap:{pt} H264/90000\r\n\
         a=fmtp:{pt} level-asymmetry-allowed=1;packetization-mode=1;profile-level-id={profile_level_id}\r\n\
         a=rtpmap:{rtx} rtx/90000\r\na=fmtp:{rtx} apt={pt}\r\n\
         a=candidate:1 1 udp 2130706431 127.0.0.1 9 typ host\r\n\
         m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n{}\
         a=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10;useinbandfec=1\r\n",
        common(&video),
        common(&audio),
    )
}

/// Single-PT answers, in both client roles: a `sendonly` offer (a WHIP client —
/// what the edge's WHIP output does, and what the tests above stand in for)
/// answered `recvonly`, and a `recvonly` offer (the cascade's WHEP pull)
/// answered `sendonly`. The answerer's level differs from ours, as a real
/// server's does.
///
/// Before, the `sendonly` case panicked str0m in `accept_answer`: the answer
/// dictates the PT, and the built-in and level-5.1 entries for that profile
/// both matched it.
#[tokio::test]
async fn single_pt_answers_negotiate_in_both_client_roles() {
    use bilbycast_relay::distribution::webrtc::session::{SessionConfig, WebrtcSession};

    for (pt, rtx, profile_level_id) in [
        (127, 121, "42001f"),
        (108, 109, "42e01f"),
        (114, 115, "640028"),
    ] {
        for (send_only, answerer) in [(true, "recvonly"), (false, "sendonly")] {
            let case = format!("PT {pt} ({profile_level_id}), answer {answerer}");
            let mut s = WebrtcSession::new(&SessionConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                public_ip: Some("127.0.0.1".parse().unwrap()),
                ice_lite: false,
            })
            .await
            .unwrap();
            let (offer, pending) = s.create_offer(true, true, send_only).unwrap();
            let answer = single_pt_answer(&offer, answerer, pt, rtx, profile_level_id);
            s.apply_answer(&answer, pending)
                .unwrap_or_else(|e| panic!("{case}: {e:#}"));
            if send_only {
                assert_eq!(
                    send_pts(&mut s, &answer),
                    (pt, 111),
                    "{case}: written on the answered PTs"
                );
            }
        }
    }
}

/// An offer whose one RTX PT repairs two H.264 PTs. str0m 0.24.1 locked that
/// RTX PT once per primary and panicked ("Pt locked multiple times: 103")
/// whatever codecs were registered, because both of these primaries —
/// Baseline in packetization mode 1 and in mode 0 — are in every H.264 set
/// str0m ships. str0m 0.26 refuses it as it parses it ("PT 103 has
/// conflicting apt values 102 and 104", #1113), so it now stands for SDP
/// str0m cannot reconcile, not for a panic.
fn offer_with_an_rtx_pt_repairing_two_pts(direction: &str) -> String {
    const FP: &str = "5B:7E:0A:26:41:91:C4:7F:33:D8:12:6E:A0:5C:B9:E4:08:71:2D:9F:C6:3A:55:EB:10:84:7D:F2:69:0C:A3:1E";
    format!(
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=msid-semantic: WMS\r\n\
         m=video 9 UDP/TLS/RTP/SAVPF 102 104 103\r\nc=IN IP4 0.0.0.0\r\n\
         a=ice-ufrag:hstl\r\na=ice-pwd:hostilepasswordhostile\r\na=fingerprint:sha-256 {FP}\r\n\
         a=setup:actpass\r\na=mid:0\r\na={direction}\r\na=rtcp-mux\r\n\
         a=rtpmap:102 H264/90000\r\n\
         a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f\r\n\
         a=rtpmap:104 H264/90000\r\n\
         a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f\r\n\
         a=rtpmap:103 rtx/90000\r\na=fmtp:103 apt=102\r\na=fmtp:103 apt=104\r\n"
    )
}

/// SDP str0m cannot reconcile is a plain error for that one session:
/// `accept_offer` (WHEP and WHIP ingest) and `apply_answer` (the cascade pull)
/// both return `Err`, and neither is a `NegotiationPanic` — str0m 0.24.1
/// panicked on both, and the relay caught it. str0m's parser names the
/// conflict; the error says only that the SDP is not valid, because str0m's
/// reason spans lines and names a heap address (`PointerOffset(0x…)`), so the
/// session logs it instead.
#[tokio::test]
async fn sdp_str0m_cannot_reconcile_is_an_error_in_both_roles() {
    use bilbycast_relay::distribution::webrtc::session::{
        NegotiationPanic, SessionConfig, WebrtcSession,
    };

    let offer = offer_with_an_rtx_pt_repairing_two_pts("recvonly");
    let parse = str0m::change::SdpOffer::from_sdp_string(&offer)
        .expect_err("str0m refuses this offer as it parses it")
        .to_string();
    assert!(
        parse.contains("PT 103 has conflicting apt values 102 and 104 for mid: 0"),
        "{parse}"
    );
    let mut s = ice_lite_session().await;
    let err = s
        .accept_offer(&offer)
        .expect_err("str0m cannot negotiate this offer");
    assert!(err.downcast_ref::<NegotiationPanic>().is_none(), "{err:#}");
    assert_eq!(
        format!("{err:#}"),
        "SDP parse error: the offer is not valid SDP"
    );

    // The same SDP shape as an answer to a WHIP client's offer, on two PTs
    // that offer carries (Baseline in mode 1 and mode 0, one RTX for both).
    let mut c = WebrtcSession::new(&SessionConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_ip: Some("127.0.0.1".parse().unwrap()),
        ice_lite: false,
    })
    .await
    .unwrap();
    let (offer, pending) = c.create_offer(true, false, true).unwrap();
    let mid = m_section(&offer, "video").unwrap().mid.unwrap();
    let answer = offer_with_an_rtx_pt_repairing_two_pts("recvonly")
        .replace(
            "a=group:BUNDLE 0",
            &format!("a=group:BUNDLE {mid}\r\na=ice-lite"),
        )
        .replace("a=mid:0", &format!("a=mid:{mid}"))
        .replace("a=setup:actpass", "a=setup:passive")
        .replace(" 102 104 103\r\n", " 127 125 121\r\n")
        .replace(":102 ", ":127 ")
        .replace(":104 ", ":125 ")
        .replace(":103 ", ":121 ")
        .replace("apt=102", "apt=127")
        .replace("apt=104", "apt=125");
    let parse = str0m::change::SdpAnswer::from_sdp_string(&answer)
        .expect_err("str0m refuses this answer as it parses it")
        .to_string();
    let conflict = format!("PT 121 has conflicting apt values 127 and 125 for mid: {mid}");
    assert!(parse.contains(&conflict), "{parse}");
    let err = c
        .apply_answer(&answer, pending)
        .expect_err("str0m cannot accept this answer");
    assert!(err.downcast_ref::<NegotiationPanic>().is_none(), "{err:#}");
    assert_eq!(
        format!("{err:#}"),
        "SDP answer parse error: the answer is not valid SDP"
    );
}

/// A distribution node on loopback, served as `run_distribution` serves it —
/// with connect info, so the per-IP cap sees the client's address — with
/// `max_viewers_per_ip` = `cap`, both token gates off and `127.0.0.1` as its
/// public IP. Returns the state, the address and the node's event queue.
async fn serve_distribution(
    cap: u32,
    cancel: &CancellationToken,
) -> (
    Arc<bilbycast_relay::distribution::DistributionState>,
    std::net::SocketAddr,
    tokio::sync::mpsc::Receiver<bilbycast_relay::manager::events::Event>,
) {
    use bilbycast_relay::distribution::{DistributionState, build_router};

    let (events, rx) = event_channel();
    let cfg = DistributionConfig {
        require_viewer_token: false,
        require_ingest_token: false,
        max_viewers_per_ip: cap,
        ..Default::default()
    };
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, Some(lo)), vec![]);
    let state = DistributionState::new(
        Arc::new(DistributionHub::new()),
        Arc::new(OriginStore::new(test_origin_config(8, 1 << 30)).unwrap()),
        cfg,
        control,
        cancel.clone(),
        events,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    (state, addr, rx)
}

/// One HTTP/1.1 request to `addr`. `(status, Location, body)`; status 0 when
/// the connection closed without a response, which is what a panicking
/// handler leaves.
async fn http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/sdp\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let location = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location")
                .then(|| v.trim().to_string())
        })
        .unwrap_or_default();
    (status, location, body.to_string())
}

/// The per-IP viewer slots `127.0.0.1` holds.
fn held(st: &bilbycast_relay::distribution::DistributionState) -> u32 {
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    st.viewers_by_ip
        .get(&lo)
        .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        .unwrap_or(0)
}

/// The per-IP viewer cap, through the real router: offers that fail — here,
/// refused by str0m — give their slot back, so no number of them shuts an IP
/// out, and a real viewer's slot comes back when it is deleted.
///
/// Before, the slot was released by hand in the handler's `Err` arm only. A
/// str0m panic (0.24.1 panicked on this offer) unwound straight past it and
/// dropped the connection with no response, so each one leaked a slot for the
/// life of the process; with the default cap of 256, 256 Chrome WHEP attempts
/// locked an IP out for good. The WHIP ingest route had the same crash with
/// nothing to leak. `ViewerSlot` now gives the slot back however the handler
/// is left, a panic included.
#[tokio::test]
async fn failed_offers_never_exhaust_the_per_ip_viewer_cap() {
    const CAP: u32 = 2;
    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(CAP, &cancel).await;

    let hostile = offer_with_an_rtx_pt_repairing_two_pts("recvonly");
    for attempt in 1..=3 * CAP {
        let (status, _, body) = http(addr, "POST", "/whep/show", &hostile).await;
        assert_eq!(
            held(&state),
            0,
            "WHEP attempt {attempt} kept its per-IP slot"
        );
        assert_eq!(status, 400, "WHEP attempt {attempt}: {body}");
    }
    let (status, _, body) = http(addr, "POST", "/whip/show", &hostile).await;
    assert_eq!(status, 400, "WHIP ingest: {body}");

    // A real viewer still gets in after all that, holds one slot while it
    // lives, and gives it back when deleted.
    let (status, location, answer) = http(addr, "POST", "/whep/show", CHROME_WHEP_OFFER).await;
    assert_eq!(status, 201, "a real Chrome viewer: {answer}");
    assert_h264_and_opus_on_offered_pts(CHROME_WHEP_OFFER, &answer);
    assert_eq!(held(&state), 1, "a live viewer holds its slot");
    let (status, _, _) = http(addr, "DELETE", &location, "").await;
    assert_eq!(status, 200, "DELETE {location}");
    tokio::time::timeout(Duration::from_secs(5), async {
        while held(&state) != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a deleted viewer gave its slot back");

    cancel.cancel();
}

// ── The previous key, through the real router ──

const OWN_KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const OLD_KEY: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

/// One HTTP/1.1 request with an optional Bearer token; the status, or 0 when
/// the connection closed without one.
async fn status_of(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &[u8],
) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let auth = bearer.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// Every `legacy_token_accepted` event raised so far.
fn legacy_events(
    rx: &mut tokio::sync::mpsc::Receiver<bilbycast_relay::manager::events::Event>,
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    while let Ok(e) = rx.try_recv() {
        if let Some(d) = e.details
            && d["error_code"] == "legacy_token_accepted"
        {
            out.push(d);
        }
    }
    out
}

/// A distribution node holding its own key and, until `until`, the old one,
/// with every token gate on.
async fn serve_in_grace(
    until: u64,
    cancel: &CancellationToken,
) -> (
    Arc<bilbycast_relay::distribution::DistributionState>,
    std::net::SocketAddr,
    tokio::sync::mpsc::Receiver<bilbycast_relay::manager::events::Event>,
) {
    use bilbycast_relay::distribution_control::DistUpdate;

    let (state, addr, events) = serve_distribution(256, cancel).await;
    state.control.apply(DistUpdate {
        token_secret: Some(OWN_KEY.into()),
        previous: Some(Some((OLD_KEY.into(), until))),
        require_viewer_token: Some(true),
        require_ingest_token: Some(true),
        require_origin_token: Some(true),
        ..Default::default()
    });
    (state, addr, events)
}

/// The grace: an origin PUT and a WHEP offer carrying tokens signed with the
/// previous key are admitted, each kind raises one event however often it is
/// used, the relay's health counts every use, and a token signed with the
/// relay's own key is not counted at all. Once the previous key's `until` has
/// passed, the same tokens are refused.
#[tokio::test]
async fn previous_key_tokens_are_admitted_and_counted_until_their_deadline() {
    use bilbycast_relay::distribution_control::DistUpdate;
    use bilbycast_relay::distribution_control::legacy::Scope;

    let cancel = CancellationToken::new();
    let now = unix_now();
    let (state, addr, mut events) = serve_in_grace(now + 3600, &cancel).await;
    let exp = now + 600;
    let old_ingest = token::mint_ingest_token(OLD_KEY, "feed", exp).unwrap();
    let old_viewer = token::mint_viewer_token(OLD_KEY, "feed", exp).unwrap();

    for i in 0..2 {
        let path = format!("/origin/feed/seg-0000{i}.m4s");
        assert_eq!(status_of(addr, "PUT", &path, Some(&old_ingest), b"abcd").await, 201, "{path}");
    }
    for _ in 0..2 {
        // Through the gate; the bogus offer is then refused by str0m.
        assert_eq!(status_of(addr, "POST", "/whep/feed", Some(&old_viewer), b"v=0\r\n").await, 400);
    }

    let raised = legacy_events(&mut events);
    assert_eq!(raised.len(), 2, "one event per stream and scope: {raised:?}");
    let mut scopes: Vec<&str> = raised.iter().map(|d| d["scope"].as_str().unwrap()).collect();
    scopes.sort_unstable();
    assert_eq!(scopes, ["ingest", "viewer"]);
    assert!(raised.iter().all(|d| d["stream"] == "feed" && d["until"] == now + 3600));

    let counts = |state: &bilbycast_relay::distribution::DistributionState| {
        state
            .control
            .load()
            .legacy_tokens_report(unix_now())
            .expect("a live previous key is reported")
            .entries
            .into_iter()
            .map(|e| (e.stream, e.scope, e.count))
            .collect::<Vec<_>>()
    };
    let expected = vec![("feed".to_string(), Scope::Ingest, 2), ("feed".to_string(), Scope::Viewer, 2)];
    assert_eq!(counts(&state), expected);

    // The relay's own key: admitted, and not counted.
    let own_ingest = token::mint_ingest_token(OWN_KEY, "feed", exp).unwrap();
    let own_viewer = token::mint_viewer_token(OWN_KEY, "feed", exp).unwrap();
    assert_eq!(status_of(addr, "PUT", "/origin/feed/seg-00002.m4s", Some(&own_ingest), b"abcd").await, 201);
    assert_eq!(status_of(addr, "POST", "/whep/feed", Some(&own_viewer), b"v=0\r\n").await, 400);
    assert_eq!(status_of(addr, "GET", "/origin/feed/seg-00002.m4s", Some(&own_viewer), b"").await, 200);
    assert_eq!(counts(&state), expected, "a current-key token is not a legacy one");
    assert!(legacy_events(&mut events).is_empty());

    // A token minted for another relay — under a key this one does not hold —
    // is refused like any forgery.
    let foreign = "1111111111111111111111111111111111111111111111111111111111111111";
    let foreign_viewer = token::mint_viewer_token(foreign, "feed", exp).unwrap();
    assert_eq!(status_of(addr, "POST", "/whep/feed", Some(&foreign_viewer), b"v=0\r\n").await, 403);

    // The deadline: the previous key's `until` passes.
    let until = unix_now() + 1;
    state.control.apply(DistUpdate { previous: Some(Some((OLD_KEY.into(), until))), ..Default::default() });
    while unix_now() < until {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        status_of(addr, "PUT", "/origin/feed/seg-00003.m4s", Some(&old_ingest), b"abcd").await,
        401,
        "an old ingest token after the deadline"
    );
    assert_eq!(
        status_of(addr, "POST", "/whep/feed", Some(&old_viewer), b"v=0\r\n").await,
        403,
        "an old viewer token after the deadline"
    );
    assert_eq!(
        status_of(addr, "GET", "/origin/feed/seg-00000.m4s", Some(&old_viewer), b"").await,
        403,
        "an old viewer token on the origin after the deadline"
    );
    assert!(
        state.control.load().legacy_tokens_report(unix_now()).is_none(),
        "nothing is reported once the key has lapsed"
    );
    assert!(legacy_events(&mut events).is_empty());

    cancel.cancel();
}

/// Whoever holds the old key cannot grow what the relay keeps, or what it
/// sends the manager: past 256 streams an acceptance is counted, not listed,
/// and one more event says so.
#[tokio::test]
async fn previous_key_tokens_for_300_streams_stay_bounded() {
    let cancel = CancellationToken::new();
    let now = unix_now();
    let (state, addr, mut events) = serve_in_grace(now + 3600, &cancel).await;
    for i in 0..300 {
        let stream = format!("s{i}");
        let tok = token::mint_viewer_token(OLD_KEY, &stream, now + 600).unwrap();
        // Admitted by the origin gate; there is nothing to serve.
        let path = format!("/origin/{stream}/seg-00000.m4s");
        assert_eq!(status_of(addr, "GET", &path, Some(&tok), b"").await, 404, "{path}");
    }
    let report = state.control.load().legacy_tokens_report(unix_now()).unwrap();
    assert_eq!(report.entries.len(), 256);
    assert_eq!(report.overflow, 44);
    let raised = legacy_events(&mut events);
    assert_eq!(raised.len(), 257, "one per listed stream, and one at the first overflow");
    assert_eq!(raised.iter().filter(|d| d["overflow"] == true).count(), 1);

    cancel.cancel();
}

/// A str0m session in the client role, as a browser stands in for it here:
/// it offers `recvonly` video and audio to `/whep/{stream}` and drives itself
/// until it has decoded media, which the relay sends only once its own side
/// has connected. Returns the session, still answering ICE while it is
/// polled; dropping it is a viewer that left without a DELETE.
async fn watch(
    addr: std::net::SocketAddr,
    stream: &str,
) -> bilbycast_relay::distribution::webrtc::session::WebrtcSession {
    use bilbycast_relay::distribution::webrtc::session::{
        SessionConfig, SessionEvent, WebrtcSession,
    };

    let mut client = WebrtcSession::new(&SessionConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_ip: Some("127.0.0.1".parse().unwrap()),
        ice_lite: false,
    })
    .await
    .unwrap();
    let (offer, pending) = client.create_offer(true, true, false).unwrap();
    let (status, _, answer) = http(addr, "POST", &format!("/whep/{stream}"), &offer).await;
    assert_eq!(status, 201, "WHEP {stream}: {answer}");
    client.apply_answer(&answer, pending).unwrap();
    let cancel = CancellationToken::new();
    let got_media = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match client.poll_event(&cancel).await {
                SessionEvent::MediaData { .. } => return true,
                SessionEvent::Disconnected => return false,
                _ => {}
            }
        }
    })
    .await;
    assert!(
        matches!(got_media, Ok(true)),
        "viewer of '{stream}' must receive media, got {got_media:?}"
    );
    client
}

/// Wait up to `within` for `done` to hold, polling.
async fn eventually(within: Duration, done: impl Fn() -> bool) -> bool {
    tokio::time::timeout(within, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok()
}

/// A viewer that leaves without a DELETE — a closed tab, a lost network —
/// is reaped once ICE has given up on it for `ICE_DISCONNECT_GRACE`, and gives
/// its per-IP slot back: one watching a live stream, and one watching a stream
/// that has stalled (one keyframe, then nothing).
///
/// Before, neither was reaped while its stream lived. str0m reports ICE
/// giving up from the timeout the send loop runs after each write, and that
/// drain threw the event away; the stalled viewer's session was not driven at
/// all once frames stopped. Both held their slot — and the live one kept
/// being sent the stream — until the relay shut down: reloads from one NAT
/// address locked it out of WHEP after `max_viewers_per_ip` of them.
#[tokio::test]
async fn a_viewer_that_leaves_without_a_delete_is_reaped_and_gives_its_slot_back() {
    use bilbycast_relay::distribution::webrtc::session::ICE_DISCONNECT_GRACE;

    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(8, &cancel).await;

    let hub = state.hub.clone();
    let pub_cancel = cancel.clone();
    tokio::spawn(async move {
        let publisher = hub.claim("live");
        let mut tick = tokio::time::interval(Duration::from_millis(33));
        let mut k: u64 = 0;
        loop {
            tokio::select! {
                _ = pub_cancel.cancelled() => break,
                _ = tick.tick() => {
                    let pts = k * FRAME_90K;
                    publisher.publish(
                        EsFrame::video(pts, decodable_frame(k).into(), k.is_multiple_of(GOP)),
                    );
                    publisher.publish(EsFrame::audio(pts, Bytes::from_static(&[0xfc, 0x55])));
                    k += 1;
                }
            }
        }
    });
    // The stalled stream: one keyframe — which primes the viewer, proving its
    // session connected — and then nothing, its ingest still connected.
    let stalled_ingest = state.hub.claim("stalled");
    stalled_ingest.publish(EsFrame::video(0, decodable_frame(0).into(), true));

    let live = watch(addr, "live").await;
    let stalled = watch(addr, "stalled").await;
    assert_eq!(held(&state), 2, "two live viewers hold two slots");
    assert_eq!(state.sessions.len(), 2);

    drop(live);
    drop(stalled);
    let left = std::time::Instant::now();

    // `is` gives a silent peer 15 s from its last Binding Request
    // (`RECENT_BINDING_REQUEST`) before it reports ICE disconnected, and the
    // session then has `ICE_DISCONNECT_GRACE` to come back: about 30 s in
    // all. The bound leaves room for a loaded runner. Both sessions connected
    // (each viewer received media), so the setup deadline is not what ends
    // them.
    let reaped = eventually(Duration::from_secs(35) + ICE_DISCONNECT_GRACE, || {
        held(&state) == 0 && state.sessions.is_empty()
    })
    .await;
    let after = left.elapsed();
    assert!(
        reaped,
        "after {after:?}: {} slots held, {} sessions",
        held(&state),
        state.sessions.len()
    );
    // A viewer checks at least every 3 s (`is`'s `max_rto`), so `is` cannot
    // report it disconnected sooner than about 10 s after it left; the grace
    // comes on top. Reaped sooner, it was reaped on the disconnect itself
    // (measured at 15.1 s that way), which a viewer that comes back would be
    // too.
    assert!(
        after >= ICE_DISCONNECT_GRACE + Duration::from_secs(5),
        "reaped after {after:?}: without the ICE grace"
    );
    for stream in ["live", "stalled"] {
        assert_eq!(
            state.hub.get(stream).unwrap().viewer_count(),
            0,
            "the '{stream}' viewer's subscription went with it"
        );
    }

    cancel.cancel();
}

/// A viewer whose ICE consent checks pause past the point where `is` reports
/// it disconnected — 17 s, against `is`'s 15 s — and then resume, as a
/// suspended laptop or a backgrounded mobile browser does, is kept: ICE comes
/// back on its next nomination, the viewer holds its slot throughout, and it
/// receives what is published after it returns — still, once it has been back
/// for longer than `ICE_DISCONNECT_GRACE`.
///
/// Before, a session ended on the first ICE `Disconnected`, so this viewer was
/// reaped at about 15 s although str0m and the viewer would both have resumed
/// — and the `/watch` player did not reconnect then, so it stayed black. The last
/// check is what proves the return reaches the code that cancels the grace
/// (`Connected` / `Completed` in `handle_event`): without it a returning
/// viewer is reaped `ICE_DISCONNECT_GRACE` after its disconnect, 10 to 13 s
/// after it came back here, and the checks before that pass all the same.
#[tokio::test]
async fn a_viewer_whose_ice_pauses_and_comes_back_is_kept() {
    use bilbycast_relay::distribution::webrtc::session::{ICE_DISCONNECT_GRACE, SessionEvent};
    use std::sync::atomic::{AtomicU64, Ordering};

    // Past `is`'s 15 s, well inside the grace that follows it.
    const PAUSE: Duration = Duration::from_secs(17);
    const { assert!(PAUSE.as_secs() < 15 + ICE_DISCONNECT_GRACE.as_secs() - 5) };

    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(8, &cancel).await;

    let next = Arc::new(AtomicU64::new(0));
    let hub = state.hub.clone();
    let (pub_cancel, pub_next) = (cancel.clone(), next.clone());
    tokio::spawn(async move {
        let publisher = hub.claim("blip");
        let mut tick = tokio::time::interval(Duration::from_millis(33));
        loop {
            tokio::select! {
                _ = pub_cancel.cancelled() => break,
                _ = tick.tick() => {
                    let k = pub_next.fetch_add(1, Ordering::Relaxed);
                    let pts = k * FRAME_90K;
                    publisher.publish(
                        EsFrame::video(pts, decodable_frame(k).into(), k.is_multiple_of(GOP)),
                    );
                    publisher.publish(EsFrame::audio(pts, Bytes::from_static(&[0xfc, 0x55])));
                }
            }
        }
    });

    let mut viewer = watch(addr, "blip").await;
    // The viewer goes quiet: not driven, it neither checks nor reads.
    tokio::time::sleep(PAUSE).await;
    assert_eq!(
        (held(&state), state.sessions.len()),
        (1, 1),
        "the viewer was reaped during a {PAUSE:?} pause"
    );

    let resumed_at = next.load(Ordering::Relaxed) * FRAME_90K;
    let video = viewer.video_mid;
    let viewer_cancel = CancellationToken::new();
    let back = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match viewer.poll_event(&viewer_cancel).await {
                SessionEvent::MediaData { mid, rtp_time, .. }
                    if Some(mid) == video && rtp_time.numer() >= resumed_at =>
                {
                    return true;
                }
                SessionEvent::Disconnected => return false,
                _ => {}
            }
        }
    })
    .await;
    assert!(
        matches!(back, Ok(true)),
        "the viewer must receive what was published after it came back, got {back:?}"
    );
    assert_eq!(
        (held(&state), state.sessions.len()),
        (1, 1),
        "and it still holds its slot"
    );

    // Keep watching for longer than the grace: a disconnect its return did
    // not cancel would end the session within it.
    let drive = ICE_DISCONNECT_GRACE + Duration::from_secs(5);
    let stop = CancellationToken::new();
    let stop_at = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(drive).await;
        stop_at.cancel();
    });
    let (mut frames, mut last_frame) = (0u64, None);
    loop {
        match viewer.poll_event(&stop).await {
            SessionEvent::MediaData { mid, .. } if Some(mid) == video => {
                frames += 1;
                last_frame = Some(std::time::Instant::now());
            }
            SessionEvent::Disconnected if stop.is_cancelled() => break,
            SessionEvent::Disconnected => {
                panic!("the viewer's own session ended after {frames} frames")
            }
            _ => {}
        }
    }
    assert!(
        last_frame.is_some_and(|at| at.elapsed() < Duration::from_secs(2)),
        "{drive:?} after it came back, the viewer must still be receiving: {frames} frames, \
         the last {:?} ago",
        last_frame.map(|at| at.elapsed())
    );
    assert_eq!(
        (held(&state), state.sessions.len()),
        (1, 1),
        "{drive:?} after it came back, the viewer must still hold its slot"
    );

    cancel.cancel();
}

/// A WHEP viewer or a WHIP publisher that closes its connection without a
/// DELETE — `RTCPeerConnection.close()`, or a str0m peer's `Rtc::close`, each
/// of which sends a DTLS close_notify — ends at once: the viewer gives its slot
/// back; the publisher's ingest record goes and its stream is unregistered.
///
/// Before, `Event::Closed` was dropped, and str0m goes inert after it, with
/// no timeout or ICE event to follow. The ingest loop parked in `poll_event`
/// for good — its record, socket and task kept and the stream registered —
/// one per publisher that came and went (WHIP has no per-IP cap); the cascade
/// pull, which shares that loop, never retried. The viewer half passed
/// already, by the send loop's closed-`Rtc` check; it is here so that a clean
/// close never waits out the ICE grace.
#[tokio::test]
async fn a_peer_that_closes_without_a_delete_ends_at_once() {
    use bilbycast_relay::distribution::webrtc::session::{SessionConfig, WebrtcSession};
    use bilbycast_relay::distribution::webrtc::{Setup, await_connected};
    use bilbycast_relay::distribution::whep;

    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(8, &cancel).await;

    // A publisher on `/whip/pub`, through the router.
    let mut publisher = WebrtcSession::new(&SessionConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_ip: Some("127.0.0.1".parse().unwrap()),
        ice_lite: false,
    })
    .await
    .unwrap();
    let (offer, pending) = publisher.create_offer(true, false, true).unwrap();
    let (status, _, answer) = http(addr, "POST", "/whip/pub", &offer).await;
    assert_eq!(status, 201, "WHIP: {answer}");
    publisher.apply_answer(&answer, pending).unwrap();
    let publisher_cancel = CancellationToken::new();
    assert_eq!(
        await_connected(&mut publisher, &publisher_cancel, Duration::from_secs(10)).await,
        Setup::Connected
    );
    publisher.drain_pending_events();
    for k in 0..GOP {
        whep::write_video_au(&mut publisher, k * FRAME_90K, &decodable_frame(k)).await;
        let _ = publisher.drive_udp_io().await;
        tokio::time::sleep(Duration::from_millis(33)).await;
    }
    assert!(
        eventually(Duration::from_secs(5), || {
            state.hub.get("pub").is_some_and(|s| s.frames_in() > 0)
        })
        .await,
        "the publisher's stream is live"
    );
    assert_eq!(state.ingests.len(), 1);

    // A viewer of it, primed from the cached keyframe.
    let mut viewer = watch(addr, "pub").await;
    assert_eq!(held(&state), 1);

    viewer.close();
    viewer.drain_outputs().await;
    let closed = std::time::Instant::now();
    assert!(
        eventually(Duration::from_secs(5), || held(&state) == 0
            && state.sessions.is_empty())
        .await,
        "after {:?}: {} slots held, {} viewer sessions",
        closed.elapsed(),
        held(&state),
        state.sessions.len()
    );

    publisher.close();
    publisher.drain_outputs().await;
    let closed = std::time::Instant::now();
    assert!(
        eventually(Duration::from_secs(5), || {
            state.ingests.is_empty() && state.hub.get("pub").is_none()
        })
        .await,
        "after {:?}: {} ingests, stream registered: {}",
        closed.elapsed(),
        state.ingests.len(),
        state.hub.get("pub").is_some()
    );

    cancel.cancel();
}

/// A WHIP publisher on `/whip/{stream}` through the router, connected — what
/// an edge's WHIP output is to the relay. Returns the session and the path of
/// its resource (the 201's `Location`).
async fn whip_publisher(
    addr: std::net::SocketAddr,
    stream: &str,
) -> (
    bilbycast_relay::distribution::webrtc::session::WebrtcSession,
    String,
) {
    use bilbycast_relay::distribution::webrtc::session::{SessionConfig, WebrtcSession};
    use bilbycast_relay::distribution::webrtc::{Setup, await_connected};

    let mut publisher = WebrtcSession::new(&SessionConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_ip: Some("127.0.0.1".parse().unwrap()),
        ice_lite: false,
    })
    .await
    .unwrap();
    let (offer, pending) = publisher.create_offer(true, false, true).unwrap();
    let (status, location, answer) = http(addr, "POST", &format!("/whip/{stream}"), &offer).await;
    assert_eq!(status, 201, "WHIP {stream}: {answer}");
    publisher.apply_answer(&answer, pending).unwrap();
    let cancel = CancellationToken::new();
    assert_eq!(
        await_connected(&mut publisher, &cancel, Duration::from_secs(10)).await,
        Setup::Connected,
        "WHIP {stream}"
    );
    publisher.drain_pending_events();
    (publisher, location)
}

/// Push a decodable stream through `publisher` — a frame every 33 ms, an IDR
/// every `GOP` — numbering frames on from `next`, until `stop` fires; then
/// hand the session back, still open.
fn spawn_pusher(
    mut publisher: bilbycast_relay::distribution::webrtc::session::WebrtcSession,
    next: Arc<std::sync::atomic::AtomicU64>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<bilbycast_relay::distribution::webrtc::session::WebrtcSession> {
    use bilbycast_relay::distribution::whep;

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(33));
        loop {
            tokio::select! {
                _ = stop.cancelled() => return publisher,
                _ = tick.tick() => {
                    let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    whep::write_video_au(&mut publisher, k * FRAME_90K, &decodable_frame(k)).await;
                    let _ = publisher.drive_udp_io().await;
                }
            }
        }
    })
}

/// Drive `viewer` until its session ends, for `within` at most; `true` when
/// it ended.
async fn ends_within(
    viewer: &mut bilbycast_relay::distribution::webrtc::session::WebrtcSession,
    within: Duration,
) -> bool {
    use bilbycast_relay::distribution::webrtc::session::SessionEvent;

    let cancel = CancellationToken::new();
    tokio::time::timeout(within, async {
        while !matches!(viewer.poll_event(&cancel).await, SessionEvent::Disconnected) {}
    })
    .await
    .is_ok()
}

/// Drive `viewer` until it receives video published at `pts` or later, for
/// `within` at most; `true` when it did.
async fn plays_from(
    viewer: &mut bilbycast_relay::distribution::webrtc::session::WebrtcSession,
    pts: u64,
    within: Duration,
) -> bool {
    use bilbycast_relay::distribution::webrtc::session::SessionEvent;

    let video = viewer.video_mid;
    let cancel = CancellationToken::new();
    matches!(
        tokio::time::timeout(within, async {
            loop {
                match viewer.poll_event(&cancel).await {
                    SessionEvent::MediaData { mid, rtp_time, .. }
                        if Some(mid) == video && rtp_time.numer() >= pts =>
                    {
                        return true;
                    }
                    SessionEvent::Disconnected => return false,
                    _ => {}
                }
            }
        })
        .await,
        Ok(true)
    )
}

/// When its ingest ends, a WHEP viewer's session ends too: the relay closes
/// it (a DTLS close_notify, so the viewer's end is `Closed`, not ICE giving
/// up), gives its per-IP slot back, and a viewer that comes back plays the
/// next push.
///
/// Before, the viewer held the stream state its broadcast sender lived in, so
/// the broadcast never closed: the viewer stayed connected, sent nothing,
/// holding its slot, for as long as it kept answering ICE — measured live at
/// 240 s, until the test closed it — and the next push went into a stream it
/// never saw.
#[tokio::test]
async fn a_viewer_ends_with_its_ingest_and_one_that_comes_back_plays_the_next_push() {
    use bilbycast_relay::distribution::webrtc::session::SessionEnd;
    use std::sync::atomic::{AtomicU64, Ordering};

    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(8, &cancel).await;

    let (publisher, _) = whip_publisher(addr, "relive").await;
    let stop = CancellationToken::new();
    let pusher = spawn_pusher(publisher, Arc::new(AtomicU64::new(0)), stop.clone());
    let mut viewer = watch(addr, "relive").await;
    assert_eq!((held(&state), state.sessions.len()), (1, 1));

    // The publisher goes, closing its connection as a WHIP client that stops
    // does.
    stop.cancel();
    let mut publisher = pusher.await.unwrap();
    publisher.close();
    publisher.drain_outputs().await;

    assert!(
        ends_within(&mut viewer, Duration::from_secs(10)).await,
        "the viewer's session must end with its ingest"
    );
    assert_eq!(viewer.end(), Some(SessionEnd::Closed), "the relay closed it");
    assert!(
        eventually(Duration::from_secs(5), || held(&state) == 0
            && state.sessions.is_empty())
        .await,
        "{} slots held, {} viewer sessions",
        held(&state),
        state.sessions.len()
    );

    // The next push, and a viewer that comes back for it.
    let next = Arc::new(AtomicU64::new(100 * GOP));
    let (publisher, _) = whip_publisher(addr, "relive").await;
    let stop = CancellationToken::new();
    let _pusher = spawn_pusher(publisher, next.clone(), stop.clone());
    let mut back = watch(addr, "relive").await;
    let from = next.load(Ordering::Relaxed) * FRAME_90K;
    assert!(
        plays_from(&mut back, from, Duration::from_secs(10)).await,
        "the viewer that came back must play the next push"
    );

    stop.cancel();
    cancel.cancel();
}

/// Two pushes for one stream, the older still registered when the newer
/// connects — an edge's WHIP session the relay has not yet seen end, and the
/// restarted edge pushing again. The older one's late end leaves the newer
/// one's stream, and its viewers, alone.
///
/// Before, the newer push published into the older one's stream, and the
/// older one's end removed the stream under its id whoever had registered it:
/// a viewer of the newer push went black for good, 12 s after it started
/// playing in the live run.
#[tokio::test]
async fn an_older_ingests_late_end_leaves_a_newer_ones_viewers_playing() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(8, &cancel).await;

    // The older push: its edge dies without a word, sending nothing more and
    // closing nothing, so the relay still holds it.
    let (older, older_resource) = whip_publisher(addr, "handover").await;
    let stop = CancellationToken::new();
    let pusher = spawn_pusher(older, Arc::new(AtomicU64::new(0)), stop.clone());
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop.cancel();
    let _older = pusher.await.unwrap();

    // The restarted edge pushes again, and a viewer watches.
    let next = Arc::new(AtomicU64::new(100 * GOP));
    let (newer, _) = whip_publisher(addr, "handover").await;
    let stop = CancellationToken::new();
    let _pusher = spawn_pusher(newer, next.clone(), stop.clone());
    assert_eq!(state.ingests.len(), 2);
    let mut viewer = watch(addr, "handover").await;

    // The older push ends — what its ICE timing out does, sooner.
    let (status, _, _) = http(addr, "DELETE", &older_resource, "").await;
    assert_eq!(status, 200, "DELETE {older_resource}");
    assert!(eventually(Duration::from_secs(5), || state.ingests.len() == 1).await);

    let from = next.load(Ordering::Relaxed) * FRAME_90K;
    assert!(
        plays_from(&mut viewer, from, Duration::from_secs(10)).await,
        "the newer push's viewer must keep playing after the older one ends"
    );
    assert_eq!((held(&state), state.sessions.len()), (1, 1));

    stop.cancel();
    cancel.cancel();
}

/// A push for a stream whose earlier push the relay still holds takes the
/// stream over: the earlier push's viewers end ("stream closed") at once,
/// rather than when the relay sees that push end, and one that comes back
/// plays the new push.
#[tokio::test]
async fn a_push_that_takes_a_stream_over_ends_the_earlier_ones_viewers() {
    use bilbycast_relay::distribution::webrtc::session::SessionEnd;
    use std::sync::atomic::{AtomicU64, Ordering};

    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(8, &cancel).await;

    let (older, _) = whip_publisher(addr, "takeover").await;
    let stop = CancellationToken::new();
    let pusher = spawn_pusher(older, Arc::new(AtomicU64::new(0)), stop.clone());
    let mut early = watch(addr, "takeover").await;
    stop.cancel();
    let _older = pusher.await.unwrap();

    let next = Arc::new(AtomicU64::new(100 * GOP));
    let (newer, _) = whip_publisher(addr, "takeover").await;
    let stop = CancellationToken::new();
    let _pusher = spawn_pusher(newer, next.clone(), stop.clone());

    assert!(
        ends_within(&mut early, Duration::from_secs(10)).await,
        "the earlier push's viewer must end when a new push takes the stream over"
    );
    assert_eq!(early.end(), Some(SessionEnd::Closed));
    assert_eq!(state.ingests.len(), 2, "the earlier push is still held");

    let mut back = watch(addr, "takeover").await;
    let from = next.load(Ordering::Relaxed) * FRAME_90K;
    assert!(plays_from(&mut back, from, Duration::from_secs(10)).await);

    stop.cancel();
    cancel.cancel();
}

/// Drive `viewer` until it receives video published at a pts in `range`, for
/// `within` at most; `true` when it did.
async fn plays_within(
    viewer: &mut bilbycast_relay::distribution::webrtc::session::WebrtcSession,
    range: std::ops::Range<u64>,
    within: Duration,
) -> bool {
    use bilbycast_relay::distribution::webrtc::session::SessionEvent;

    let video = viewer.video_mid;
    let cancel = CancellationToken::new();
    matches!(
        tokio::time::timeout(within, async {
            loop {
                match viewer.poll_event(&cancel).await {
                    SessionEvent::MediaData { mid, rtp_time, .. }
                        if Some(mid) == video && range.contains(&rtp_time.numer()) =>
                    {
                        return true;
                    }
                    SessionEvent::Disconnected => return false,
                    _ => {}
                }
            }
        })
        .await,
        Ok(true)
    )
}

/// Two live pushes for one stream, and the newer one leaves first: the
/// stream is not left dead while the older push is live and connected. The
/// newer push's viewers end with it, and one that comes back plays the
/// older push, which took the stream back on its next frame. While the
/// newer one held the stream, the older one's frames were dropped and
/// counted, and its session was left alone.
///
/// Before, the older push published into the stream the newer one had
/// closed for as long as it lived: every frame dropped without a word, and
/// a viewer that came back waited on a stream nothing would ever publish to.
#[tokio::test]
async fn a_live_older_push_takes_its_stream_back_when_the_newer_one_leaves() {
    use bilbycast_relay::distribution::webrtc::session::SessionEnd;
    use std::sync::atomic::{AtomicU64, Ordering};

    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(8, &cancel).await;

    // Pts ranges that tell the two pushes apart.
    const NEWER_FROM: u64 = 100_000 * FRAME_90K;
    let (older, _) = whip_publisher(addr, "both-live").await;
    let older_next = Arc::new(AtomicU64::new(0));
    let older_stop = CancellationToken::new();
    let _older = spawn_pusher(older, older_next.clone(), older_stop.clone());
    let (newer, _) = whip_publisher(addr, "both-live").await;
    let newer_stop = CancellationToken::new();
    let newer_pusher =
        spawn_pusher(newer, Arc::new(AtomicU64::new(NEWER_FROM / FRAME_90K)), newer_stop.clone());

    let mut viewer = watch(addr, "both-live").await;
    assert!(
        plays_within(&mut viewer, NEWER_FROM..u64::MAX, Duration::from_secs(10)).await,
        "the newer push holds the stream"
    );
    assert!(
        eventually(Duration::from_secs(5), || state.hub.superseded_frames() > 0).await,
        "the older push's frames are dropped and counted"
    );
    assert_eq!(state.ingests.len(), 2, "and its session left alone");
    let sent = state.hub.bytes_out();
    assert!(sent > 0, "what the viewer was sent is counted");

    // The newer push leaves, closing its connection.
    newer_stop.cancel();
    let mut newer = newer_pusher.await.unwrap();
    newer.close();
    newer.drain_outputs().await;
    assert!(
        ends_within(&mut viewer, Duration::from_secs(10)).await,
        "the newer push's viewer ends with it"
    );
    assert_eq!(viewer.end(), Some(SessionEnd::Closed));

    let mut back = watch(addr, "both-live").await;
    let from = older_next.load(Ordering::Relaxed) * FRAME_90K;
    assert!(
        plays_within(&mut back, from..NEWER_FROM, Duration::from_secs(10)).await,
        "a viewer that comes back plays the older push"
    );
    assert_eq!(state.hub.stream_count(), 1);
    // What the newer push's viewer was sent is counted still, beside what the
    // taken-back stream's is.
    let stream = state.hub.get("both-live").unwrap();
    assert!(
        eventually(Duration::from_secs(5), || state.hub.bytes_out() >= sent + stream.bytes_out()).await,
        "{} in all, {sent} before the take-back and {} since",
        state.hub.bytes_out(),
        stream.bytes_out()
    );

    older_stop.cancel();
    cancel.cancel();
}

/// Two live pushes for one stream, and the older one leaves first: the
/// newer push's viewer plays on through it, and the older push's frames,
/// dropped while it lived, never took the stream from the newer one.
#[tokio::test]
async fn a_live_older_push_that_leaves_first_leaves_the_newer_ones_viewers_playing() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(8, &cancel).await;

    const NEWER_FROM: u64 = 100_000 * FRAME_90K;
    let (older, older_resource) = whip_publisher(addr, "older-leaves").await;
    let older_stop = CancellationToken::new();
    let _older = spawn_pusher(older, Arc::new(AtomicU64::new(0)), older_stop.clone());
    let (newer, _) = whip_publisher(addr, "older-leaves").await;
    let newer_next = Arc::new(AtomicU64::new(NEWER_FROM / FRAME_90K));
    let newer_stop = CancellationToken::new();
    let _newer = spawn_pusher(newer, newer_next.clone(), newer_stop.clone());

    let mut viewer = watch(addr, "older-leaves").await;
    assert!(eventually(Duration::from_secs(5), || state.hub.superseded_frames() > 0).await);

    let (status, _, _) = http(addr, "DELETE", &older_resource, "").await;
    assert_eq!(status, 200, "DELETE {older_resource}");
    assert!(eventually(Duration::from_secs(5), || state.ingests.len() == 1).await);

    let from = newer_next.load(Ordering::Relaxed) * FRAME_90K;
    assert!(
        plays_within(&mut viewer, from..u64::MAX, Duration::from_secs(10)).await,
        "the newer push's viewer plays on"
    );
    assert_eq!((held(&state), state.sessions.len()), (1, 1));

    older_stop.cancel();
    newer_stop.cancel();
    cancel.cancel();
}

/// A WHEP viewer's datagrams from another address it named in its offer are
/// dropped by the media source pin, counted on the hub's other-path counter
/// that telemetry reports, and raise no alarm inside the grace; past it they
/// raise the `webrtc_offpath_source` event and count on the stream's
/// `offpath_sessions` and the hub's, like any off-path source. Through the
/// real router, so the WHEP session is wired to the counter and to the alarm.
///
/// Before, a viewer that named an address could make every datagram from it
/// invisible: no event, no count.
#[tokio::test]
async fn a_viewers_named_address_counts_inside_the_grace_and_alarms_past_it() {
    use bilbycast_relay::distribution::webrtc::session::{
        OTHER_PATH_BUDGET, SessionConfig, SessionEvent, WebrtcSession,
    };

    let cancel = CancellationToken::new();
    let (state, addr, mut events) = serve_distribution(8, &cancel).await;
    let hub = state.hub.clone();
    let stop_publishing = cancel.child_token();
    let pub_cancel = stop_publishing.clone();
    tokio::spawn(async move {
        let publisher = hub.claim("named");
        let mut tick = tokio::time::interval(Duration::from_millis(33));
        let mut k: u64 = 0;
        loop {
            tokio::select! {
                _ = pub_cancel.cancelled() => break,
                _ = tick.tick() => {
                    publisher.publish(EsFrame::video(
                        k * FRAME_90K, decodable_frame(k).into(), k.is_multiple_of(GOP)));
                    k += 1;
                }
            }
        }
    });

    // A viewer on 127.0.0.1 that also names 127.0.0.2 among its candidates.
    let mut client = WebrtcSession::new(&SessionConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_ip: Some("127.0.0.1".parse().unwrap()),
        ice_lite: false,
    })
    .await
    .unwrap();
    let (offer, pending) = client.create_offer(true, true, false).unwrap();
    let first = offer.lines().find(|l| l.starts_with("a=candidate:")).unwrap().to_string();
    let named = first.replace("127.0.0.1", "127.0.0.2");
    let offer = offer.replacen(&first, &format!("{first}\r\n{named}"), 1);
    let (status, _, answer) = http(addr, "POST", "/whep/named", &offer).await;
    assert_eq!(status, 201, "{answer}");
    client.apply_answer(&answer, pending).unwrap();
    let relay_port: u16 = answer
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.strip_prefix("a=candidate:")?.split_whitespace().collect();
            (f.get(4) == Some(&"127.0.0.1")).then(|| f[5].parse().unwrap())
        })
        .expect("the relay's candidate");
    let poll = CancellationToken::new();
    let got_media = tokio::time::timeout(Duration::from_secs(20), async {
        while !matches!(client.poll_event(&poll).await, SessionEvent::MediaData { .. }) {}
    })
    .await;
    assert!(got_media.is_ok(), "the viewer plays");

    let other = tokio::net::UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let stun: &[u8] = &[
        0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, //
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let relay: std::net::SocketAddr = ("127.0.0.1".parse::<std::net::IpAddr>().unwrap(), relay_port).into();
    let offpath = |state: &bilbycast_relay::distribution::DistributionState| {
        state.hub.get("named").map_or(0, |s| s.offpath_sessions())
    };

    for _ in 0..10 {
        other.send_to(stun, relay).await.unwrap();
    }
    assert!(
        eventually(Duration::from_secs(5), || state.hub.other_path_datagrams() == 10).await,
        "counted: {}",
        state.hub.other_path_datagrams()
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(offpath(&state), 0, "no alarm inside the grace");

    for _ in 10..OTHER_PATH_BUDGET + 5 {
        other.send_to(stun, relay).await.unwrap();
    }
    assert!(
        eventually(Duration::from_secs(5), || offpath(&state) == 1).await,
        "the alarm past the grace"
    );
    assert_eq!(state.hub.other_path_datagrams(), OTHER_PATH_BUDGET);
    let mut alarms = Vec::new();
    while let Ok(e) = events.try_recv() {
        let d = e.details.unwrap_or_default();
        if d["error_code"] == "webrtc_offpath_source" {
            alarms.push(d);
        }
    }
    assert_eq!(alarms.len(), 1, "one event: {alarms:?}");
    assert_eq!(alarms[0]["source_ip"], "127.0.0.2");
    assert_eq!(alarms[0]["pinned_ip"], "127.0.0.1");

    // The relay-wide count outlives the stream, which ends here.
    assert_eq!(state.hub.offpath_sessions(), 1);
    stop_publishing.cancel();
    assert!(eventually(Duration::from_secs(5), || state.hub.get("named").is_none()).await);
    assert_eq!(state.hub.offpath_sessions(), 1);

    cancel.cancel();
}

/// A WHEP viewer or WHIP publisher whose offer is answered but never
/// connects — here an offer without `a=candidate` lines from a peer that
/// never sends STUN — is closed at `SETUP_DEADLINE`: its session ends, the
/// viewer's per-IP slot comes back and the ingest record goes.
///
/// Before, both waited for `Connected` for ever: an ICE-Lite agent with no
/// remote candidate stays in Checking (`is` counts "no candidates yet" as
/// still possible), so each such offer pinned a session, a UDP socket, a task
/// and — for a viewer — a per-IP slot until a DELETE that need never come.
#[tokio::test]
async fn an_offer_that_never_connects_is_closed_at_the_setup_deadline() {
    use bilbycast_relay::distribution::webrtc::SETUP_DEADLINE;
    use bilbycast_relay::distribution::webrtc::session::{SessionConfig, WebrtcSession};

    let cancel = CancellationToken::new();
    let (state, addr, _events) = serve_distribution(8, &cancel).await;

    let no_candidates = |sdp: String| -> String {
        sdp.split_inclusive('\n')
            .filter(|l| !l.starts_with("a=candidate"))
            .collect()
    };
    let client = || async {
        WebrtcSession::new(&SessionConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_ip: Some("127.0.0.1".parse().unwrap()),
            ice_lite: false,
        })
        .await
        .unwrap()
    };
    // Kept, undriven, for the whole test: neither says a word.
    let mut viewer = client().await;
    let (offer, _viewer_pending) = viewer.create_offer(true, true, false).unwrap();
    let (status, _, body) = http(addr, "POST", "/whep/quiet", &no_candidates(offer)).await;
    assert_eq!(status, 201, "WHEP: {body}");
    let mut publisher = client().await;
    let (offer, _publisher_pending) = publisher.create_offer(true, true, true).unwrap();
    let (status, _, body) = http(addr, "POST", "/whip/quiet-in", &no_candidates(offer)).await;
    assert_eq!(status, 201, "WHIP: {body}");
    let posted = std::time::Instant::now();
    assert_eq!(
        (held(&state), state.sessions.len(), state.ingests.len()),
        (1, 1, 1)
    );

    let closed = eventually(SETUP_DEADLINE + Duration::from_secs(10), || {
        held(&state) == 0 && state.sessions.is_empty() && state.ingests.is_empty()
    })
    .await;
    assert!(
        closed,
        "after {:?}: {} slots held, {} viewer sessions, {} ingests",
        posted.elapsed(),
        held(&state),
        state.sessions.len(),
        state.ingests.len()
    );
    assert!(
        posted.elapsed() >= SETUP_DEADLINE - Duration::from_secs(1),
        "closed after {:?}, before the deadline: something else ended them",
        posted.elapsed()
    );

    drop((viewer, publisher));
    cancel.cancel();
}

/// An offer str0m refuses, on the public WHEP or WHIP endpoint, is a 400 and
/// raises no event — it is the peer's own fault, as a malformed offer is.
/// The body is one fixed line naming the step that failed: str0m's parse
/// error, several lines naming a heap address of the relay, is logged and
/// never sent to whoever POSTed the offer.
///
/// str0m 0.24.1 panicked on the hostile offer, and the relay raised a
/// rate-limited `webrtc_negotiation_panic` Warning for it; str0m 0.26 refuses
/// it while parsing it (#1113). The Warning stays for a panic a later str0m
/// may grow, and
/// `distribution::tests::a_negotiation_panic_raises_a_warning_naming_the_peer`
/// covers it.
#[tokio::test]
async fn an_offer_str0m_refuses_is_a_400_that_raises_no_event() {
    let cancel = CancellationToken::new();
    let (_state, addr, mut events) = serve_distribution(8, &cancel).await;

    let hostile = offer_with_an_rtx_pt_repairing_two_pts("recvonly");
    for (path, reason) in [
        (
            "/whep/show",
            "WHEP setup failed: failed to accept SDP offer",
        ),
        (
            "/whip/show",
            "WHIP ingest setup failed: failed to accept WHIP offer",
        ),
    ] {
        for offer in [hostile.as_str(), "v=0\r\nnot an offer\r\n"] {
            let (status, _, body) = http(addr, "POST", path, offer).await;
            assert_eq!((status, body.as_str()), (400, reason), "{path}");
        }
    }
    assert!(
        events.try_recv().is_err(),
        "a refused offer raised an event"
    );

    cancel.cancel();
}

/// relay#15: a distribution subsystem that cannot start returns an error that
/// names the directory, so the relay can report it and keep forwarding. The
/// token it was given is the relay's stop, which it leaves alone.
#[tokio::test]
async fn run_distribution_names_an_unusable_origin_root() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("not-a-directory");
    std::fs::write(&file, b"x").unwrap();
    let root = file.join("origin");
    let cfg = DistributionConfig {
        origin_storage_dir: Some(root.display().to_string()),
        ..Default::default()
    };
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let (events, _rx) = event_channel();
    let cancel = CancellationToken::new();
    let err = tokio::time::timeout(
        Duration::from_secs(10),
        bilbycast_relay::distribution::run_distribution(
            cfg,
            control,
            Arc::new(DistributionHub::new()),
            cancel.clone(),
            events,
            Arc::new(bilbycast_relay::stats::RelayStats::new()),
            EndpointKeys::new(None),
        ),
    )
    .await
    .expect("returns promptly")
    .expect_err("an origin root under a file cannot be used");
    let msg = format!("{err:#}");
    assert!(
        msg.starts_with(&format!("distribution origin storage dir {}: ", root.display())),
        "{msg}"
    );
    assert!(!cancel.is_cancelled(), "the relay is not stopping");
}

/// relay#15: a listener that cannot bind ends the subsystem with an error
/// naming it, rather than an `Ok` that says nothing. What the subsystem
/// started stops with it, here the QUIC ingest, whose port is let go; the
/// token it was given is the relay's stop, which it leaves alone, since the
/// ingest reads it to tell its clients whether the relay is stopping (it closes
/// them with code 0, not `CLOSE_SHUTTING_DOWN`).
#[tokio::test]
async fn run_distribution_names_a_listener_it_cannot_bind_and_stops_what_it_started() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let ingest = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let origin = tempfile::tempdir().unwrap();
    let cfg = DistributionConfig {
        origin_storage_dir: Some(origin.path().join("origin").display().to_string()),
        http_addrs: Some(vec![addr.to_string()]),
        ingest_addrs: Some(vec![ingest.to_string()]),
        ..Default::default()
    };
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let (events, _rx) = event_channel();
    let cancel = CancellationToken::new();
    let err = tokio::time::timeout(
        Duration::from_secs(10),
        bilbycast_relay::distribution::run_distribution(
            cfg,
            control,
            Arc::new(DistributionHub::new()),
            cancel.clone(),
            events,
            Arc::new(bilbycast_relay::stats::RelayStats::new()),
            EndpointKeys::new(None),
        ),
    )
    .await
    .expect("returns promptly")
    .expect_err("the HTTP address is taken");
    let msg = format!("{err:#}");
    assert!(msg.starts_with(&format!("failed to bind distribution HTTP on {addr}: ")), "{msg}");
    assert!(!cancel.is_cancelled(), "the relay is not stopping");
    assert!(
        eventually(Duration::from_secs(5), || std::net::UdpSocket::bind(ingest).is_ok()).await,
        "the ingest listener outlived the subsystem"
    );
    drop(taken);
}

/// relay#15: shut down through its token, the subsystem returns `Ok` — only an
/// unexpected stop is an error.
#[tokio::test]
async fn run_distribution_returns_ok_when_cancelled() {
    let origin = tempfile::tempdir().unwrap();
    let cfg = DistributionConfig {
        origin_storage_dir: Some(origin.path().join("origin").display().to_string()),
        http_addrs: Some(vec!["127.0.0.1:0".to_string()]),
        ingest_addrs: Some(vec!["127.0.0.1:0".to_string()]),
        ..Default::default()
    };
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
    let (events, _rx) = event_channel();
    let cancel = CancellationToken::new();
    let run = tokio::spawn(bilbycast_relay::distribution::run_distribution(
        cfg,
        control,
        Arc::new(DistributionHub::new()),
        cancel.clone(),
        events,
        Arc::new(bilbycast_relay::stats::RelayStats::new()),
        EndpointKeys::new(None),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!run.is_finished(), "a healthy subsystem keeps running");
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("returns promptly")
        .unwrap()
        .expect("a requested shutdown is not an error");
}

/// `run_distribution` as the relay runs it, on loopback, pulling `cascade`:
/// its HTTP address, its QUIC ingest address, its hub and its task, once its
/// HTTP listener takes connections.
async fn distribution_on_loopback(
    cancel: &CancellationToken,
    origin: &std::path::Path,
    cascade: Vec<bilbycast_relay::config::CascadeSource>,
) -> (
    std::net::SocketAddr,
    std::net::SocketAddr,
    Arc<DistributionHub>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let (http, ingest, hub, service) = distribution_service(cancel, origin, cascade);
    let run = tokio::spawn(service);
    listening(http).await;
    (http, ingest, hub, run)
}

/// The same, not yet running: its HTTP address, its QUIC ingest address, its
/// hub, and `run_distribution`'s future, for a test to run where it chooses.
fn distribution_service(
    cancel: &CancellationToken,
    origin: &std::path::Path,
    cascade: Vec<bilbycast_relay::config::CascadeSource>,
) -> (
    std::net::SocketAddr,
    std::net::SocketAddr,
    Arc<DistributionHub>,
    impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
) {
    // Free ports, for listeners it binds itself.
    let http = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let ingest = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let cfg = DistributionConfig {
        origin_storage_dir: Some(origin.join("origin").display().to_string()),
        http_addrs: Some(vec![http.to_string()]),
        ingest_addrs: Some(vec![ingest.to_string()]),
        require_viewer_token: false,
        require_ingest_token: false,
        ..Default::default()
    };
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, Some(lo)), cascade);
    let (events, _) = event_channel();
    let hub = Arc::new(DistributionHub::new());
    let service = bilbycast_relay::distribution::run_distribution(
        cfg,
        control,
        hub.clone(),
        cancel.clone(),
        events,
        Arc::new(bilbycast_relay::stats::RelayStats::new()),
        EndpointKeys::new(None),
    );
    (http, ingest, hub, service)
}

/// Wait until the distribution HTTP listener on `http` takes connections.
async fn listening(http: std::net::SocketAddr) {
    let listening = tokio::time::timeout(Duration::from_secs(5), async {
        while tokio::net::TcpStream::connect(http).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(listening.is_ok(), "the distribution HTTP listener did not come up");
}

/// Publish a decodable stream into `hub` as `stream` — a frame every 33 ms, an
/// IDR every `GOP` — until `stop` fires: an ingest the distribution service
/// does not hold, which its stop does not end.
fn feed(
    hub: Arc<DistributionHub>,
    stream: &'static str,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let publisher = hub.claim(stream);
        let mut tick = tokio::time::interval(Duration::from_millis(33));
        for k in 0u64.. {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = tick.tick() => publisher.publish(EsFrame::video(
                    k * FRAME_90K,
                    Bytes::from(decodable_frame(k)),
                    k.is_multiple_of(GOP),
                )),
            }
        }
        let _ = publisher.end();
    })
}

/// The relay's stop cancels the distribution service, which closes what it
/// holds before it returns, within `shutdown::GRACE`: a WHEP viewer's session
/// and a WHIP publisher's end `Closed` (the relay sent each an RTCP BYE and a
/// DTLS close_notify), a QUIC ES ingest's connection is closed with
/// `CLOSE_SHUTTING_DOWN`, and the HTTP listener takes no more connections.
/// It returns once it has closed them. The viewer watches a stream the test
/// feeds into the hub, which the stop leaves open, so that only the stop can
/// be what ends it.
///
/// Up to v0.21.0 the service returned at once and left all of it to the
/// process's exit: the viewer and the publisher found out when ICE gave up on
/// the relay, some 30 s later, and the ingest at its 25 s idle timeout.
#[tokio::test]
async fn a_stopping_distribution_closes_its_sessions_and_its_ingest_in_time() {
    use bilbycast_relay::distribution::webrtc::session::SessionEnd;
    use bilbycast_relay::protocol::{CLOSE_SHUTTING_DOWN, RELAY_SHUTTING_DOWN};
    use std::sync::atomic::AtomicU64;

    let origin = tempfile::tempdir().unwrap();
    let cancel = CancellationToken::new();
    let (http_addr, ingest_addr, hub, run) =
        distribution_on_loopback(&cancel, origin.path(), Vec::new()).await;

    let feeding = CancellationToken::new();
    let feeder = feed(hub.clone(), "live", feeding.clone());
    let mut viewer = watch(http_addr, "live").await;

    let (publisher, _) = whip_publisher(http_addr, "pub").await;
    let pushing = CancellationToken::new();
    let pusher = spawn_pusher(publisher, Arc::new(AtomicU64::new(0)), pushing.clone());
    assert!(eventually(Duration::from_secs(5), || hub.get("pub").is_some()).await);
    pushing.cancel();
    let mut publisher = pusher.await.unwrap();

    let client = make_ingest_client();
    let conn = client
        .connect(ingest_addr, "bilbycast-distribution")
        .unwrap()
        .await
        .unwrap();
    let mut uni = conn.open_uni().await.unwrap();
    uni.write_all(&encode_hello(&IngestHello {
        v: 1,
        stream: "es".into(),
        token: None,
        has_audio: false,
    }))
    .await
    .unwrap();
    uni.write_all(&encode_frame(&EsFrame::video(0, idr_au(), true))).await.unwrap();
    assert!(eventually(Duration::from_secs(5), || hub.get("es").is_some()).await);

    let since = std::time::Instant::now();
    cancel.cancel();
    let grace = bilbycast_relay::shutdown::GRACE + Duration::from_millis(500);
    tokio::time::timeout(grace, run)
        .await
        .expect("the service did not return within its grace")
        .unwrap()
        .expect("a requested stop is not an error");
    assert!(since.elapsed() < grace, "{:?}", since.elapsed());
    // It returns once it has closed them.
    assert!(
        conn.close_reason().is_some(),
        "the service returned before it closed its ingest's connections"
    );
    assert_eq!(hub.get("live").map(|s| s.viewer_count()), Some(0));
    assert!(
        tokio::net::TcpStream::connect(http_addr).await.is_err(),
        "the HTTP listener still takes connections"
    );

    assert!(
        ends_within(&mut viewer, Duration::from_secs(3)).await,
        "the viewer was not told that the relay stops"
    );
    assert_eq!(viewer.end(), Some(SessionEnd::Closed), "the relay closed it");
    assert!(
        ends_within(&mut publisher, Duration::from_secs(3)).await,
        "the publisher was not told that the relay stops"
    );
    assert_eq!(publisher.end(), Some(SessionEnd::Closed), "the relay closed it");
    let why = tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("the ingest's connection was not closed");
    match why {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, quinn::VarInt::from_u32(CLOSE_SHUTTING_DOWN));
            assert_eq!(&close.reason[..], RELAY_SHUTTING_DOWN);
        }
        other => panic!("{other:?}"),
    }

    feeding.cancel();
    feeder.await.unwrap();
}

/// The same on a runtime of the relay's own, which `main` runs the service on
/// and drops as soon as it has returned (`shutdown::run`), and with no QUIC ES
/// ingest connection, as on every relay today: no bilbycast edge opens one.
/// Every viewer is told before the runtime goes; one whose session had not yet
/// sent its close would be dropped with the runtime and wait for ICE to give
/// up on the relay.
///
/// With nothing to close, the ingest listener ends in the poll that sees the
/// stop, which on a multi-threaded runtime can be before the service sees it.
/// That race is too narrow to be lost here reliably (a service that took it
/// for a listener's end passed this test); it is pinned by
/// `distribution::tests::a_stop_closes_the_sessions_whatever_ended_before_it`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_closes_every_session_before_the_relays_runtime_goes() {
    use bilbycast_relay::distribution::webrtc::session::SessionEnd;

    for _ in 0..4 {
        let origin = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        let (http_addr, _, hub, service) = distribution_service(&cancel, origin.path(), Vec::new());
        let relay = std::thread::spawn(move || bilbycast_relay::shutdown::run(service));
        listening(http_addr).await;

        let feeding = CancellationToken::new();
        let feeder = feed(hub.clone(), "live", feeding.clone());
        let mut viewers = Vec::new();
        for _ in 0..3 {
            viewers.push(watch(http_addr, "live").await);
        }

        cancel.cancel();
        tokio::task::spawn_blocking(move || relay.join().unwrap())
            .await
            .unwrap()
            .expect("a requested stop is not an error");
        for viewer in &mut viewers {
            assert!(
                ends_within(viewer, Duration::from_secs(3)).await,
                "a viewer was not told that the relay stops"
            );
            assert_eq!(viewer.end(), Some(SessionEnd::Closed), "the relay closed it");
        }

        feeding.cancel();
        feeder.await.unwrap();
    }
}

/// The ingest's connections are closed with `CLOSE_SHUTTING_DOWN` only when
/// the relay stops. When distribution stops and the relay does not — a
/// listener ended, which ends the ingest with it, and nothing brings
/// distribution back until the relay is restarted — they are closed with code
/// 0 and `distribution stopped`, so that a client that knows the code does not
/// take it for a restart that is not coming.
#[tokio::test]
async fn the_ingest_says_the_relay_stops_only_when_it_does() {
    use bilbycast_relay::distribution::ingest::DISTRIBUTION_STOPPED;
    use bilbycast_relay::protocol::{CLOSE_SHUTTING_DOWN, RELAY_SHUTTING_DOWN};

    for relay_stops in [false, true] {
        // As `run_distribution` hands them over: the relay's stop, and the
        // subsystem's own token under it.
        let relay_stop = CancellationToken::new();
        let cancel = relay_stop.child_token();
        let addr = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let cfg = DistributionConfig {
            ingest_addrs: Some(vec![addr.to_string()]),
            require_ingest_token: false,
            ..Default::default()
        };
        let control =
            DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), Vec::new());
        let (events, _) = event_channel();
        let run = tokio::spawn(ingest::run_ingest(
            cfg,
            control,
            Arc::new(DistributionHub::new()),
            events,
            cancel.clone(),
            relay_stop.clone(),
            EndpointKeys::new(None),
        ));
        let client = make_ingest_client();
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect(addr, "bilbycast-distribution").unwrap(),
        )
        .await
        .expect("the ingest did not answer")
        .unwrap();

        match relay_stops {
            true => relay_stop.cancel(),
            false => cancel.cancel(),
        }
        let why = tokio::time::timeout(Duration::from_secs(3), conn.closed())
            .await
            .expect("the ingest's connection was not closed");
        let (code, reason) = match relay_stops {
            true => (CLOSE_SHUTTING_DOWN, RELAY_SHUTTING_DOWN),
            false => (0, DISTRIBUTION_STOPPED),
        };
        match why {
            quinn::ConnectionError::ApplicationClosed(close) => {
                let code = quinn::VarInt::from_u32(code);
                assert_eq!(close.error_code, code, "relay stops: {relay_stops}");
                assert_eq!(&close.reason[..], reason, "relay stops: {relay_stops}");
            }
            other => panic!("relay stops: {relay_stops}: {other:?}"),
        }
        tokio::time::timeout(bilbycast_relay::shutdown::GRACE + Duration::from_millis(500), run)
            .await
            .expect("the ingest did not return within its grace")
            .unwrap()
            .unwrap();
    }
}

/// A cascade pull closes its upstream session when its relay stops, so the
/// upstream relay drops the session and gives its per-IP viewer slot back at
/// once. Up to v0.21.0 the upstream held both until ICE gave up on the pull,
/// about 30 s.
#[tokio::test]
async fn a_stopping_distribution_closes_its_cascade_pulls_upstream_session() {
    use bilbycast_relay::config::CascadeSource;

    let up_cancel = CancellationToken::new();
    let (up, up_addr, _up_events) = serve_distribution(8, &up_cancel).await;
    let feeding = CancellationToken::new();
    let feeder = feed(up.hub.clone(), "big", feeding.clone());

    let origin = tempfile::tempdir().unwrap();
    let cancel = CancellationToken::new();
    let source = CascadeSource {
        upstream_whep_url: format!("http://{up_addr}/whep/big"),
        local_stream: "regional".to_string(),
        token: None,
    };
    let (_, _, hub, run) = distribution_on_loopback(&cancel, origin.path(), vec![source]).await;
    assert!(
        eventually(Duration::from_secs(10), || {
            up.sessions.len() == 1 && hub.get("regional").is_some_and(|s| s.keyframe().is_some())
        })
        .await,
        "the pull did not connect and republish"
    );
    assert_eq!(held(&up), 1);

    let since = std::time::Instant::now();
    cancel.cancel();
    assert!(
        eventually(Duration::from_secs(3), || up.sessions.is_empty() && held(&up) == 0).await,
        "the upstream still holds the pull's session after {:?}",
        since.elapsed()
    );
    tokio::time::timeout(bilbycast_relay::shutdown::GRACE + Duration::from_millis(500), run)
        .await
        .expect("the service did not return within its grace")
        .unwrap()
        .expect("a requested stop is not an error");

    feeding.cancel();
    feeder.await.unwrap();
    up_cancel.cancel();
}
