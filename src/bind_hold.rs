// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Binds held for their tunnel's tokens while a relay that has just started
//! waits for the manager to send them again.
//!
//! A relay keeps bind tokens in memory only, so one that starts with
//! `require_bind_auth` refuses every QUIC tunnel until the manager has sent its
//! `authorize_tunnel` again, which it does once the relay's link to it is up.
//! Its edges are back sooner: a stopping relay closes their connections, a
//! killed one restarted with its node secret resets them (`server::EndpointKeys`),
//! and its QUIC listener is up before that link has dialled. A refused edge up
//! to v0.117.0 does not read the refusal and stays `connecting` until its
//! connection ends, one at v0.118.0 raises a Critical, and one after it, within
//! 15 s of a stop's close, waits a second and binds again
//! (`docs/ARCHITECTURE.md` § Stopping, § A Relay That Did Not Stop).
//!
//! So for a while after the start ([`BindHolds::open`]) a bind of a tunnel that
//! the relay holds no tokens for at all is held instead: it is answered when
//! the tokens come, as any bind is, or refused as before once its hold has run
//! out ([`Lasts`]). A bind whose token does not match the tokens the relay
//! holds is refused at once, as ever: only the want of any tokens is waited
//! out. No edge release gives up on the answer to its first bind on a
//! connection (each waits for it without a limit, and QUIC keepalives hold the
//! connection), so such a bind is held for as long as the manager may still
//! send the tokens; only a bind of a side the connection has had answered
//! before is waited for with a limit, by an edge from v0.118.0 on. What a hold
//! costs is the relay's: a place, given back when the bind is answered,
//! unbound or bound again, or its connection ends. The places are bounded on
//! the connection, its address and the relay, and a bind that finds none is
//! refused at once, as before, and reported ([`NoRoom`]).

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::Notify;
use tokio::time::Instant;
use uuid::Uuid;

use crate::util::IpCounts;

/// How long a bind of a side that its connection has had answered before is
/// held at most ([`Lasts::Hold`]), and a connection's first bind of a side at
/// least ([`Lasts::Window`]). The manager sends a restarted relay its tokens as
/// soon as the relay's link to it is up: a manager after v0.93.0 sixteen at a
/// time (a few round trips for a few hundred tunnels), an older one one at a
/// time, waiting for each answer. Shorter, by more than a round trip, than the
/// 15 s an edge from v0.118.0 on waits for the answer to a bind it sends again
/// on a connection whose side was removed (`REBIND_ANSWER_TIMEOUT`), so it is
/// answered before that edge gives up on the connection.
pub const HOLD: Duration = Duration::from_secs(12);

/// How long after its start binds are held while the relay has not
/// authenticated with the manager: a dial that fails (30 s) and one more after
/// the link's 5 s backoff, to the next URL. A connection's first bind held
/// meanwhile waits that long for it ([`Lasts::Window`]). A relay that has not
/// authenticated by then holds no more, even once it has.
pub const BEFORE_MANAGER: Duration = Duration::from_secs(60);

/// How long after the relay first authenticated with the manager binds are
/// still held: the time the manager may take to send every tunnel's tokens
/// again, an older manager sending them one at a time included. An edge that
/// is back later finds its tokens there, or is refused as before.
pub const AFTER_MANAGER: Duration = Duration::from_secs(30);

/// How many binds are held at most, across every connection. Each is a task
/// holding the bind's endpoint until its answer: about a kilobyte.
pub const MAX_HELD: usize = 4096;

/// How many binds one connection may have held at once. An edge binds one
/// tunnel on each of its connections.
pub const MAX_HELD_PER_CONNECTION: usize = 16;

/// At most one report in this long of the binds that found no room
/// ([`NoRoom::report`]), however many there are.
pub const NO_ROOM_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// How long binds are held, and how many.
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    /// [`HOLD`].
    pub hold: Duration,
    /// [`BEFORE_MANAGER`].
    pub before_manager: Duration,
    /// [`AFTER_MANAGER`].
    pub after_manager: Duration,
    /// [`MAX_HELD`].
    pub held: usize,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            hold: HOLD,
            before_manager: BEFORE_MANAGER,
            after_manager: AFTER_MANAGER,
            held: MAX_HELD,
        }
    }
}

/// How long a bind is held, if its tokens do not come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lasts {
    /// Until binds are held no more, and [`Bounds::hold`] at least: a
    /// connection's first bind of a side, which every edge release waits for
    /// without a limit. A hold that ran out sooner would refuse an edge up to
    /// v0.117.0, which never reads a refusal, while its tokens were still on
    /// their way: behind a manager link that takes more than [`HOLD`] to come
    /// up, a manager starting at the same time, or an older manager sending
    /// several hundred one at a time.
    Window,
    /// [`Bounds::hold`]: a bind of a side its connection has had answered
    /// before, which an edge from v0.118.0 on gives up on after 15 s.
    Hold,
}

/// Where a bind that would be held comes from.
#[derive(Debug, Clone, Copy)]
pub struct Asker {
    /// The address of its connection.
    pub ip: IpAddr,
    /// How many binds that address may have held at once: as many as it may
    /// have connections (`max_connections_per_ip`), since an edge binds one
    /// tunnel on each.
    pub per_ip: u32,
    /// How many binds its connection has held now.
    pub on_connection: usize,
}

/// Why a bind is answered at once rather than held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotHeld {
    /// Binds are not held now: the relay takes binds without tokens, holds the
    /// tunnel's, has no manager to send them, or has waited for them long
    /// enough.
    NotNow,
    /// Binds are held now, but there is no room for this one, which is refused
    /// at once as it was before the hold.
    NoRoom(NoRoom),
}

/// A bind that would have been held, and the limit that left no room for it.
/// Somebody who fills the room keeps the relay's edges from theirs, and is
/// then seen in nothing else but the refusals, which look like bad tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoRoom {
    /// Whose room was full.
    pub limit: Limit,
    /// How many it holds.
    pub cap: usize,
    /// Whether this one is to be reported, at most once in
    /// [`NO_ROOM_REPORT_INTERVAL`]: if it is, how many found no room since the
    /// last report, not counting this one.
    pub report: Option<u64>,
}

/// Whose room a bind found full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// Its connection's: [`MAX_HELD_PER_CONNECTION`].
    Connection,
    /// Its address's: [`Asker::per_ip`].
    Address,
    /// The relay's: [`Bounds::held`].
    Relay,
}

impl Limit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::Address => "address",
            Self::Relay => "relay",
        }
    }
}

/// When binds are held: from the relay's start until a while after it first
/// authenticated with the manager.
struct Window {
    opened: Instant,
    bounds: Bounds,
    /// When the relay first authenticated with the manager, if that was while
    /// the window was open.
    authenticated: OnceLock<Instant>,
}

impl Window {
    /// When binds are held no more, as things stand.
    fn closes(&self) -> Instant {
        match self.authenticated.get() {
            Some(at) => *at + self.bounds.after_manager,
            None => self.opened + self.bounds.before_manager,
        }
    }

    fn is_open(&self, now: Instant) -> bool {
        now < self.closes()
    }
}

/// The binds held for their tokens, and when binds are held.
#[derive(Default)]
pub struct BindHolds {
    /// Set when the relay is to be sent its tokens by a manager. Never, for a
    /// relay without one: nothing would send them.
    window: OnceLock<Window>,
    /// Wakes the binds held until the window closes when the window moves,
    /// which it does once: when the relay authenticates with the manager.
    moved: Notify,
    /// The tunnels that binds are held for, each with what wakes them.
    waiting: DashMap<Uuid, Arc<Notify>>,
    held: AtomicUsize,
    /// How many each address has held.
    by_ip: IpCounts,
    /// When the next bind that finds no room may be reported, in ms after the
    /// window opened, and how many found none since the last report.
    no_room_next: AtomicU64,
    no_room_since: AtomicU64,
}

impl BindHolds {
    /// The relay has just started and is to be sent its tokens by a manager:
    /// binds are held from now on, until [`Bounds::before_manager`] has passed,
    /// or [`Bounds::after_manager`] after the first [`Self::manager_authenticated`].
    pub fn open(&self, bounds: Bounds) {
        let _ = self.window.set(Window {
            opened: Instant::now(),
            bounds,
            authenticated: OnceLock::new(),
        });
    }

    /// The relay has authenticated with the manager, which sends it every
    /// tunnel's tokens now. Only the first counts, and only while binds are
    /// held: the window never opens again.
    pub fn manager_authenticated(&self) {
        let Some(window) = self.window.get() else { return };
        let now = Instant::now();
        if window.is_open(now) && window.authenticated.set(now).is_ok() {
            self.moved.notify_waiters();
        }
    }

    /// Whether a bind that wants its tunnel's tokens is held now, rather than
    /// refused.
    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.window.get().is_some_and(|window| window.is_open(Instant::now()))
    }

    /// How many binds are held now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }

    /// A place for a bind of `tunnel_id` from `asker` to wait in for the
    /// tunnel's tokens, for as long as `lasts` says, if binds are held now and
    /// there is room for it on its connection, its address and the relay.
    pub fn hold(self: &Arc<Self>, tunnel_id: Uuid, asker: Asker, lasts: Lasts) -> Result<HeldBind, NotHeld> {
        let Some(window) = self.window.get() else {
            return Err(NotHeld::NotNow);
        };
        let now = Instant::now();
        if !window.is_open(now) {
            return Err(NotHeld::NotNow);
        }
        if asker.on_connection >= MAX_HELD_PER_CONNECTION {
            return Err(self.no_room(window, now, Limit::Connection, MAX_HELD_PER_CONNECTION));
        }
        if self.by_ip.add(asker.ip, asker.per_ip).is_err() {
            return Err(self.no_room(window, now, Limit::Address, asker.per_ip as usize));
        }
        let max = window.bounds.held;
        if self
            .held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| (held < max).then_some(held + 1))
            .is_err()
        {
            self.by_ip.remove(asker.ip);
            return Err(self.no_room(window, now, Limit::Relay, max));
        }
        let wakes = self.waiting.entry(tunnel_id).or_default().clone();
        Ok(HeldBind {
            holds: self.clone(),
            tunnel_id,
            place: Arc::new(Place {
                holds: self.clone(),
                ip: asker.ip,
                given_back: AtomicBool::new(false),
            }),
            wakes: Some(wakes),
            hold_until: now + window.bounds.hold,
            lasts,
        })
    }

    /// A bind found no room in `limit`'s `cap`: whether it is the one to
    /// report.
    fn no_room(&self, window: &Window, now: Instant, limit: Limit, cap: usize) -> NotHeld {
        let now_ms = now.saturating_duration_since(window.opened).as_millis() as u64;
        let next = self.no_room_next.load(Ordering::Relaxed);
        let due = now_ms + NO_ROOM_REPORT_INTERVAL.as_millis() as u64;
        let report = if now_ms >= next
            && self
                .no_room_next
                .compare_exchange(next, due, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            Some(self.no_room_since.swap(0, Ordering::Relaxed))
        } else {
            self.no_room_since.fetch_add(1, Ordering::Relaxed);
            None
        };
        NotHeld::NoRoom(NoRoom { limit, cap, report })
    }

    /// `tunnel_id` has its tokens: wake the binds held for them.
    pub fn authorized(&self, tunnel_id: &Uuid) {
        if let Some(wakes) = self.waiting.get(tunnel_id) {
            wakes.notify_waiters();
        }
    }
}

/// A held bind's place in the room [`BindHolds::hold`] found it: given back
/// once, at the first of [`HeldPlace::give_back`] and the bind's drop.
struct Place {
    holds: Arc<BindHolds>,
    ip: IpAddr,
    given_back: AtomicBool,
}

impl Place {
    fn give_back(&self) {
        if !self.given_back.swap(true, Ordering::AcqRel) {
            self.holds.held.fetch_sub(1, Ordering::AcqRel);
            self.holds.by_ip.remove(self.ip);
        }
    }
}

/// The place of a held bind ([`HeldBind::place`]), for whoever lets the bind
/// go before it is dropped. A bind's task that is aborted drops it only when
/// the runtime next gets to the task, and a bind that takes a held one's place
/// asks for room at once, so the place has to be free by then.
#[derive(Clone)]
pub struct HeldPlace(Arc<Place>);

impl HeldPlace {
    /// Give the place back now: once, however often this is called, and
    /// whenever the bind is dropped.
    pub fn give_back(&self) {
        self.0.give_back();
    }
}

/// A bind held for its tunnel's tokens. Its place is given back when it is
/// dropped, or before, through [`HeldPlace`].
pub struct HeldBind {
    holds: Arc<BindHolds>,
    tunnel_id: Uuid,
    place: Arc<Place>,
    /// `None` only while it is dropped.
    wakes: Option<Arc<Notify>>,
    /// [`Bounds::hold`] after it was asked for.
    hold_until: Instant,
    lasts: Lasts,
}

impl HeldBind {
    /// The tunnel it is held for.
    pub fn tunnel_id(&self) -> Uuid {
        self.tunnel_id
    }

    /// Its place, to give back before the bind is dropped.
    pub fn place(&self) -> HeldPlace {
        HeldPlace(self.place.clone())
    }

    /// When its hold runs out, as things stand ([`Lasts`]).
    fn until(&self) -> Instant {
        match self.lasts {
            Lasts::Hold => self.hold_until,
            Lasts::Window => self
                .holds
                .window
                .get()
                .map_or(self.hold_until, |window| self.hold_until.max(window.closes())),
        }
    }

    /// Wait until `has_tokens` says the tunnel has its tokens, or the hold has
    /// run out. The tokens are registered before the binds held for them are
    /// woken ([`BindHolds::authorized`]), and the window is moved before they
    /// are woken for that, while the wait is registered before it asks either,
    /// so neither the tokens nor a window that moves meanwhile is missed.
    pub async fn wait(&self, has_tokens: impl Fn() -> bool) {
        let Some(wakes) = &self.wakes else { return };
        loop {
            let woken = wakes.notified();
            let moved = self.holds.moved.notified();
            tokio::pin!(woken, moved);
            woken.as_mut().enable();
            moved.as_mut().enable();
            if has_tokens() {
                return;
            }
            tokio::select! {
                _ = woken => {}
                _ = moved => {}
                _ = tokio::time::sleep_until(self.until()) => return,
            }
        }
    }
}

impl Drop for HeldBind {
    fn drop(&mut self) {
        self.place.give_back();
        // The tunnel is forgotten with the last bind held for it. Whoever
        // drops last sees only the map's own reference left; one that comes
        // meanwhile finds the entry, or makes it anew, under the same lock.
        drop(self.wakes.take());
        self.holds
            .waiting
            .remove_if(&self.tunnel_id, |_, wakes| Arc::strong_count(wakes) == 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 10));
    const THERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));

    fn bounds() -> Bounds {
        Bounds {
            hold: Duration::from_secs(12),
            before_manager: Duration::from_secs(60),
            after_manager: Duration::from_secs(30),
            held: 2,
        }
    }

    fn opened() -> Arc<BindHolds> {
        let holds = Arc::new(BindHolds::default());
        holds.open(bounds());
        holds
    }

    /// A connection at `ip` holding nothing yet, whose address may hold 64.
    fn from(ip: IpAddr) -> Asker {
        Asker { ip, per_ip: 64, on_connection: 0 }
    }

    fn place(holds: &Arc<BindHolds>, lasts: Lasts) -> HeldBind {
        holds.hold(Uuid::new_v4(), from(HERE), lasts).expect("held")
    }

    /// How long `held` waits for tokens that do not come.
    async fn waits(held: HeldBind) -> tokio::task::JoinHandle<Duration> {
        let began = Instant::now();
        let wait = tokio::spawn(async move {
            held.wait(|| false).await;
            began.elapsed()
        });
        // The wait is under way.
        tokio::task::yield_now().await;
        wait
    }

    fn no_room(not_held: Result<HeldBind, NotHeld>) -> NoRoom {
        match not_held {
            Err(NotHeld::NoRoom(no_room)) => no_room,
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("held"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_held_on_a_relay_that_no_manager_sends_tokens_to() {
        let holds = Arc::new(BindHolds::default());
        assert!(!holds.is_open());
        for lasts in [Lasts::Window, Lasts::Hold] {
            assert!(matches!(holds.hold(Uuid::new_v4(), from(HERE), lasts), Err(NotHeld::NotNow)));
        }
        holds.manager_authenticated();
        assert!(matches!(holds.hold(Uuid::new_v4(), from(HERE), Lasts::Window), Err(NotHeld::NotNow)));
    }

    #[tokio::test(start_paused = true)]
    async fn binds_are_held_until_a_while_after_the_manager() {
        let holds = opened();
        assert!(holds.is_open());
        tokio::time::advance(Duration::from_secs(50)).await;
        assert!(holds.is_open(), "the manager has not been heard yet");
        holds.manager_authenticated();
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(holds.is_open(), "past the start's bound, inside the manager's");
        // A later authentication moves nothing.
        holds.manager_authenticated();
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!holds.is_open());
        assert!(matches!(holds.hold(Uuid::new_v4(), from(HERE), Lasts::Window), Err(NotHeld::NotNow)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_that_never_authenticates_holds_until_the_start_bound() {
        let holds = opened();
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(holds.is_open());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!holds.is_open());
        // Nor once it has: the window never opens again.
        holds.manager_authenticated();
        assert!(!holds.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn a_hold_ends_when_the_tokens_come_or_at_its_bound() {
        let holds = opened();
        let tunnel = Uuid::new_v4();
        let has = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let held = holds.hold(tunnel, from(HERE), Lasts::Window).expect("held");
        let began = Instant::now();
        let wait = {
            let has = has.clone();
            tokio::spawn(async move {
                held.wait(|| has.load(Ordering::SeqCst)).await;
                began.elapsed()
            })
        };
        tokio::time::advance(Duration::from_secs(3)).await;
        has.store(true, Ordering::SeqCst);
        holds.authorized(&tunnel);
        assert_eq!(wait.await.unwrap(), Duration::from_secs(3), "woken by the tokens");

        // Another tunnel's tokens wake nobody else; this one's hold runs out.
        let wait = waits(place(&holds, Lasts::Hold)).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        holds.authorized(&tunnel);
        assert_eq!(wait.await.unwrap(), bounds().hold);
        assert_eq!(holds.held(), 0);
        assert!(holds.waiting.is_empty(), "{:?}", holds.waiting.len());
    }

    /// A connection's first bind of a side waits for as long as binds are held,
    /// which the manager's authentication moves, and [`Bounds::hold`] at least;
    /// a bind of a side answered before waits [`Bounds::hold`].
    #[tokio::test(start_paused = true)]
    async fn a_first_bind_is_held_for_as_long_as_binds_are_held() {
        let hold = bounds().hold;

        // Not yet authenticated: until the start's bound.
        let holds = opened();
        tokio::time::advance(Duration::from_secs(1)).await;
        let first = waits(place(&holds, Lasts::Window)).await;
        let again = waits(place(&holds, Lasts::Hold)).await;
        assert_eq!(again.await.unwrap(), hold);
        assert_eq!(first.await.unwrap(), bounds().before_manager - Duration::from_secs(1));

        // Authenticated meanwhile, early: the window closes sooner, and the
        // bind is let go then.
        let holds = opened();
        tokio::time::advance(Duration::from_secs(1)).await;
        let first = waits(place(&holds, Lasts::Window)).await;
        tokio::time::advance(Duration::from_secs(4)).await;
        holds.manager_authenticated();
        assert_eq!(first.await.unwrap(), Duration::from_secs(4) + bounds().after_manager);

        // Late: it closes later.
        let holds = opened();
        let first = waits(place(&holds, Lasts::Window)).await;
        tokio::time::advance(Duration::from_secs(50)).await;
        holds.manager_authenticated();
        assert_eq!(first.await.unwrap(), Duration::from_secs(50) + bounds().after_manager);

        // Asked for just before the window closes: its hold at least.
        let holds = opened();
        tokio::time::advance(bounds().before_manager - Duration::from_secs(1)).await;
        let first = waits(place(&holds, Lasts::Window)).await;
        assert_eq!(first.await.unwrap(), hold);
        assert_eq!(holds.held(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn tokens_that_come_before_the_wait_are_not_missed() {
        let holds = opened();
        let held = place(&holds, Lasts::Window);
        let began = Instant::now();
        held.wait(|| true).await;
        assert_eq!(began.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn only_so_many_are_held_and_each_gives_its_place_back() {
        let holds = opened();
        let tunnel = Uuid::new_v4();
        let one = holds.hold(tunnel, from(HERE), Lasts::Window).expect("one");
        let two = holds.hold(tunnel, from(THERE), Lasts::Hold).expect("two");
        let full = no_room(holds.hold(Uuid::new_v4(), from(THERE), Lasts::Window));
        assert_eq!((full.limit, full.cap), (Limit::Relay, 2));
        assert_eq!(holds.by_ip.held(THERE), Some(1), "the address's place is given back");
        assert_eq!(holds.held(), 2);
        drop(one);
        assert_eq!(holds.waiting.len(), 1, "one is still held for the tunnel");
        assert_eq!(holds.by_ip.held(HERE), None);
        let three = place(&holds, Lasts::Window);
        drop(two);
        drop(three);
        assert_eq!(holds.held(), 0);
        assert!(holds.waiting.is_empty());
        assert_eq!((holds.by_ip.held(HERE), holds.by_ip.held(THERE)), (None, None));
    }

    /// A connection may have held [`MAX_HELD_PER_CONNECTION`], and an address
    /// as many as it may have connections, whatever room the relay has.
    #[tokio::test(start_paused = true)]
    async fn a_connection_and_an_address_hold_only_their_share() {
        let holds = Arc::new(BindHolds::default());
        holds.open(Bounds { held: 100, ..bounds() });
        let on_connection = MAX_HELD_PER_CONNECTION;
        let full = no_room(holds.hold(Uuid::new_v4(), Asker { on_connection, ..from(HERE) }, Lasts::Window));
        assert_eq!((full.limit, full.cap), (Limit::Connection, MAX_HELD_PER_CONNECTION));

        let asker = Asker { per_ip: 3, ..from(HERE) };
        let held: Vec<_> = (0..3)
            .map(|_| holds.hold(Uuid::new_v4(), asker, Lasts::Window).expect("held"))
            .collect();
        let full = no_room(holds.hold(Uuid::new_v4(), asker, Lasts::Window));
        assert_eq!((full.limit, full.cap), (Limit::Address, 3));
        let elsewhere = holds.hold(Uuid::new_v4(), Asker { per_ip: 3, ..from(THERE) }, Lasts::Window);
        assert!(elsewhere.is_ok(), "another address has its own");
        drop(held);
        assert!(holds.hold(Uuid::new_v4(), asker, Lasts::Window).is_ok(), "room again");
    }

    /// The binds that find no room are reported once in
    /// [`NO_ROOM_REPORT_INTERVAL`], each report counting those since the last.
    #[tokio::test(start_paused = true)]
    async fn binds_that_find_no_room_are_reported_once_in_a_while() {
        let holds = opened();
        let full = Asker { on_connection: MAX_HELD_PER_CONNECTION, ..from(HERE) };
        let report = || no_room(holds.hold(Uuid::new_v4(), full, Lasts::Window)).report;
        assert_eq!(report(), Some(0), "the first");
        assert_eq!(report(), None);
        tokio::time::advance(NO_ROOM_REPORT_INTERVAL - Duration::from_millis(1)).await;
        assert_eq!(report(), None);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(report(), Some(2), "and the two since");
        assert_eq!(report(), None);
        tokio::time::advance(NO_ROOM_REPORT_INTERVAL).await;
        assert_eq!(report(), Some(1));
    }
}
