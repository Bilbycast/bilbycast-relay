// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Binds held for their tunnel's tokens while a relay that has just started
//! waits for the manager to send them again.
//!
//! A relay keeps bind tokens in memory only, so one that starts with
//! `require_bind_auth` refuses every QUIC tunnel until the manager has sent its
//! `authorize_tunnel` again, which it does once the relay's link to it is up.
//! Its edges are back sooner: a stopping relay closes their connections, and
//! its QUIC listener is up before that link has dialled. A refused edge up to
//! v0.117.0 does not read the refusal and stays `connecting` until its
//! connection ends, one at v0.118.0 raises a Critical, and one after it waits a
//! second and binds again (`docs/ARCHITECTURE.md` § Stopping).
//!
//! So for a while after the start ([`BindHolds::open`]) a bind of a tunnel that
//! the relay holds no tokens for at all is held instead: it is answered when
//! the tokens come, as any bind is, or refused as before once [`Bounds::hold`]
//! has passed. A bind whose token does not match the tokens the relay holds is
//! refused at once, as ever: only the want of any tokens is waited out. No
//! edge release gives up on the answer to its first bind on a connection (each
//! waits for it without a limit, and QUIC keepalives hold the connection), so
//! what the hold costs is the relay's: a place in [`Bounds::held`], given back
//! when the bind is answered, unbound or bound again, or its connection ends.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::Notify;
use tokio::time::Instant;
use uuid::Uuid;

/// How long a bind is held at most. The manager sends a restarted relay its
/// tokens as soon as the relay's link to it is up: a manager after v0.93.0
/// sixteen at a time (a few round trips for a few hundred tunnels), an older
/// one one at a time, waiting for each answer. Shorter, by more than a round
/// trip, than the 15 s an edge from v0.118.0 on waits for the answer to a bind
/// it sends again on a connection whose side was removed
/// (`REBIND_ANSWER_TIMEOUT`), so it is answered before that edge gives up on
/// the connection.
pub const HOLD: Duration = Duration::from_secs(12);

/// How long after its start binds are held while the relay has not
/// authenticated with the manager: a dial that fails (30 s) and one more after
/// the link's 5 s backoff, to the next URL. A relay that has not authenticated
/// by then holds no more, even once it has.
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
    fn is_open(&self, now: Instant) -> bool {
        match self.authenticated.get() {
            Some(at) => now < *at + self.bounds.after_manager,
            None => now < self.opened + self.bounds.before_manager,
        }
    }
}

/// The binds held for their tokens, and when binds are held.
#[derive(Default)]
pub struct BindHolds {
    /// Set when the relay is to be sent its tokens by a manager. Never, for a
    /// relay without one: nothing would send them.
    window: OnceLock<Window>,
    /// The tunnels that binds are held for, each with what wakes them.
    waiting: DashMap<Uuid, Arc<Notify>>,
    held: AtomicUsize,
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
        if window.is_open(now) {
            let _ = window.authenticated.set(now);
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

    /// A place for a bind of `tunnel_id` to wait in for the tunnel's tokens,
    /// if binds are held now and [`Bounds::held`] are not held already.
    pub fn hold(self: &Arc<Self>, tunnel_id: Uuid) -> Option<HeldBind> {
        let window = self.window.get()?;
        let now = Instant::now();
        if !window.is_open(now) {
            return None;
        }
        let max = window.bounds.held;
        if self
            .held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| (held < max).then_some(held + 1))
            .is_err()
        {
            tracing::debug!("Not holding a bind of tunnel {tunnel_id}: {max} are held already");
            return None;
        }
        let wakes = self.waiting.entry(tunnel_id).or_default().clone();
        Some(HeldBind {
            holds: self.clone(),
            tunnel_id,
            wakes: Some(wakes),
            until: now + window.bounds.hold,
        })
    }

    /// `tunnel_id` has its tokens: wake the binds held for them.
    pub fn authorized(&self, tunnel_id: &Uuid) {
        if let Some(wakes) = self.waiting.get(tunnel_id) {
            wakes.notify_waiters();
        }
    }
}

/// A bind held for its tunnel's tokens. Its place is given back when it is
/// dropped.
pub struct HeldBind {
    holds: Arc<BindHolds>,
    tunnel_id: Uuid,
    /// `None` only while it is dropped.
    wakes: Option<Arc<Notify>>,
    until: Instant,
}

impl HeldBind {
    /// The tunnel it is held for.
    pub fn tunnel_id(&self) -> Uuid {
        self.tunnel_id
    }

    /// Wait until `has_tokens` says the tunnel has its tokens, or the hold has
    /// run out. The tokens are registered before the binds held for them are
    /// woken ([`BindHolds::authorized`]), and the wait is registered before it
    /// asks, so tokens that come meanwhile are not missed.
    pub async fn wait(&self, has_tokens: impl Fn() -> bool) {
        let Some(wakes) = &self.wakes else { return };
        loop {
            let woken = wakes.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if has_tokens() {
                return;
            }
            tokio::select! {
                _ = woken => {}
                _ = tokio::time::sleep_until(self.until) => return,
            }
        }
    }
}

impl Drop for HeldBind {
    fn drop(&mut self) {
        self.holds.held.fetch_sub(1, Ordering::AcqRel);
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

    #[tokio::test(start_paused = true)]
    async fn nothing_is_held_on_a_relay_that_no_manager_sends_tokens_to() {
        let holds = Arc::new(BindHolds::default());
        assert!(!holds.is_open());
        assert!(holds.hold(Uuid::new_v4()).is_none());
        holds.manager_authenticated();
        assert!(holds.hold(Uuid::new_v4()).is_none());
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
        assert!(holds.hold(Uuid::new_v4()).is_none());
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

        let held = holds.hold(tunnel).expect("held");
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
        let held = holds.hold(Uuid::new_v4()).expect("held");
        let began = Instant::now();
        let wait = tokio::spawn(async move {
            held.wait(|| false).await;
            began.elapsed()
        });
        tokio::time::advance(Duration::from_secs(1)).await;
        holds.authorized(&tunnel);
        assert_eq!(wait.await.unwrap(), bounds().hold);
        assert_eq!(holds.held(), 0);
        assert!(holds.waiting.is_empty(), "{:?}", holds.waiting.len());
    }

    #[tokio::test(start_paused = true)]
    async fn tokens_that_come_before_the_wait_are_not_missed() {
        let holds = opened();
        let held = holds.hold(Uuid::new_v4()).expect("held");
        let began = Instant::now();
        held.wait(|| true).await;
        assert_eq!(began.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn only_so_many_are_held_and_each_gives_its_place_back() {
        let holds = opened();
        let tunnel = Uuid::new_v4();
        let one = holds.hold(tunnel).expect("one");
        let two = holds.hold(tunnel).expect("two");
        assert!(holds.hold(Uuid::new_v4()).is_none(), "past the bound");
        assert_eq!(holds.held(), 2);
        drop(one);
        assert_eq!(holds.waiting.len(), 1, "one is still held for the tunnel");
        let three = holds.hold(Uuid::new_v4()).expect("a place again");
        drop(two);
        drop(three);
        assert_eq!(holds.held(), 0);
        assert!(holds.waiting.is_empty());
    }
}
