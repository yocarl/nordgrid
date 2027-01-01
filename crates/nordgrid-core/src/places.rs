use crate::db::Database;
use crate::models::MessageRecord;
use chrono::Utc;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// Receipt status of a send that waits for a place: nothing of the document has been sent.
pub const WAITING_FOR_PLACE: &str = "WAITING_FOR_PLACE";

/// How long after its start a send still waits for a place while an API caller waits for the answer. Then the caller
/// gets the same answer as for any refused connection, and a retry job goes on.
const CALLER_WAIT: Duration = Duration::from_secs(5);
/// How long a retry job waits for its first place before it lets the other jobs of the gateway go first.
const JOB_WAIT: Duration = Duration::from_secs(2);
/// Part of the error of a send that did not get a place in time: nothing of the document has been sent.
pub const NO_FREE_PLACE: &str = "had no free place";
/// How long after our last session a refusal can still mean that the partner has not freed its place yet.
/// After that the partner counts as down.
const FREES_WITHIN: Duration = Duration::from_secs(3);
const FIRST_REST: Duration = Duration::from_millis(100);
const MAX_REST: Duration = Duration::from_secs(1);
/// At most this many documents go through before one more place is tried.
const MAX_CALM: usize = 32;

/// The partner refused the connection before it got anything of the document: it closed it without a word before the
/// login was done, or it said that it is full. A login that it rejects is something else and is never tried again here.
/// Whether that means "full" or "down" is decided by [`PartnerPlaces`].
#[derive(Debug)]
pub struct Refused(pub String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// Whether the other side closed the connection, or did not take it at all.
pub fn closed_by_partner(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(e.kind(), ConnectionRefused | ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof)
}

/// How many connections each partner takes at once, learned from its refusals. There is no limit until a partner
/// refuses a connection while it works on others of ours. Partners are only remembered while there is something to
/// send to them, and [`FREES_WITHIN`] after that.
#[derive(Clone, Default)]
pub struct PartnerPlaces(Arc<Inner>);

#[derive(Default)]
struct Inner {
    partners: Mutex<HashMap<String, Partner>>,
    next_ticket: AtomicU64,
    stopping: AtomicBool,
}

struct Partner {
    /// Sends that wait or are connected
    sends: usize,
    /// Tickets of the sends that wait. The oldest send goes first, and retry jobs go before new documents.
    line: BTreeSet<u64>,
    open: usize,
    logged_in: usize,
    last_session_ended: Option<Instant>,
    limit: Option<usize>,
    /// Sessions since the last refusal, and how many it takes to try one more place
    sessions: usize,
    calm: usize,
    /// Set by the first refusal, and by each one that lowered the limit after it
    first_refusal: Option<Instant>,
    last_cut: Option<Instant>,
    /// Nobody connects for a moment after a refusal, longer each time until somebody gets in
    rest: Duration,
    rest_until: Option<Instant>,
    changed: Arc<Notify>,
}

impl Partner {
    fn left_by(&mut self, v: &mut Visit) {
        if v.open.take().is_some() {
            self.open -= 1;
        }
        if std::mem::take(&mut v.logged_in) {
            self.logged_in -= 1;
            self.last_session_ended = Some(Instant::now());
            self.sessions += 1;
            if !self.line.is_empty() && self.sessions % self.calm == 0 {
                self.limit = self.limit.map(|l| l + 1);
            }
        }
        self.changed.notify_waiters();
    }

    fn new() -> Self {
        Self {
            sends: 0,
            line: BTreeSet::new(),
            open: 0,
            logged_in: 0,
            last_session_ended: None,
            limit: None,
            sessions: 0,
            calm: 1,
            first_refusal: None,
            last_cut: None,
            rest: FIRST_REST,
            rest_until: None,
            changed: Arc::default(),
        }
    }

    /// Whether the partner lets us in at the moment, so that a refusal means "full".
    fn lets_us_in(&self) -> bool {
        self.logged_in > 0 || self.last_session_ended.is_some_and(|t| t.elapsed() < FREES_WITHIN)
    }

    fn in_use(&self) -> bool {
        self.sends > 0 || self.lets_us_in()
    }

    fn forget_limit(&mut self) {
        self.limit = None;
        self.sessions = 0;
        self.calm = 1;
        self.first_refusal = None;
        self.last_cut = None;
        self.rest = FIRST_REST;
        self.rest_until = None;
        self.changed.notify_waiters();
    }
}

enum Turn {
    Now,
    Later,
    /// Refused, and the partner does not let anybody else of ours in either
    Down,
}

/// One document on its way to a partner.
pub struct Visit {
    places: PartnerPlaces,
    partner: String,
    ticket: u64,
    started: Instant,
    is_job: bool,
    waited: bool,
    /// When it took its place, while it has one
    open: Option<Instant>,
    logged_in: bool,
    refused: Option<Refused>,
}

impl PartnerPlaces {
    /// A document that an API caller waits for. `partner` names those who share places, and who are the evidence for
    /// each other that the partner lets us in.
    pub fn visit(&self, partner: &str) -> Visit {
        self.new_visit(partner, false)
    }

    /// A place for a retry job, or an error if none gets free within a moment.
    pub async fn place_for_job(&self, partner: &str) -> anyhow::Result<Visit> {
        let mut visit = self.new_visit(partner, true);
        if !matches!(visit.turn(), Turn::Now) {
            visit.wait().await?;
        }
        Ok(visit)
    }

    fn new_visit(&self, partner: &str, is_job: bool) -> Visit {
        let partner = partner.to_ascii_lowercase();
        let mut partners = self.lock();
        if !partners.contains_key(&partner) {
            partners.retain(|_, p| p.in_use());
        }
        partners.entry(partner.clone()).or_insert_with(Partner::new).sends += 1;
        drop(partners);
        Visit {
            places: self.clone(),
            partner,
            ticket: self.0.next_ticket.fetch_add(1, Ordering::Relaxed) | if is_job { 0 } else { 1 << 63 },
            started: Instant::now(),
            is_job,
            waited: false,
            open: None,
            logged_in: false,
            refused: None,
        }
    }

    /// The gateway is shutting down: nobody waits any longer.
    pub fn stop(&self) {
        self.0.stopping.store(true, Ordering::SeqCst);
        for p in self.lock().values() {
            p.changed.notify_waiters();
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Partner>> {
        self.0.partners.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Visit {
    /// Takes a place, and waits for it if the partner is full. An error says why there is none. While it waits, the
    /// row says that nothing has been sent, so that the send can be retried after a crash. Retry jobs do not need that.
    pub async fn enter(&mut self, db: &Database, record: &mut MessageRecord) -> anyhow::Result<()> {
        if self.open.is_some() || matches!(self.turn(), Turn::Now) {
            return Ok(());
        }
        if self.is_job {
            return self.wait().await;
        }
        let before = record.receipt_status.replace(WAITING_FOR_PLACE.into());
        record.updated_at = Utc::now();
        db.upsert_message(record)?;
        self.wait().await?;
        record.receipt_status = before;
        record.updated_at = Utc::now();
        db.upsert_message(record)
    }

    /// How long the partner may take where `limit` is allowed. The time a caller has waited for a place counts, so
    /// that nobody waits longer for an answer than without places.
    pub fn time_left(&self, limit: Duration) -> Duration {
        if self.waited && !self.is_job { limit.saturating_sub(self.started.elapsed()) } else { limit }
    }

    async fn wait(&mut self) -> anyhow::Result<()> {
        self.waited = true;
        let changed = self.with_partner(|p, v| {
            p.line.insert(v.ticket);
            p.changed.clone()
        });
        let res = self.wait_in_line(&changed).await;
        self.with_partner(|p, v| p.line.remove(&v.ticket));
        changed.notify_waiters();
        res
    }

    async fn wait_in_line(&mut self, changed: &Notify) -> anyhow::Result<()> {
        let max_wait = if self.is_job && self.refused.is_none() { JOB_WAIT } else { CALLER_WAIT };
        let give_up_at = self.started + max_wait;
        loop {
            let mut change = std::pin::pin!(changed.notified());
            change.as_mut().enable();
            match self.turn() {
                Turn::Now => return Ok(()),
                Turn::Down => return Err(self.refused.take().expect("only after a refusal").into()),
                Turn::Later => {}
            }
            if self.places.0.stopping.load(Ordering::SeqCst) {
                anyhow::bail!("{} {NO_FREE_PLACE} before the gateway shut down", self.partner);
            }
            if Instant::now() >= give_up_at {
                // A job that connected in vain counts as an attempt, so that nobody is asked again without end
                if let (true, Some(why)) = (self.is_job, self.refused.take()) {
                    return Err(why.into());
                }
                anyhow::bail!("{} {NO_FREE_PLACE} within {}s", self.partner, max_wait.as_secs());
            }
            // After a refusal, or without an open connection, only time brings the next turn
            let look_again = self.with_partner(|p, _| {
                let now = Instant::now();
                p.rest_until.filter(|t| *t > now).or((p.open == 0).then(|| now + FIRST_REST / 2))
            });
            let until = look_again.map_or(give_up_at, |t| t.min(give_up_at));
            let _ = tokio::time::timeout_at(until, change).await;
        }
    }

    fn turn(&mut self) -> Turn {
        let stopping = self.places.0.stopping.load(Ordering::SeqCst);
        self.with_partner(|p, v| {
            if p.limit.is_some() && p.open == 0 && !p.lets_us_in() {
                p.forget_limit();
            }
            let free = match p.limit {
                None if v.refused.is_some() => return Turn::Down,
                None => true,
                Some(limit) => {
                    !stopping
                        && p.lets_us_in()
                        && p.open < limit
                        && p.rest_until.is_none_or(|t| Instant::now() >= t)
                        && p.line.first().is_none_or(|first| *first >= v.ticket)
                }
            };
            if !free {
                return Turn::Later;
            }
            p.open += 1;
            v.open = Some(Instant::now());
            v.refused = None;
            Turn::Now
        })
    }

    /// The partner accepted our login.
    pub fn logged_in(&mut self) {
        self.with_partner(|p, v| {
            v.logged_in = true;
            p.logged_in += 1;
            p.rest = FIRST_REST;
            p.changed.notify_waiters();
        });
    }

    /// The partner refused the connection: from now on fewer at once.
    pub fn refused(&mut self, why: Refused) {
        let (connected_at, now) = (self.open, Instant::now());
        self.leave();
        self.with_partner(|p, v| {
            v.refused = Some(why);
            let open = p.open.max(1);
            if connected_at <= p.first_refusal && p.first_refusal.is_some() {
                // One of those that all connected before we knew of a limit: the partner takes as many as are left
                p.limit = p.limit.map(|l| l.min(open));
                return;
            }
            if connected_at <= p.last_cut && p.last_cut.is_some() {
                return; // Several refused at once count as one
            }
            p.limit = Some(p.limit.map_or(open, |l| open.max(l - 1)));
            if p.sessions > 0 {
                p.calm = (p.calm * 2).min(MAX_CALM);
                p.sessions = 0;
            }
            p.first_refusal.get_or_insert(now);
            p.last_cut = Some(now);
            p.rest_until = Some(now + p.rest);
            p.rest = (p.rest * 2).min(MAX_REST);
        });
    }

    fn leave(&mut self) {
        self.with_partner(Partner::left_by);
    }

    fn with_partner<T>(&mut self, f: impl FnOnce(&mut Partner, &mut Self) -> T) -> T {
        let places = self.places.clone();
        let mut partners = places.lock();
        let p = partners.get_mut(&self.partner).expect("kept while it has sends");
        f(p, self)
    }
}

impl Drop for Visit {
    fn drop(&mut self) {
        self.with_partner(|p, v| {
            // In one go, so that the next in line does not wake up behind a send that is gone.
            p.line.remove(&v.ticket);
            p.sends -= 1;
            p.left_by(v);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// A partner with room for `places` connections. A place is free again `lag` after we have left.
    #[derive(Clone)]
    struct Partner {
        places: usize,
        lag: Duration,
        open: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        refusals: Arc<AtomicUsize>,
    }

    impl Partner {
        fn new(places: usize, lag_ms: u64) -> Self {
            Self { places, lag: Duration::from_millis(lag_ms), open: Arc::default(), peak: Arc::default(), refusals: Arc::default() }
        }

        /// As in the gateway: a caller's send, and retry jobs from the moment it had to wait too long.
        async fn send(self, places: PartnerPlaces) -> anyhow::Result<()> {
            let mut res = self.clone().attempt(places.visit("Partner:22")).await;
            while res.as_ref().is_err_and(|e| e.to_string().contains(NO_FREE_PLACE)) {
                if let Ok(visit) = places.place_for_job("partner:22").await {
                    res = self.clone().attempt(visit).await;
                }
            }
            res
        }

        async fn attempt(self, mut visit: Visit) -> anyhow::Result<()> {
            loop {
                if visit.open.is_none() && !matches!(visit.turn(), Turn::Now) {
                    visit.wait().await?;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
                if self.open.fetch_add(1, Ordering::SeqCst) >= self.places {
                    self.open.fetch_sub(1, Ordering::SeqCst);
                    self.refusals.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    visit.refused(Refused("closed".into()));
                    continue;
                }
                self.peak.fetch_max(self.open.load(Ordering::SeqCst), Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                visit.logged_in();
                tokio::time::sleep(Duration::from_millis(100)).await;
                tokio::spawn(async move {
                    tokio::time::sleep(self.lag).await;
                    self.open.fetch_sub(1, Ordering::SeqCst);
                });
                return Ok(());
            }
        }

        /// Sends `n` documents at once. Returns how many arrived, and the time it took.
        async fn burst(&self, places: &PartnerPlaces, n: usize) -> (usize, Duration) {
            let start = Instant::now();
            let sends: Vec<_> = (0..n).map(|_| tokio::spawn(self.clone().send(places.clone()))).collect();
            let mut arrived = 0;
            for s in sends {
                arrived += s.await.unwrap().is_ok() as usize;
            }
            (arrived, start.elapsed())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_arrives_whatever_the_partner_allows() {
        for limit in [1, 2, 4, 8] {
            for lag in [0, 60] {
                let (places, partner) = (PartnerPlaces::default(), Partner::new(limit, lag));
                let (arrived, took) = partner.burst(&places, 40).await;
                assert_eq!(arrived, 40, "limit {limit}, lag {lag}");
                let ideal = Duration::from_millis(225 + lag) * (40 / limit) as u32;
                assert!(took < ideal * 2, "limit {limit}, lag {lag}: {took:?} instead of {ideal:?}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_partner_without_a_limit_gets_everything_at_once() {
        let (places, partner) = (PartnerPlaces::default(), Partner::new(1000, 0));
        let (arrived, took) = partner.burst(&places, 300).await;
        assert_eq!((arrived, partner.peak.load(Ordering::SeqCst), partner.refusals.load(Ordering::SeqCst)), (300, 300, 0));
        assert!(took < Duration::from_millis(300), "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_partner_that_is_down_fails_at_once_and_is_tried_once_per_document() {
        let (places, partner) = (PartnerPlaces::default(), Partner::new(0, 0));
        let (arrived, took) = partner.burst(&places, 50).await;
        assert_eq!((arrived, partner.refusals.load(Ordering::SeqCst)), (0, 50));
        assert!(took < Duration::from_millis(100), "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_partner_that_goes_down_is_tried_a_few_times_only() {
        let places = PartnerPlaces::default();
        assert_eq!(Partner::new(9, 0).burst(&places, 1).await.0, 1);
        let down = Partner::new(0, 0);
        let (arrived, took) = down.burst(&places, 50).await;
        assert_eq!(arrived, 0);
        assert!(took < FREES_WITHIN + Duration::from_secs(1), "{took:?}");
        assert!(down.refusals.load(Ordering::SeqCst) <= 60, "{:?}", down.refusals);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_login_never_lets_a_refused_send_try_again() {
        let places = PartnerPlaces::default();
        let (mut first, mut second) = (places.visit("p:1"), places.visit("p:1"));
        assert!(matches!((first.turn(), second.turn()), (Turn::Now, Turn::Now)));
        second.refused(Refused("full".into()));
        let waits = tokio::spawn(async move { second.wait().await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!waits.is_finished(), "the first one may still be let in");
        drop(first);
        assert_eq!(waits.await.unwrap().unwrap_err().to_string(), "full");
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_when_the_partner_hangs_and_when_the_gateway_stops() {
        for stop in [false, true] {
            let places = PartnerPlaces::default();
            let (mut hangs, mut waits) = (places.visit("p:1"), places.visit("p:1"));
            hangs.turn();
            hangs.logged_in();
            waits.turn();
            waits.refused(Refused("full".into()));
            let start = Instant::now();
            let other = places.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if stop {
                    other.stop();
                }
            });
            let why = waits.wait().await.unwrap_err().to_string();
            let (after, says) = if stop { (1, "shut down") } else { (5, "within 5s") };
            assert_eq!(start.elapsed().as_secs(), after);
            assert!(why.contains(says), "{why}");
            assert!(matches!(places.visit("other:1").turn(), Turn::Now), "other partners do not wait");
        }
    }

    /// A partner with one place, which is taken until the returned visit ends.
    fn one_place(places: &PartnerPlaces) -> Visit {
        let (mut open, mut second) = (places.visit("p:1"), places.visit("p:1"));
        open.turn();
        open.logged_in();
        second.turn();
        second.refused(Refused("full".into()));
        open
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_a_caller_waited_is_taken_from_the_time_the_partner_gets() {
        let (places, main) = (PartnerPlaces::default(), Duration::from_secs(30));
        let open = one_place(&places);
        let mut waits = places.visit("p:1");
        assert_eq!(waits.time_left(main), main);
        let waits = tokio::spawn(async move { waits.wait().await.map(|_| waits) });
        tokio::time::sleep(Duration::from_secs(4)).await;
        drop(open);
        let waited = waits.await.unwrap().unwrap();
        assert_eq!(waited.time_left(main), Duration::from_secs(26));
    }

    #[tokio::test(start_paused = true)]
    async fn a_retry_job_waits_a_moment_only_and_goes_before_new_documents() {
        let places = PartnerPlaces::default();
        let open = one_place(&places);
        let start = Instant::now();
        let why = places.place_for_job("p:1").await.err().unwrap().to_string();
        assert!(why.contains(NO_FREE_PLACE), "{why}");
        assert_eq!(start.elapsed(), JOB_WAIT);

        let mut refused = places.new_visit("p:1", true);
        refused.refused(Refused("full".into()));
        assert_eq!(refused.wait().await.unwrap_err().to_string(), "full", "that one counts as an attempt");
        drop(refused);

        let mut new = places.visit("p:1");
        let other = places.clone();
        let job = tokio::spawn(async move { other.place_for_job("p:1").await });
        tokio::task::yield_now().await;
        drop(open);
        assert!(matches!(new.turn(), Turn::Later), "a new document must not overtake the job");
        job.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_oldest_send_goes_first() {
        let places = PartnerPlaces::default();
        let (mut open, mut old) = (places.visit("p:1"), places.visit("p:1"));
        open.turn();
        open.logged_in();
        old.turn();
        old.refused(Refused("full".into()));
        let old = tokio::spawn(async move { old.wait().await.map(|_| old) });
        tokio::time::sleep(FIRST_REST).await;
        drop(open);
        assert!(matches!(places.visit("p:1").turn(), Turn::Later), "a new send must not overtake");
        old.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_first_waiter_wakes_the_next_one() {
        let places = PartnerPlaces::default();
        let (mut a, mut b, mut refused) = (places.visit("p:1"), places.visit("p:1"), places.visit("p:1"));
        a.turn();
        a.logged_in();
        b.turn();
        b.logged_in();
        refused.turn();
        refused.refused(Refused("full".into()));
        drop(refused);
        tokio::time::sleep(FIRST_REST).await;

        let mut first = places.visit("p:1");
        let mut second = places.visit("p:1");
        // Put `first` at the head of the line, then free `b` so `second` sleeps behind `first`.
        let mut first_fut = Box::pin(async move { first.wait().await });
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(first_fut.as_mut(), &mut cx).is_pending());
        drop(b);
        let second_task = tokio::spawn(async move { second.wait().await.map(|_| second) });
        tokio::task::yield_now().await;
        assert!(!second_task.is_finished(), "second must wait behind first");

        let start = Instant::now();
        drop(first_fut);
        let _got = second_task.await.unwrap().unwrap();
        assert!(start.elapsed() < Duration::from_millis(100), "stalled for {:?}", start.elapsed());
        drop(a);
    }

    #[tokio::test(start_paused = true)]
    async fn partners_are_forgotten_when_nothing_is_sent_to_them() {
        let places = PartnerPlaces::default();
        for port in 0..5000 {
            let mut v = places.visit(&format!("p:{port}"));
            v.turn();
            v.logged_in();
        }
        tokio::time::sleep(FREES_WITHIN).await;
        let _v = places.visit("last:1");
        assert_eq!(places.lock().len(), 1);
    }
}
