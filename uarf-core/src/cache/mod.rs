use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::tcp_stream::TcpStream;

use crate::budget::{ResourcePlan, Signal, SHARDS as SESSION_SHARDS};
use crate::session_key::{Identity, SessionKey};
use crate::{tcp_stream::REPLAY_BYTES_PER_STREAM, StatCounter};
use std::hash::{BuildHasher, RandomState};
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Arc,
};
// Conntrack DESTROY events reclaim closed flows in O(1); keep the fallback idle TTL
// at 60 minutes so long-lived game launcher / anti-cheat / chat Keep-Alive sockets
// (e.g. Valorant / Riot Client / WeGame) are never evicted mid-match.
const SESSION_IDLE_TTL: Duration = Duration::from_secs(3600);
const COMPACTION_COOLDOWN: Duration = Duration::from_secs(300);

#[derive(Default)]
struct Compaction {
    next: usize,
    oversized: [bool; SESSION_SHARDS],
    last: [Option<Instant>; SESSION_SHARDS],
}

#[derive(Default)]
pub struct ReorderState {
    pub reordered_seq_end: Option<u32>,
    pub desync_pkts: u8,
    pub desync_bytes: u32,
}

impl ReorderState {
    /// Returns `true` while the per-connection desync reorder budget has room.
    #[inline]
    pub fn desync_reorder_budget_remaining(&self, max_bytes: u32, max_packets: u32) -> bool {
        self.desync_bytes < max_bytes && (self.desync_pkts as u32) < max_packets
    }

    /// Returns `true` when `seq` starts before the end of the last reordered payload.
    #[inline]
    pub fn is_reordered_retransmit(&self, seq: u32) -> bool {
        self.reordered_seq_end
            .is_some_and(|end| (seq.wrapping_sub(end) as i32) < 0)
    }

    /// Commits one successfully sent/reordered packet and reports whether budget remains.
    ///
    /// Callers must only invoke this after both the raw second-half send and the local
    /// first-half truncation succeeded, so failed sends never consume reorder budget.
    pub fn commit_desync_reorder(
        &mut self,
        seq: u32,
        payload_len: usize,
        max_bytes: u32,
        max_packets: u32,
    ) -> bool {
        self.desync_pkts = self.desync_pkts.saturating_add(1);
        self.desync_bytes = self.desync_bytes.saturating_add(payload_len as u32);
        self.reordered_seq_end = Some(seq.wrapping_add(payload_len as u32));
        self.desync_reorder_budget_remaining(max_bytes, max_packets)
    }
}

#[derive(Default)]
pub struct Session {
    // Exactly one of the seed and live parser can be populated. A seed
    // reserves the same permit and replay budget as a live stream.
    seed: Option<u32>,
    http: Option<Box<TcpStream>>,
    pub reorder: ReorderState,
}
impl Session {
    pub fn observe_syn(&mut self, seq: u32) -> bool {
        if let Some(stream) = &mut self.http {
            return stream.observe_syn(seq);
        }
        self.seed = Some(seq.wrapping_add(1));
        true
    }
    fn continues_at(&self, seq: u32) -> bool {
        self.seed == Some(seq)
            || self
                .http
                .as_ref()
                .is_some_and(|s| s.sequence_offset(seq) == Some(0))
    }
    pub fn http_stream(&mut self) -> &mut TcpStream {
        self.http.get_or_insert_with(|| {
            let mut stream = Box::new(TcpStream::new());
            if let Some(next) = self.seed.take() {
                stream.observe_syn(next.wrapping_sub(1));
            }
            stream
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    Syn,
    Payload,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    Ineligible,
    Pressure,
    Capacity,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionOutcome {
    Existing,
    Admitted,
    Refused(RefusalReason),
}

struct SessionEntry {
    session: Session,
    tuple: crate::session_key::Tuple,
    birth: Option<u64>,
    incarnation: u64,
    last_seen: Instant,
    // One permit reserves a whole replay ring, even for a lazy parser. RAII
    // returns it on every removal path, including poisoned-shard repair.
    used: Arc<AtomicUsize>,
}
impl Drop for SessionEntry {
    fn drop(&mut self) {
        self.used.fetch_sub(1, Relaxed);
    }
}
impl SessionEntry {
    fn complete<R>(
        &mut self,
        now: Instant,
        f: impl FnOnce(&mut Session) -> Option<R>,
    ) -> Option<(u64, R)> {
        let result = f(&mut self.session)?;
        self.last_seen = now;
        Some((self.incarnation, result))
    }
    fn matches(&self, id: Identity) -> bool {
        self.tuple == id.tuple && self.birth == id.birth
    }
}

pub struct SessionTable {
    shards: Vec<Shard>,
    placement: RandomState,
    compaction: Mutex<Compaction>,
    serial: StatCounter,
    limit: usize,
    shard_cap: usize,
    used: Arc<AtomicUsize>,
    pressure: Signal,
    idle: StatCounter,
    quarantine: StatCounter,
    promotions: StatCounter,
}
#[derive(Default)]
struct Entries {
    entries: HashMap<SessionKey, SessionEntry>,
    // Hits can only increase last_seen. Stale minima cause an early scan,
    // never late expiry. Keep unknown sticky while any entries remain.
    oldest: Option<Instant>,
    #[cfg(test)]
    scans: usize,
}
impl Entries {
    fn include(&mut self, seen: Instant) {
        self.oldest = if self.entries.is_empty() {
            Some(seen)
        } else {
            self.oldest.map(|v| v.min(seen))
        };
    }
    fn remove(&mut self, key: &SessionKey) -> Option<SessionEntry> {
        let entry = self.entries.remove(key);
        if self.entries.is_empty() {
            self.oldest = None;
        }
        entry
    }
}
type Shard = Mutex<Entries>;

fn lock_shard(shard: &Shard) -> MutexGuard<'_, Entries> {
    shard.lock().unwrap_or_else(|poisoned| {
        // A worker may have unwound halfway through advancing a stream.
        // Discard inconsistent parser state before allowing the next access.
        let mut bucket = poisoned.into_inner();
        bucket.entries.clear();
        bucket.oldest = None;
        shard.clear_poison();
        bucket
    })
}

impl SessionTable {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::planned(&ResourcePlan::default())
    }
    pub fn planned(plan: &ResourcePlan) -> Self {
        Self {
            shards: (0..SESSION_SHARDS).map(|_| Mutex::default()).collect(),
            placement: RandomState::new(),
            compaction: Mutex::default(),
            serial: StatCounter::default(),
            limit: plan
                .session_limit
                .min(plan.replay_limit / REPLAY_BYTES_PER_STREAM),
            shard_cap: plan.shard_cap,
            used: Arc::default(),
            pressure: Signal::default(),
            idle: StatCounter::default(),
            quarantine: StatCounter::default(),
            promotions: StatCounter::default(),
        }
    }
    fn shard_idx(&self, key: SessionKey) -> usize {
        self.placement.hash_one(key) as usize & (SESSION_SHARDS - 1)
    }
    fn expire(&self, bucket: &mut Entries, now: Instant) -> usize {
        if bucket.entries.is_empty()
            || bucket
                .oldest
                .and_then(|v| v.checked_add(SESSION_IDLE_TTL))
                .is_some_and(|due| now < due)
        {
            return 0;
        }
        #[cfg(test)]
        {
            bucket.scans += 1;
        }
        let before = bucket.entries.len();
        let mut oldest: Option<Instant> = None;
        bucket.entries.retain(|_, e| {
            if now.saturating_duration_since(e.last_seen) >= SESSION_IDLE_TTL {
                return false;
            }
            oldest = Some(oldest.map_or(e.last_seen, |v| v.min(e.last_seen)));
            true
        });
        bucket.oldest = oldest;
        let removed = before - bucket.entries.len();
        if removed > 0 {
            self.idle.fetch_add(removed as u64, Relaxed);
        }
        removed
    }

    // Only a tracked miss needs a second lock. Recheck both namespaces
    // under ascending shard order. Never infer identity through translation.
    fn promote(&self, id: Identity, seq: u32) -> Result<(), RefusalReason> {
        let SessionKey::Tracked { zone, .. } = id.key else {
            return Ok(());
        };
        let old = SessionKey::Fallback {
            scope: zone,
            tuple: id.tuple,
        };
        let (a, b) = (self.shard_idx(old), self.shard_idx(id.key));
        let mut low = lock_shard(&self.shards[a.min(b)]);
        let mut high = (a != b).then(|| lock_shard(&self.shards[a.max(b)]));
        let (src, dst) = if a > b {
            (
                high.as_deref_mut().ok_or(RefusalReason::Ambiguous)?,
                Some(&mut *low),
            )
        } else {
            (&mut *low, high.as_deref_mut())
        };
        if dst.as_deref().unwrap_or(src).entries.contains_key(&id.key) {
            return Ok(());
        }
        let Some(entry) = src.entries.get(&old) else {
            return Ok(());
        };
        if entry.birth.is_some() && entry.birth != id.birth || !entry.session.continues_at(seq) {
            return Err(RefusalReason::Ambiguous);
        }
        if dst
            .as_ref()
            .is_some_and(|m| m.entries.len() >= self.shard_cap)
        {
            return Err(RefusalReason::Capacity);
        }
        let mut entry = src.remove(&old).ok_or(RefusalReason::Ambiguous)?;
        entry.birth = id.birth;
        let target = dst.unwrap_or(src);
        target.include(entry.last_seen);
        target.entries.insert(id.key, entry);
        self.promotions.fetch_add(1, Relaxed);
        Ok(())
    }

    pub fn with_session<R>(
        &self,
        id: Identity,
        seq: u32,
        start: Start,
        admit: impl FnOnce() -> bool,
        f: impl FnOnce(&mut Session) -> Option<R>,
    ) -> (AdmissionOutcome, Option<(u64, R)>) {
        use AdmissionOutcome::*;
        use RefusalReason::*;
        let shard = &self.shards[self.shard_idx(id.key)];
        let mut bucket = lock_shard(shard);
        let mut found = bucket.entries.get_mut(&id.key);
        if found.is_none() && matches!(id.key, SessionKey::Tracked { .. }) {
            drop(bucket);
            if let Err(reason) = self.promote(id, seq) {
                return (Refused(reason), None);
            }
            bucket = lock_shard(shard);
            found = bucket.entries.get_mut(&id.key);
        }
        let now = Instant::now();
        if let Some(entry) = found {
            if entry.matches(id) {
                return (Existing, entry.complete(now, f));
            }
            self.quarantine.fetch_add(1, Relaxed);
            // A different tuple or timestamp alone is insufficient to evict
            // a live owner. Require a demonstrably newer birth and fresh SYN.
            if start != Start::Syn || !matches!((entry.birth,id.birth),(Some(a),Some(b)) if b>a) {
                return (Refused(Ambiguous), None);
            }
            if !self.pressure.open() {
                return (Refused(Pressure), None);
            }
            bucket.remove(&id.key);
        }
        if !admit() {
            return (Refused(Ineligible), None);
        }
        if bucket.entries.len() >= self.shard_cap || self.full() {
            self.expire(&mut bucket, now);
        }
        if bucket.entries.len() >= self.shard_cap {
            return (Refused(Capacity), None);
        }
        if self.full() {
            self.pressure.exhausted();
            return (Refused(Capacity), None);
        }
        if !self.pressure.open() {
            return (Refused(Pressure), None);
        }
        let mut used = self.used.load(Relaxed);
        loop {
            if used >= self.limit {
                self.pressure.exhausted();
                return (Refused(Capacity), None);
            }
            match self
                .used
                .compare_exchange_weak(used, used + 1, Relaxed, Relaxed)
            {
                Ok(_) => break,
                Err(actual) => used = actual,
            }
        }
        if used + 1 == self.limit {
            self.pressure.exhausted();
        }
        bucket.include(now);
        let e = bucket
            .entries
            .entry(id.key)
            .or_insert_with(|| SessionEntry {
                session: Session::default(),
                last_seen: now,
                tuple: id.tuple,
                birth: id.birth,
                incarnation: self.serial.fetch_add(1, Relaxed),
                used: Arc::clone(&self.used),
            });
        (Admitted, e.complete(now, f))
    }

    pub fn update<R>(
        &self,
        id: Identity,
        incarnation: u64,
        f: impl FnOnce(&mut Session) -> R,
    ) -> Option<R> {
        let mut bucket = lock_shard(&self.shards[self.shard_idx(id.key)]);
        let e = bucket.entries.get_mut(&id.key)?;
        (e.incarnation == incarnation && e.matches(id)).then(|| f(&mut e.session))
    }
    pub fn remove(&self, id: Identity, incarnation: Option<u64>) -> bool {
        let mut bucket = lock_shard(&self.shards[self.shard_idx(id.key)]);
        if bucket
            .entries
            .get(&id.key)
            .is_some_and(|e| e.matches(id) && incarnation.is_none_or(|n| e.incarnation == n))
        {
            return bucket.remove(&id.key).is_some();
        }
        false
    }
    pub fn destroy(&self, id: Identity) -> bool {
        // CTA_TIMESTAMP_START is the only shared lifetime evidence. Without
        // it even a matching tuple can be a delayed event for a reused ID.
        matches!(id.key, SessionKey::Tracked { .. }) && id.birth.is_some() && self.remove(id, None)
    }
    pub fn pressure_snapshot(&self) -> (crate::budget::Pressure, &'static str, bool) {
        (
            self.pressure.state(),
            self.pressure.reason(),
            self.pressure.open(),
        )
    }
    pub fn signal(&self) -> &Signal {
        &self.pressure
    }
    pub fn append_counters(&self, total: &mut serde_json::Value) {
        total["idle_removed"] = self.idle.load(Relaxed).into();
        total["reuse_quarantine"] = self.quarantine.load(Relaxed).into();
        total["promotions"] = self.promotions.load(Relaxed).into();
    }
    pub fn grant(&self) -> crate::budget::Grant {
        if self.full() {
            crate::budget::Grant::Full
        } else {
            crate::budget::Grant::Available
        }
    }
    pub fn full(&self) -> bool {
        self.len() >= self.limit
    }

    pub fn sweep_expired(&self, now: Instant) -> usize {
        let mut removed = 0usize;
        // Only the sweeper needs this lock. Inspect two rotating candidates
        // per pass, requiring consecutive oversized observations and a cooldown.
        let mut compact = self.compaction.lock().unwrap_or_else(|p| p.into_inner());
        let first = compact.next;
        compact.next = (first + 2) % SESSION_SHARDS;
        for (index, shard) in self.shards.iter().enumerate() {
            let mut bucket = lock_shard(shard);
            removed += self.expire(&mut bucket, now);
            let target = bucket.entries.len().max(32);
            let oversized = bucket.entries.capacity() >= 2 * target;
            if oversized
                && compact.oversized[index]
                && (first..first + 2).contains(&index)
                && compact.last[index]
                    .is_none_or(|last| now.saturating_duration_since(last) >= COMPACTION_COOLDOWN)
            {
                bucket.entries.shrink_to(target);
                compact.last[index] = Some(now);
            }
            compact.oversized[index] = oversized;
        }
        removed
    }

    pub fn len(&self) -> usize {
        self.used.load(Relaxed)
    }
}

#[cfg(test)]
mod tests;
