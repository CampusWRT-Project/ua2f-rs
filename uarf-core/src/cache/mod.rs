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
    // Empty slots and reorder-only entries do not need an inline parser.
    // Moving a pointer also shortens the lock hold during shard compaction.
    http: Option<Box<TcpStream>>,
    pub reorder: ReorderState,
}

impl Session {
    pub fn http_stream(&mut self) -> &mut TcpStream {
        self.http.get_or_insert_with(|| Box::new(TcpStream::new()))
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
type Entries = HashMap<SessionKey, SessionEntry>;
type Shard = Mutex<Entries>;

fn lock_shard(shard: &Shard) -> MutexGuard<'_, Entries> {
    shard.lock().unwrap_or_else(|poisoned| {
        // A worker may have unwound halfway through advancing a stream.
        // Discard inconsistent parser state before allowing the next access.
        let mut map = poisoned.into_inner();
        map.clear();
        shard.clear_poison();
        map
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
    fn expire(&self, map: &mut Entries, now: Instant) -> usize {
        let before = map.len();
        map.retain(|_, e| now.saturating_duration_since(e.last_seen) < SESSION_IDLE_TTL);
        let removed = before - map.len();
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
        if dst.as_deref().unwrap_or(src).contains_key(&id.key) {
            return Ok(());
        }
        let Some(entry) = src.get(&old) else {
            return Ok(());
        };
        if entry.birth.is_some() && entry.birth != id.birth
            || entry
                .session
                .http
                .as_ref()
                .and_then(|s| s.sequence_offset(seq))
                != Some(0)
        {
            return Err(RefusalReason::Ambiguous);
        }
        if dst.as_ref().is_some_and(|m| m.len() >= self.shard_cap) {
            return Err(RefusalReason::Capacity);
        }
        let mut entry = src.remove(&old).ok_or(RefusalReason::Ambiguous)?;
        entry.birth = id.birth;
        dst.unwrap_or(src).insert(id.key, entry);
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
        let mut map = lock_shard(shard);
        if !map.contains_key(&id.key) && matches!(id.key, SessionKey::Tracked { .. }) {
            drop(map);
            if let Err(reason) = self.promote(id, seq) {
                return (Refused(reason), None);
            }
            map = lock_shard(shard);
        }
        let now = Instant::now();
        if let Some(entry) = map.get(&id.key) {
            if !entry.matches(id) {
                self.quarantine.fetch_add(1, Relaxed);
                // A different tuple or timestamp alone is insufficient to evict
                // a live owner. Require a demonstrably newer birth and fresh SYN.
                if start != Start::Syn || !matches!((entry.birth,id.birth),(Some(a),Some(b)) if b>a)
                {
                    return (Refused(Ambiguous), None);
                }
                if !self.pressure.open() {
                    return (Refused(Pressure), None);
                }
                map.remove(&id.key);
            }
        }
        let (outcome, entry) = if let Some(e) = map.get_mut(&id.key) {
            (Existing, e)
        } else {
            if !admit() {
                return (Refused(Ineligible), None);
            }
            if map.len() >= self.shard_cap || self.full() {
                self.expire(&mut map, now);
            }
            if map.len() >= self.shard_cap {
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
            let e = map.entry(id.key).or_insert_with(|| SessionEntry {
                session: Session::default(),
                last_seen: now,
                tuple: id.tuple,
                birth: id.birth,
                incarnation: self.serial.fetch_add(1, Relaxed),
                used: Arc::clone(&self.used),
            });
            (Admitted, e)
        };
        let result = f(&mut entry.session).map(|v| {
            entry.last_seen = now;
            (entry.incarnation, v)
        });
        (outcome, result)
    }

    pub fn update<R>(
        &self,
        id: Identity,
        incarnation: u64,
        f: impl FnOnce(&mut Session) -> R,
    ) -> Option<R> {
        let mut map = lock_shard(&self.shards[self.shard_idx(id.key)]);
        let e = map.get_mut(&id.key)?;
        (e.incarnation == incarnation && e.matches(id)).then(|| f(&mut e.session))
    }
    pub fn remove(&self, id: Identity, incarnation: Option<u64>) -> bool {
        let mut map = lock_shard(&self.shards[self.shard_idx(id.key)]);
        if map
            .get(&id.key)
            .is_some_and(|e| e.matches(id) && incarnation.is_none_or(|n| e.incarnation == n))
        {
            return map.remove(&id.key).is_some();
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
            let mut map = lock_shard(shard);
            removed += self.expire(&mut map, now);
            let target = map.len().max(32);
            let oversized = map.capacity() >= 2 * target;
            if oversized
                && compact.oversized[index]
                && (first..first + 2).contains(&index)
                && compact.last[index]
                    .is_none_or(|last| now.saturating_duration_since(last) >= COMPACTION_COOLDOWN)
            {
                map.shrink_to(target);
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
