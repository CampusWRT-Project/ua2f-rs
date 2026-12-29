use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::tcp_stream::TcpStream;

const SESSION_SHARDS: usize = 16;
// Conntrack DESTROY events reclaim closed flows in O(1); keep the fallback idle TTL
// at 60 minutes so long-lived game launcher / anti-cheat / chat Keep-Alive sockets
// (e.g. Valorant / Riot Client / WeGame) are never evicted mid-match.
const SESSION_IDLE_TTL: Duration = Duration::from_secs(3600);
// Hard per-shard cap (16 * 512 = 8192 concurrent flows) to bound RAM on 256MB routers.
const MAX_SHARD_SESSIONS: usize = 512;
// Partition the replay budget statically so workers never race for a global lock.
const _: () = assert!(
    SESSION_SHARDS * MAX_SHARD_SESSIONS * crate::tcp_stream::REPLAY_BYTES_PER_STREAM
        <= 24 * 1024 * 1024
);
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

struct SessionEntry {
    session: Session,
    last_seen: Instant,
}

/// Sharded concurrent HTTP stream session table keyed by Netfilter conntrack `conn_id` (`CTA_ID`).
///
/// Allows:
/// - Serialized sequence-aware processing across NFQUEUE workers; gaps are dropped for TCP retry.
/// - Instant O(1) memory reclamation from the `NFNLGRP_CONNTRACK_DESTROY` listener thread.
/// - Periodic 30s idle TTL sweep + per-shard capacity cap as a fallback.
pub struct SessionTable {
    shards: Vec<Shard>,
    compaction: Mutex<Compaction>,
}

type Shard = Mutex<HashMap<u32, SessionEntry>>;

fn lock_shard(shard: &Shard) -> MutexGuard<'_, HashMap<u32, SessionEntry>> {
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
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(SESSION_SHARDS);
        for _ in 0..SESSION_SHARDS {
            shards.push(Mutex::new(HashMap::new()));
        }
        Self {
            shards,
            compaction: Mutex::default(),
        }
    }

    #[inline]
    fn shard_idx(conn_id: u32) -> usize {
        (conn_id as usize) & (SESSION_SHARDS - 1)
    }

    /// Check admission only on a miss, before allocating a stream or evicting a peer.
    pub fn with_session<R>(
        &self,
        conn_id: u32,
        admit: impl FnOnce() -> bool,
        f: impl FnOnce(&mut Session) -> Option<R>,
    ) -> Option<R> {
        use std::collections::hash_map::Entry;
        let mut map = lock_shard(&self.shards[Self::shard_idx(conn_id)]);
        let now = Instant::now();
        let new_entry = || SessionEntry {
            session: Session::default(),
            last_seen: now,
        };
        let entry = if map.len() < MAX_SHARD_SESSIONS {
            match map.entry(conn_id) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => {
                    if !admit() {
                        return None;
                    }
                    e.insert(new_entry())
                }
            }
        } else if let Some(entry) = map.get_mut(&conn_id) {
            entry
        } else {
            if !admit() {
                return None;
            }
            if let Some(evict_id) = map.iter().min_by_key(|(_, e)| e.last_seen).map(|(&k, _)| k) {
                map.remove(&evict_id);
            }
            map.entry(conn_id).or_insert_with(new_entry)
        };
        // Gaps, stale retransmits and unrelated SYNs do not pin idle entries.
        let result = f(&mut entry.session)?;
        entry.last_seen = now;
        Some(result)
    }

    pub fn remove(&self, conn_id: u32) -> bool {
        let mut map = lock_shard(&self.shards[Self::shard_idx(conn_id)]);
        map.remove(&conn_id).is_some()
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
            let before = map.len();
            map.retain(|_, v| now.saturating_duration_since(v.last_seen) < SESSION_IDLE_TTL);
            removed += before - map.len();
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
        self.shards.iter().map(|s| lock_shard(s).len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denied_miss_never_evicts_a_live_stream() {
        let sessions = SessionTable::new();
        for key in 0..MAX_SHARD_SESSIONS {
            let id = (key * SESSION_SHARDS) as u32;
            assert_eq!(sessions.with_session(id, || false, |_| Some(())), None);
            assert_eq!(sessions.with_session(id, || true, |_| Some(())), Some(()));
        }
        let next = (MAX_SHARD_SESSIONS * SESSION_SHARDS) as u32;
        assert_eq!(sessions.with_session(next, || false, |_| Some(())), None);
        for key in 0..MAX_SHARD_SESSIONS {
            let id = (key * SESSION_SHARDS) as u32;
            assert_eq!(
                sessions.with_session(id, || unreachable!(), |_| Some(())),
                Some(())
            );
        }
        assert_eq!(sessions.with_session(next, || true, |_| Some(())), Some(()));
        assert_eq!(sessions.len(), MAX_SHARD_SESSIONS);
    }

    #[test]
    fn rejected_hit_does_not_refresh_idle_time() {
        let sessions = SessionTable::new();
        sessions.with_session(1, || true, |_| Some(()));
        let seen = lock_shard(&sessions.shards[1])[&1].last_seen;
        assert_eq!(
            sessions.with_session(1, || unreachable!(), |_| None::<()>),
            None
        );
        assert_eq!(sessions.sweep_expired(seen + SESSION_IDLE_TTL), 1);
    }

    #[test]
    fn compaction_requires_persistence_and_is_staggered_and_throttled() {
        let sessions = SessionTable::new();
        let inflate = || {
            for shard in &sessions.shards {
                lock_shard(shard).reserve(1024);
            }
        };
        let large = || {
            sessions
                .shards
                .iter()
                .filter(|s| lock_shard(s).capacity() >= 1024)
                .count()
        };
        sessions.with_session(0, || true, |_| Some(()));
        let now = lock_shard(&sessions.shards[0])[&0].last_seen;
        inflate();
        sessions.sweep_expired(now);
        assert_eq!(large(), SESSION_SHARDS);
        sessions.sweep_expired(now);
        assert_eq!(large(), SESSION_SHARDS - 2);
        for _ in 0..SESSION_SHARDS / 2 {
            sessions.sweep_expired(now);
        }
        assert_eq!(large(), 0);
        inflate();
        for _ in 0..SESSION_SHARDS {
            sessions.sweep_expired(now);
        }
        assert_eq!(large(), SESSION_SHARDS);
        sessions.sweep_expired(now + COMPACTION_COOLDOWN);
        assert_eq!(large(), SESSION_SHARDS - 2);
    }

    #[test]
    fn poisoned_shard_is_repaired_before_reuse() {
        let shard = Shard::default();
        let result = std::panic::catch_unwind(|| {
            let _guard = shard.lock().unwrap();
            panic!("simulate an unwinding session update");
        });
        assert!(result.is_err());
        assert!(shard.is_poisoned());
        assert!(lock_shard(&shard).is_empty());
        assert!(!shard.is_poisoned());
    }
}
