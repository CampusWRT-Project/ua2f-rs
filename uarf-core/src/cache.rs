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

pub struct SessionEntry {
    pub dfa: TcpStream,
    pub last_seen: Instant,
}

/// Sharded concurrent HTTP stream session table keyed by Netfilter conntrack `conn_id` (`CTA_ID`).
///
/// Allows:
/// - Serialized sequence-aware processing across NFQUEUE workers; gaps are dropped for TCP retry.
/// - Instant O(1) memory reclamation from the `NFNLGRP_CONNTRACK_DESTROY` listener thread.
/// - Periodic 30s idle TTL sweep + per-shard capacity cap as a fallback.
pub struct SessionTable {
    shards: Vec<Shard>,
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
        Self { shards }
    }

    #[inline]
    fn shard_idx(conn_id: u32) -> usize {
        (conn_id as usize) & (SESSION_SHARDS - 1)
    }

    pub fn with_session<F, R>(&self, conn_id: u32, now: Instant, f: F) -> R
    where
        F: FnOnce(&mut TcpStream) -> R,
    {
        let mut map = lock_shard(&self.shards[Self::shard_idx(conn_id)]);
        if !map.contains_key(&conn_id) && map.len() >= MAX_SHARD_SESSIONS {
            if let Some(evict_id) = map.iter().min_by_key(|(_, e)| e.last_seen).map(|(&k, _)| k) {
                map.remove(&evict_id);
            }
        }
        let entry = map.entry(conn_id).or_insert_with(|| SessionEntry {
            dfa: TcpStream::new(),
            last_seen: now,
        });
        entry.last_seen = now;
        f(&mut entry.dfa)
    }

    pub fn remove(&self, conn_id: u32) -> bool {
        let mut map = lock_shard(&self.shards[Self::shard_idx(conn_id)]);
        map.remove(&conn_id).is_some()
    }

    pub fn sweep_expired(&self, now: Instant) -> usize {
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut map = lock_shard(shard);
            let before = map.len();
            map.retain(|_, v| now.saturating_duration_since(v.last_seen) < SESSION_IDLE_TTL);
            removed += before - map.len();
            let target_cap = map.len().max(32);
            if map.capacity() > map.len().saturating_mul(4).max(64) {
                map.shrink_to(target_cap);
            }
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
