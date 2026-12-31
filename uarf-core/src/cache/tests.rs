use super::*;
use crate::session_key::Tuple;
#[test]
fn compaction_requires_persistence_and_is_staggered_and_throttled() {
    let sessions = SessionTable::new();
    let inflate = || {
        for shard in &sessions.shards {
            lock_shard(shard).entries.reserve(1024);
        }
    };
    let large = || {
        sessions
            .shards
            .iter()
            .filter(|s| lock_shard(s).entries.capacity() >= 1024)
            .count()
    };
    let id = tracked(0);
    sessions.with_session(id, 0, Start::Payload, || true, |_| Some(()));
    let now = lock_shard(&sessions.shards[sessions.shard_idx(id.key)]).entries[&id.key].last_seen;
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
    assert!(lock_shard(&shard).entries.is_empty());
    assert!(!shard.is_poisoned());
}

use crate::budget::{Controller, Grant, Pressure};

fn tracked(id: u32) -> Identity {
    Identity {
        key: SessionKey::Tracked { zone: Some(2), id },
        birth: Some(1),
        tuple: Tuple {
            family: 4,
            proto: 6,
            src: [1; 16],
            dst: [2; 16],
            sport: id as u16,
            dport: 80,
        },
    }
}

#[test]
fn pressure_flood_keeps_all_protected_streams() {
    let plan = ResourcePlan {
        shard_cap: 512,
        session_limit: 8192,
        replay_limit: 8192 * REPLAY_BYTES_PER_STREAM,
        ..Default::default()
    };
    let table = SessionTable::planned(&plan);
    let mut same_shard = (0..).map(tracked).filter(|k| table.shard_idx(k.key) == 0);
    let protected: Vec<_> = same_shard.by_ref().take(384).collect();
    for &id in &protected {
        let result = table.with_session(
            id,
            2,
            Start::Syn,
            || true,
            |s| s.http_stream().observe_syn(1).then_some(()),
        );
        assert_eq!(result.0, AdmissionOutcome::Admitted);
    }
    let mut controller = Controller::default();
    let mut tick = |a| controller.sample(table.signal(), a, 100, Some(true), Grant::Available);
    for i in 1..=3 {
        tick(Some(149));
        assert_eq!(
            table.signal().state(),
            if i < 3 {
                Pressure::Normal
            } else {
                Pressure::Conserve
            }
        );
    }
    for state in [Pressure::Conserve, Pressure::Critical] {
        if state == Pressure::Critical {
            tick(Some(99));
        }
        assert_eq!(table.signal().state(), state);
        let mut refused = 0;
        for id in same_shard.by_ref().take(5120) {
            if table
                .with_session(id, 2, Start::Syn, || true, |_| Some(()))
                .0
                == AdmissionOutcome::Refused(RefusalReason::Pressure)
            {
                refused += 1;
            }
        }
        assert_eq!(refused, 5120);
        for &id in &protected {
            let result = table.with_session(
                id,
                2,
                Start::Payload,
                || unreachable!(),
                |s| s.http_stream().sequence_offset(2),
            );
            assert_eq!(result.1.unwrap().1, 0);
        }
        assert_eq!(table.len(), 384);
        println!(
            "pressure={state:?} offered=5120 refused={refused} survivors={} evicted=0",
            table.len()
        );
    }
    tick(None);
    assert!(!table.signal().open());
    for _ in 0..9 {
        tick(Some(200));
        assert_eq!(table.signal().state(), Pressure::Recovering);
    }
    tick(Some(200));
    assert!(table.signal().open());
    println!("normal_at_tick=10");
}

#[test]
fn eligible_and_denied_full_misses_only_reclaim_expired() {
    let s = SessionTable::planned(&ResourcePlan {
        shard_cap: 1,
        ..Default::default()
    });
    let id = tracked(1);
    let shard = s.shard_idx(id.key);
    let other = (2..)
        .map(tracked)
        .find(|i| s.shard_idx(i.key) == shard)
        .unwrap();
    let run = |k, eligible| {
        s.with_session(k, 0, Start::Payload, || eligible, |_| Some(()))
            .0
    };
    assert_eq!(run(id, true), AdmissionOutcome::Admitted);
    assert_eq!(
        run(other, false),
        AdmissionOutcome::Refused(RefusalReason::Ineligible)
    );
    assert_eq!(
        run(other, true),
        AdmissionOutcome::Refused(RefusalReason::Capacity)
    );
    let seen = lock_shard(&s.shards[shard]).entries[&id.key].last_seen;
    assert_eq!(
        s.with_session(id, 0, Start::Payload, || unreachable!(), |_| None::<()>)
            .1,
        None
    );
    assert_eq!(
        lock_shard(&s.shards[shard]).entries[&id.key].last_seen,
        seen
    );
    // Simulate a backdated insertion, including its conservative minimum.
    lock_shard(&s.shards[shard]).oldest = Some(seen - SESSION_IDLE_TTL);
    lock_shard(&s.shards[shard])
        .entries
        .get_mut(&id.key)
        .unwrap()
        .last_seen = seen - SESSION_IDLE_TTL;
    assert_eq!(run(other, true), AdmissionOutcome::Admitted);
    assert_eq!(s.idle.load(Relaxed), 1);
}

#[test]
fn collision_reuse_and_delayed_teardown_are_fenced() {
    let s = SessionTable::new();
    let tuple = tracked(123).tuple;
    let hash = tuple.src[..4]
        .iter()
        .chain(&tuple.dst[..4])
        .chain(&tuple.sport.to_be_bytes())
        .chain(&tuple.dport.to_be_bytes())
        .fold(0x811c9dc5u32, |h, b| {
            (h ^ u32::from(*b)).wrapping_mul(0x01000193)
        });
    let fallback = Identity {
        key: SessionKey::Fallback { scope: None, tuple },
        tuple,
        birth: None,
    };
    let old = tracked(hash);
    let add = |id| {
        s.with_session(
            id,
            12,
            Start::Syn,
            || true,
            |owner| {
                let v = owner.reorder.desync_pkts;
                owner.reorder.desync_pkts = 42;
                Some(v)
            },
        )
        .1
        .unwrap()
    };
    assert_eq!(add(fallback).1, 0);
    let (inc, value) = add(old);
    assert_eq!(value, 0);
    let fresh = Identity {
        birth: Some(2),
        ..old
    };
    assert_eq!(add(fresh).1, 0);
    assert!(!s.destroy(old));
    assert!(!s.destroy(Identity {
        birth: None,
        ..fresh
    }));
    assert!(!s.destroy(Identity {
        key: SessionKey::Tracked {
            zone: None,
            id: hash
        },
        ..fresh
    }));
    assert!(!s.destroy(Identity { tuple, ..fresh }));
    assert!(s.update(fresh, inc, |_| ()).is_none());
    assert_eq!(add(fresh).1, 42);
    assert!(s.destroy(fresh));
    assert!(!s.destroy(fresh));
    assert_eq!(s.len(), 1);
    assert_eq!(add(fallback).1, 42);
    println!("collision_id={hash} cross_stream_reads=0 wrong_evictions=0 exact_removals=1");
}

#[test]
fn promotion_requires_continuity_and_consumes_one_permit() {
    let s = SessionTable::new();
    let id = tracked(3);
    let old = Identity {
        key: SessionKey::Fallback {
            scope: Some(2),
            tuple: id.tuple,
        },
        birth: None,
        ..id
    };
    s.with_session(
        old,
        10,
        Start::Syn,
        || true,
        |e| Some(e.http_stream().observe_syn(9)),
    );
    assert_eq!(
        s.with_session(id, 13, Start::Payload, || false, |_| Some(()))
            .0,
        AdmissionOutcome::Refused(RefusalReason::Ambiguous)
    );
    assert_eq!(
        s.with_session(id, 10, Start::Payload, || false, |_| Some(()))
            .0,
        AdmissionOutcome::Existing
    );
    assert_eq!(s.promotions.load(Relaxed), 1);
    assert_eq!(s.len(), 1);
}

#[test]
fn replay_budget_is_reserved_even_before_lazy_parser_allocation() {
    let s = SessionTable::planned(&ResourcePlan {
        replay_limit: REPLAY_BYTES_PER_STREAM,
        ..Default::default()
    });
    let run = |id| {
        s.with_session(tracked(id), 0, Start::Payload, || true, |_| Some(()))
            .0
    };
    assert_eq!(run(1), AdmissionOutcome::Admitted);
    assert_eq!(run(2), AdmissionOutcome::Refused(RefusalReason::Capacity));
    assert_eq!(s.signal().state(), Pressure::Critical);
    assert_eq!(run(1), AdmissionOutcome::Existing);
    assert!(s.destroy(tracked(1)));
    assert_eq!(s.len(), 0);
}

#[test]
fn dual_128_full_replay_is_bounded_at_every_shard() {
    use smallvec::SmallVec;
    let plan = ResourcePlan {
        session_limit: 1024,
        shard_cap: 64,
        replay_limit: 3 * 1024 * 1024,
        ..Default::default()
    };
    let roles = [SessionTable::planned(&plan), SessionTable::planned(&plan)];
    let payload = b"GET / HTTP/1.1\r\nUser-Agent: a\r\nUser-Agent: b\r\n\r\n";
    let mut spans = SmallVec::new();
    let mut rings = 0;
    for table in &roles {
        let mut owners = [0; SESSION_SHARDS];
        for id in (0..65536).map(tracked) {
            let shard = table.shard_idx(id.key);
            if owners[shard] == 64 {
                continue;
            }
            let (decision, result) = table.with_session(
                id,
                0,
                Start::Payload,
                || true,
                |e| {
                    let stream = e.http_stream();
                    for i in 0..128 {
                        stream.feed_segment(i * payload.len() as u32, payload, &mut spans)?;
                        assert_eq!(spans.len(), 2);
                    }
                    stream.feed_segment(0, payload, &mut spans)?;
                    assert_eq!(spans.len(), 2);
                    Some(stream.reserved_ring_bytes())
                },
            );
            assert_eq!(decision, AdmissionOutcome::Admitted);
            rings += result.unwrap().1;
            owners[shard] += 1;
            if table.full() {
                break;
            }
        }
        assert_eq!(owners, [64; SESSION_SHARDS]);
        assert_eq!(table.len(), 1024);
        assert_eq!(table.signal().state(), Pressure::Critical);
        assert_eq!(
            table
                .with_session(tracked(70000), 0, Start::Syn, || true, |_| Some(()))
                .0,
            AdmissionOutcome::Refused(RefusalReason::Capacity)
        );
    }
    assert_eq!(rings, 6291456);
    println!("dual full 32 shards x 64 sessions x 128 records x 2 spans, ring capacity={rings} bytes, refused=2");
}

#[test]
fn full_shard_skips_cold_scans_and_promotion_preserves_oldest() {
    let s = SessionTable::planned(&ResourcePlan {
        session_limit: 1,
        shard_cap: 1,
        ..Default::default()
    });
    let (tracked, old) = (1..)
        .map(tracked)
        .map(|id| {
            (
                id,
                Identity {
                    key: SessionKey::Fallback {
                        scope: Some(2),
                        tuple: id.tuple,
                    },
                    ..id
                },
            )
        })
        .find(|(a, b)| s.shard_idx(a.key) != s.shard_idx(b.key))
        .unwrap();
    let (decision, result) = s.with_session(
        old,
        0,
        Start::Syn,
        || true,
        |e| Some(e.observe_syn(u32::MAX)),
    );
    assert_eq!(decision, AdmissionOutcome::Admitted);
    let serial = result.unwrap().0;
    let a = s.shard_idx(old.key);
    let b = s.shard_idx(tracked.key);
    let seen = lock_shard(&s.shards[a]).entries[&old.key].last_seen;
    assert_eq!(
        s.with_session(tracked, 1, Start::Payload, || unreachable!(), |_| Some(()))
            .0,
        AdmissionOutcome::Refused(RefusalReason::Ambiguous)
    );
    assert_eq!(
        s.with_session(
            tracked,
            0,
            Start::Payload,
            || unreachable!(),
            |e| {
                assert!(e.http.is_none() && e.seed == Some(0));
                None::<()>
            }
        )
        .0,
        AdmissionOutcome::Existing
    );
    assert_eq!(s.update(tracked, serial, |e| e.continues_at(0)), Some(true));
    let shard = &s.shards[b];
    assert_eq!(lock_shard(shard).oldest, Some(seen));
    let other = (200..)
        .map(self::tracked)
        .find(|id| s.shard_idx(id.key) == b)
        .unwrap();
    for _ in 0..1024 {
        assert_eq!(
            s.with_session(other, 0, Start::Payload, || true, |_| Some(()))
                .0,
            AdmissionOutcome::Refused(RefusalReason::Capacity)
        );
    }
    let due = seen + SESSION_IDLE_TTL;
    assert_eq!(s.sweep_expired(due - Duration::from_nanos(1)), 0);
    assert_eq!(lock_shard(shard).scans, 0);
    assert_eq!(s.sweep_expired(due), 1);
    assert_eq!(lock_shard(shard).scans, 1);
    assert_eq!(s.sweep_expired(due + Duration::from_nanos(1)), 0);
    assert_eq!(s.len(), 0);
}
#[test]
fn empty_syn_is_only_a_seed_until_first_payload() {
    let mut s = Session::default();
    for seq in [1, 1, u32::MAX] {
        assert!(s.observe_syn(seq));
        assert!(s.http.is_none() && s.seed == Some(seq.wrapping_add(1)));
    }
    let mut spans = smallvec::SmallVec::new();
    assert_eq!(s.http_stream().feed_segment(1, b"GET ", &mut spans), None);
    assert!(s
        .http_stream()
        .feed_segment(0, b"GET ", &mut spans)
        .is_some());
    assert!(s.observe_syn(u32::MAX));
    assert!(!s.observe_syn(5));
    assert!(s.continues_at(4));
    assert!(size_of::<Option<u32>>() <= 8);
}
