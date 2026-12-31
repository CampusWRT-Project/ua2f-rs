use crate::runtime::sample::unix_now_secs;
#[cfg(test)]
use crate::runtime::write_stats_atomic;
use crate::{
    cache::SessionTable,
    config::Config,
    queue_stats::RuntimeStats,
    readiness::{monotonic_ms, publish_json, Readiness, STATS_LIMIT},
};
use serde_json::{json, Value};
#[cfg(test)]
use std::fs;
use std::path::Path;
use std::{io, sync::Arc};

fn exact(section: &mut Value) {
    let mut strings = json!({});
    if let Some(obj) = section.as_object() {
        for (name, value) in obj {
            if let Some(n) = value.as_u64() {
                strings[name] = Value::String(n.to_string());
            } else if value.is_null() {
                strings[name] = Value::Null;
            }
        }
    }
    section["counters_u64"] = strings;
}

fn aggregate(
    ct: &RuntimeStats,
    queues: &[Arc<RuntimeStats>],
    sessions: &SessionTable,
    proof: &Readiness,
) -> Value {
    let mut total = ct.snapshot();
    let mut rows = Vec::new();
    for q in queues {
        let data = q.snapshot();
        let mut row = json!({});
        if let Some(obj) = data.as_object() {
            for (key, v) in obj {
                total[key] = Value::from(
                    total[key]
                        .as_u64()
                        .unwrap_or(0)
                        .saturating_add(v.as_u64().unwrap_or(0)),
                );
            }
        }
        for k in [
            "packets_received",
            "startup_accepted",
            "handler_entries",
            "incomplete_copy_drops",
            "malformed_drops",
            "admission_refused",
            "verdicts_sent",
            "drops_sent",
            "verdict_errors",
            "receive_errors",
        ] {
            row[k] = data[k].clone();
        }
        exact(&mut row);
        rows.push(row);
    }
    if let Some(obj) = total.as_object_mut() {
        for (name, legacy) in [
            ("empty_payload_fastpath", "l0_empty"),
            ("l1_non_http_hits", "l1_hits"),
            ("marked_not_http", "not_http"),
            ("marked_keepalive", "keepalive"),
            ("marked_close_offload", "close_offload"),
        ] {
            if let Some(value) = obj.remove(name) {
                obj.insert(legacy.into(), value);
            }
        }
    }
    sessions.append_counters(&mut total);
    let mut window = proof.retirements(&mut total);
    exact(&mut window);
    total["ct_window"] = window;
    total["workers"] = Value::Array(rows);
    exact(&mut total);
    total
}

pub fn tc_snapshot(stats: Option<uarf_common::Stats>, iface: Option<&str>, dir: &str) -> Value {
    let attached = iface.is_some();
    let valid = !attached || stats.is_some_and(|s| s.conserved());
    let mut tc =
        json!({"attached":attached,"iface":iface.unwrap_or(""),"dir":if attached{dir}else{""}});
    let s = stats.unwrap_or_default();
    for (name, value) in s.counters().into_iter().chain([
        ("ts_cleared", s.tcp_ts_cleared),
        ("win_clamped", s.tcp_win_rewritten),
    ]) {
        tc[name] = json!(valid.then_some(value));
    }
    exact(&mut tc);
    tc["abi_version"] = json!(attached.then_some(uarf_common::UARF_EBPF_ABI_VERSION));
    tc
}

#[derive(Clone, Copy)]
pub enum State {
    Running,
    Stopping,
}
pub struct Publisher<'a> {
    pub config: &'a Config,
    pub sessions: &'a SessionTable,
    pub ct: &'a RuntimeStats,
    pub queues: &'a [Arc<RuntimeStats>],
    pub seq: u64,
    pub errors: u64,
}
impl Publisher<'_> {
    pub fn publish(&mut self, proof: &Readiness, tc: Value, state: State) -> io::Result<()> {
        let Some(path) = &self.config.stats_file else {
            return Ok(());
        };
        let result = self.write(Path::new(path), proof, tc, state);
        if result.is_err() {
            self.errors = self.errors.saturating_add(1)
        }
        result
    }
    fn write(&mut self, path: &Path, proof: &Readiness, tc: Value, state: State) -> io::Result<()> {
        let stopping = matches!(state, State::Stopping);
        let now = monotonic_ms()?;
        let mut out = proof.snapshot();
        let nfq = aggregate(self.ct, self.queues, self.sessions, proof);
        let seq = self.seq.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
        let mut totals = json!({});
        // Legacy totals count hook observations. They cannot establish unique packets.
        for key in [
            "packets_seen",
            "ua_rewritten",
            "ttl_rewritten",
            "ipid_zeroed",
            "tcp_ts_cleared",
            "tcp_win_rewritten",
            "quic_blocked",
        ] {
            totals[key] = json!(nfq[key]
                .as_u64()
                .zip(tc[key].as_u64())
                .map(|(a, b)| a.saturating_add(b)));
        }
        exact(&mut totals);
        let mut loss = proof.loss();
        for k in [
            "ct_overruns",
            "ct_truncated",
            "ct_malformed",
            "ct_receive_errors",
            "receive_errors",
            "verdict_errors",
            "malformed_drops",
            "incomplete_copy_drops",
        ] {
            loss = loss.saturating_add(nfq[k].as_u64().unwrap_or_default());
        }
        let valid = tc["packets_seen"].is_number();
        let ready = out["queue_ready"] == true && !stopping;
        let links = self.config.ebpf_obj.is_none() || tc["attached"] == true;
        let (pressure, pressure_reason, open) = self.sessions.pressure_snapshot();
        let reason = if stopping {
            "stopping"
        } else if !valid {
            "map_error"
        } else if !links {
            "tc_unverified"
        } else if proof.stalled() {
            "worker_stalled"
        } else if out["ct_connected"] == false {
            "ct_unavailable"
        } else if loss != 0 {
            "loss"
        } else {
            pressure_reason
        };
        let start = out["instance_start_ms"]
            .as_u64()
            .ok_or(io::ErrorKind::InvalidData)?;
        let extra = json!({
            "schema_version":2,"producer":"ua2f-rs","seq":seq,"monotonic_ms":now,
            "interval_ms":self.config.stats_interval*1000,"valid_for_ms":6000,
            "ts":unix_now_secs(),"uptime_s":now.saturating_sub(start)/1000,"state":if stopping{"stopping"}else{"running"},
            "degraded":reason!="ok","reason":reason,"queue_ready":ready,
            "coverage_state":if ready && valid && links{"partial"}else{"unknown"},"counter_source":if out["ct_connected"]==false && tc["attached"]==false{"nfqueue"}else{"mixed"},
            "validity":{"topology":false,"capacity":pressure_reason!="sensor_missing","counters":valid && ready && links,"links":links},
            "pressure":pressure.label(),"pressure_reason":pressure_reason,"loss_epoch":loss,
            "admission":{"open":open && ready,"admitted":nfq["admitted"],"refused":nfq["admission_refused"],
                "counters_u64":{"admitted":nfq["counters_u64"]["admitted"],"refused":nfq["counters_u64"]["admission_refused"]}},
            "active_sessions":self.sessions.len(),"replay_reserved":self.sessions.len()*crate::tcp_stream::REPLAY_BYTES_PER_STREAM,
            "ua_mode":if self.config.no_ua{"disabled"}else if self.config.ua_template.is_empty(){"repeat-F"}else{"custom"},
            "ua_samples":[],"ebpf_attached":tc["attached"]==true,
            "ebpf_direction":if tc["attached"]==true{tc["dir"].as_str().unwrap_or("none")}else{"none"},
            "omitted":0,"export_errors":self.errors,"counters_u64":{"loss_epoch":loss.to_string(),"export_errors":self.errors.to_string()},
            "totals_kind":"hook_observations","totals":totals,"nfq":nfq,"ebpf":tc
        });
        out.as_object_mut()
            .ok_or(io::ErrorKind::InvalidData)?
            .extend(extra.as_object().ok_or(io::ErrorKind::InvalidData)?.clone());
        out["published_ms"] = json!(monotonic_ms()?);
        publish_json(self.config, path, STATS_LIMIT, out, |out| {
            out["omitted"] = json!(self.queues.len());
            out["nfq"]["workers"] = json!([]);
            out["queue_progress"] = Value::Null;
        })?;
        self.seq = seq;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_publish_preserves_colliding_files_and_cleans_up_on_failure() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("uarf-stats-{pid}"));
        fs::create_dir(&dir)?;
        let path = dir.join("stats");
        let collision = dir.join(format!("stats.tmp.{pid}.0"));
        fs::write(&collision, "keep")?;
        write_stats_atomic(&path, "first")?;
        write_stats_atomic(&path, "last")?;
        assert_eq!(fs::read_to_string(&path)?, "last");
        assert_eq!(fs::read_to_string(&collision)?, "keep");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        assert!(write_stats_atomic(&path, "fail").is_err());
        fs::remove_dir(&path)?;
        fs::remove_file(collision)?;
        fs::remove_dir(dir)
    }

    #[test]
    fn json_escaping_handles_quotes_backslashes_and_controls() {
        let out = serde_json::to_string("Mozilla/5.0 \"Test\" \\ \n\x07").unwrap();
        assert_eq!(out, "\"Mozilla/5.0 \\\"Test\\\" \\\\ \\n\\u0007\"");
    }
}

#[cfg(test)]
mod contract {
    use super::*;
    use crate::{config::parse_options, readiness::Phase};
    use std::sync::atomic::Ordering::Relaxed;

    #[test]
    fn attached_tc_exports_exact_counters_and_combined_totals_in_both_directions() {
        let mut cfg = parse_options(&[]).unwrap();
        let path = std::env::temp_dir().join(format!("tc-snapshot-{}", std::process::id()));
        cfg.stats_file = Some(path.to_str().unwrap().to_owned());
        cfg.ua_template = b"private-user-agent".to_vec();
        let mut proof = Readiness::new(&cfg).unwrap();
        proof.bind(10010, (23, 524288));
        proof.bind(10011, (24, 524288));
        proof.publish(&cfg, Phase::Applied).unwrap();
        let q = Arc::new(RuntimeStats::new());
        q.packets_seen.fetch_add(100, Relaxed);
        q.ua_rewritten.fetch_add(9, Relaxed);
        let mut publisher = Publisher {
            config: &cfg,
            sessions: &SessionTable::new(),
            ct: &RuntimeStats::new(),
            queues: &[q],
            seq: 0,
            errors: 0,
        };
        let counters = uarf_common::Stats {
            entered: 9_007_199_254_741_006,
            ineligible: 2,
            handled: 8,
            deferred: 9_007_199_254_740_993,
            dropped: 3,
            ecn_cleared: 6,
            desync_hint: 42,
            parse_error: 1,
            empty_fast_handled: 7,
            helper_error: 2,
            ipv4: 9_007_199_254_740_998,
            ipv6: 8,
            packets_seen: 9_007_199_254_740_993,
            ua_rewritten: 1,
            fallback_to_nfq: 10,
            ttl_rewritten: 4_294_967_297,
            ipid_zeroed: 5000,
            tcp_ts_cleared: 41,
            tcp_win_rewritten: 200,
            quic_blocked: 3,
            ..Default::default()
        };
        for direction in ["ingress", "egress"] {
            let tc = tc_snapshot(Some(counters), Some("br-lan"), direction);
            publisher.publish(&proof, tc, State::Running).unwrap();
            let text = fs::read_to_string(&path).unwrap();
            let stats: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(stats["validity"]["counters"], true);
            assert_eq!(stats["ebpf_attached"], true);
            assert_eq!(stats["ebpf_direction"], direction);
            let ebpf = &stats["ebpf"];
            assert_eq!(ebpf["attached"], true);
            assert_eq!(ebpf["iface"], "br-lan");
            assert_eq!(ebpf["dir"], direction);
            assert_eq!(ebpf["abi_version"], 3);
            assert_eq!(ebpf["counters_u64"].as_object().unwrap().len(), 25);
            assert!(stats["nfq"].get("entered").is_none());
            assert!(stats["totals"].get("entered").is_none());
            for (key, expected) in [
                ("entered", counters.entered),
                ("ineligible", counters.ineligible),
                ("handled", counters.handled),
                ("deferred", counters.deferred),
                ("dropped", counters.dropped),
                ("ecn_cleared", counters.ecn_cleared),
                ("desync_hint", counters.desync_hint),
                ("parse_error", counters.parse_error),
                ("empty_fast_handled", counters.empty_fast_handled),
                ("helper_error", counters.helper_error),
                ("ipv4", counters.ipv4),
                ("ipv6", counters.ipv6),
                ("ts_cleared", counters.tcp_ts_cleared),
                ("win_clamped", counters.tcp_win_rewritten),
                ("packets_seen", counters.packets_seen),
                ("ua_rewritten", counters.ua_rewritten),
                ("fallback_to_nfq", counters.fallback_to_nfq),
                ("ttl_rewritten", counters.ttl_rewritten),
                ("ipid_zeroed", counters.ipid_zeroed),
                ("tcp_ts_cleared", counters.tcp_ts_cleared),
                ("tcp_win_rewritten", counters.tcp_win_rewritten),
                ("quic_blocked", counters.quic_blocked),
            ] {
                assert_eq!(ebpf[key].as_u64(), Some(expected), "{key}");
                assert_eq!(ebpf["counters_u64"][key], expected.to_string(), "{key}");
            }
            for (key, total) in [
                ("packets_seen", 9_007_199_254_741_093_u64),
                ("ua_rewritten", 10),
            ] {
                assert_eq!(stats["totals"][key], total);
                assert_eq!(stats["totals"]["counters_u64"][key], total.to_string());
            }
            assert_eq!(stats["ua_samples"], json!([]));
            assert!(stats.get("samples").is_none());
            assert!(!text.contains("private-user-agent"));
        }
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn inconsistent_tc_sample_is_unknown() {
        let torn = uarf_common::Stats {
            entered: 1,
            ..Default::default()
        };
        let tc = tc_snapshot(Some(torn), Some("lan"), "ingress");
        for (key, _) in torn.counters() {
            assert_eq!(tc.get(key), Some(&Value::Null));
            assert_eq!(tc["counters_u64"].get(key), Some(&Value::Null));
        }
    }

    #[test]
    fn exact_totals_freshness_and_failed_publish() {
        let mut cfg = parse_options(&[]).unwrap();
        let path = std::env::temp_dir().join(format!("snapshot-{}", std::process::id()));
        cfg.stats_file = Some(path.to_str().unwrap().to_owned());
        let mut proof = Readiness::new(&cfg).unwrap();
        proof.bind(10010, (23, 524288));
        proof.bind(10011, (24, 524288));
        proof.publish(&cfg, Phase::Applied).unwrap();
        let q = Arc::new(RuntimeStats::new());
        q.startup_accepted.fetch_add(1, Relaxed);
        q.verdicts_sent.fetch_add(1, Relaxed);
        q.packets_received.fetch_add(1, Relaxed);
        q.ua_rewritten.fetch_add(u64::MAX, Relaxed);
        q.l3_mutated.fetch_add(9_007_199_254_740_993, Relaxed);
        q.ttl_rewritten.fetch_add(4_294_967_297, Relaxed);
        let mut publisher = Publisher {
            config: &cfg,
            sessions: &SessionTable::new(),
            ct: &RuntimeStats::new(),
            queues: &[q],
            seq: 0,
            errors: 0,
        };
        fs::create_dir(&path).unwrap();
        assert!(publisher
            .publish(&proof, tc_snapshot(None, None, ""), State::Running)
            .is_err());
        assert_eq!(publisher.seq, 0);
        fs::remove_dir(&path).unwrap();
        let mut last = 0;
        for seq in 1..=3 {
            let tc = tc_snapshot(None, (seq == 3).then_some("lan"), "ingress");
            publisher
                .publish(
                    &proof,
                    tc,
                    if seq == 2 {
                        State::Stopping
                    } else {
                        State::Running
                    },
                )
                .unwrap();
            let text = fs::read(&path).unwrap();
            assert!(text.len() < 32768);
            let stats: Value = serde_json::from_slice(&text).unwrap();
            assert_eq!(stats["seq"], seq);
            assert_eq!(
                stats["state"],
                if seq == 2 { "stopping" } else { "running" }
            );
            assert_eq!(stats["schema_version"], 2);
            assert_eq!(stats["valid_for_ms"], 6000);
            assert_eq!(stats["export_errors"], 1);
            let stamp = stats["monotonic_ms"].as_u64().unwrap();
            assert!(stamp >= last && stamp >= stats["instance_start_ms"].as_u64().unwrap());
            let published = stats["published_ms"].as_u64().unwrap();
            assert!(stamp <= published && published <= monotonic_ms().unwrap());
            last = stamp;
            let nfq = &stats["nfq"];
            assert_eq!(nfq["packets_seen"], 0);
            assert_eq!(nfq["handler_entries"], 0);
            assert_eq!(nfq["startup_accepted"], 1);
            assert_eq!(nfq["counters_u64"]["ua_rewritten"], u64::MAX.to_string());
            for k in [
                "verdicts_sent",
                "startup_accepted",
                "receive_errors",
                "verdict_errors",
                "ct_overruns",
                "ct_truncated",
                "ct_receive_errors",
                "l3_mutated",
                "ttl_rewritten",
            ] {
                assert_eq!(nfq["counters_u64"][k], nfq[k].as_u64().unwrap().to_string());
            }
            if seq == 3 {
                assert_eq!(stats["ebpf_attached"], true);
                assert_eq!(stats["ebpf_direction"], "ingress");
                assert_eq!(stats["reason"], "map_error");
                assert_eq!(stats["validity"]["counters"], false);
                assert!(stats["ebpf"]["packets_seen"].is_null());
                assert!(stats["ebpf"]["counters_u64"]["packets_seen"].is_null());
                assert!(stats["totals"]["packets_seen"].is_null());
            } else {
                assert_eq!(stats["ebpf_attached"], false);
                assert_eq!(stats["ebpf_direction"], "none");
                assert_eq!(stats["ebpf"]["attached"], false);
                assert_eq!(stats["ebpf"]["packets_seen"], 0);
                assert_eq!(stats["ebpf"]["counters_u64"]["packets_seen"], "0");
            }
        }
        fs::remove_file(path).unwrap();
    }
}
