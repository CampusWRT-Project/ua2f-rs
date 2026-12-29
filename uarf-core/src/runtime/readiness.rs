//! Boot-scoped, worker-confirmed receipts. Traffic evidence is independent.
use crate::{config::Config, runtime::write_stats_atomic};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};

pub fn monotonic_ms() -> io::Result<u64> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is a live writable timespec. CLOCK_BOOTTIME includes suspend.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000)
}

pub enum Phase {
    Preparing,
    Applied,
    Degraded,
    Failed,
    Stopping,
}

pub struct Readiness {
    fields: Value,
    ids: Vec<u16>,
    ports: Vec<u32>,
    grants: Vec<i32>,
    loss: u64,
    applied: bool,
}
impl Readiness {
    // Carry forward only a private receipt for the same boot and role.
    // This value is historical. It cannot by itself satisfy readiness.
    fn previous(cfg: &Config, boot: &str, role: &str) -> Option<u64> {
        let old = super::read_owned_json(cfg.plan.status_file.as_deref()?, 0o077)?;
        if old["owner"] != "ua2f-rs"
            || old["role"] != role
            || old["boot_id"] != boot
            || old["schema_version"] != 1
        {
            return None;
        }
        let last = old["applied_generation"].as_u64()?;
        (last > 0 && last <= cfg.plan.generation?).then_some(last)
    }

    pub fn new(cfg: &Config) -> io::Result<Self> {
        let plan = &cfg.plan;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let instance = fs::read_to_string("/proc/sys/kernel/random/uuid")?
            .trim()
            .replace('-', "");
        let stat = fs::read_to_string("/proc/self/stat")?;
        let ticks = stat
            .rsplit_once(')')
            .and_then(|(_, s)| s.split_whitespace().nth(19))
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(io::ErrorKind::InvalidData)?;
        let role = if plan.role == "standalone" {
            "single"
        } else {
            plan.role.as_str()
        };
        let last = Self::previous(cfg, boot.trim(), role);
        let fields = json!({
            "role":role,
            "boot_id":boot.trim(),"instance_id":instance,"instance_start_ms":monotonic_ms()?,
            "pid":std::process::id(),"start_ticks":ticks,
            "operation_id":plan.operation_id,"desired_generation":plan.generation,"applied_generation":last,
            "owner_generation":null,"topology_generation":null,
            "queue_start":plan.queue_start,"queues":plan.queues,"maxlen":plan.maxlen,
            "rcvbuf_request":plan.rcvbuf_request,"rcvbuf_bytes":plan.rcvbuf_request,
            "ct_rcvbuf_request":crate::budget::CT_REQUEST,"ct_rcvbuf_granted":null,
            "session_limit":plan.session_limit,"shard_cap":plan.shard_cap,"replay_limit":plan.replay_limit,
            "reserve_kib":plan.reserve_kib,"queue_ready":false,
            "ecn_policy":cfg.ecn_policy,"clear_ecn_effective":cfg.pkt_cfg.clear_ecn!=0,
            "effective_ecn_owner":match cfg.ecn_policy.as_str(){"qos_managed"=>"campus-qos","explicit_clear"=>"ua2f-rs",_=>"none"},
            "conflict":false,"tc_ifindex":null,"tc_direction":null,"tc_program_id":null
        });
        Ok(Self {
            fields,
            ids: vec![],
            ports: vec![],
            grants: vec![],
            loss: 0,
            applied: false,
        })
    }

    pub fn listener(&mut self, grant: i32) {
        self.fields["ct_rcvbuf_granted"] = json!(grant);
    }
    #[cfg(feature = "ebpf")]
    pub fn tc(&mut self, fp: &super::ebpf_loader::EbpfFastPath) {
        self.fields["tc_ifindex"] = json!(fp.ifindex);
        self.fields["tc_direction"] = json!(fp.attach_label());
        self.fields["tc_program_id"] = json!(fp.program_id);
    }
    pub fn pressure(&mut self, signal: &crate::budget::Signal) {
        self.fields["pressure"] = json!(signal.state().label());
    }
    pub fn snapshot(&self) -> Value {
        let mut snapshot = self.fields.clone();
        if !self.applied {
            snapshot["operation_id"] = Value::Null;
            snapshot["applied_generation"] = Value::Null;
        }
        snapshot
    }
    pub fn loss(&self) -> u64 {
        self.loss
    }
    pub fn bind(&mut self, id: u16, (port, grant): (u32, i32)) {
        self.ids.push(id);
        self.ports.push(port);
        self.grants.push(grant);
    }

    // Queue files list queue number, port, backlog, copy mode, copy range,
    // kernel drops and userspace drops. Never infer ownership from the PID.
    pub fn queues(&mut self, cfg: &Config) -> io::Result<bool> {
        let text = fs::read_to_string("/proc/net/netfilter/nfnetlink_queue")?;
        self.reconcile_queues(cfg, &text)
    }

    fn reconcile_queues(&mut self, cfg: &Config, text: &str) -> io::Result<bool> {
        self.validate_bindings(cfg)?;
        let mut healthy = true;
        let mut drops = 0;
        for (&id, &port) in self.ids.iter().zip(&self.ports) {
            let mut rows = text
                .lines()
                .map(str::split_whitespace)
                .filter(|row| row.clone().next().and_then(|v| v.parse().ok()) == Some(id));
            let mut row = rows
                .next()
                .ok_or_else(|| io::Error::other("queue disappeared"))?
                .skip(1);
            let mut number = || {
                row.next()
                    .and_then(|v| v.parse::<u32>().ok())
                    .ok_or(io::ErrorKind::InvalidData)
            };
            if number()? != port || rows.next().is_some() {
                return Err(io::Error::other("queue owner changed"));
            }
            healthy &= number()? < cfg.plan.maxlen;
            if number()? != 2 || number()? != crate::netlink::MAX_PACKET_COPY {
                return Err(io::Error::other("queue copy mode mismatch"));
            }
            drops += u64::from(number()?) + u64::from(number()?);
        }
        healthy &= drops == self.loss;
        self.loss = drops;
        Ok(healthy)
    }

    fn validate_bindings(&self, cfg: &Config) -> io::Result<()> {
        if self.ids.len() != usize::from(cfg.plan.queues)
            || self
                .ids
                .iter()
                .copied()
                .ne(cfg.plan.queue_start..=cfg.plan.queue_start + (cfg.plan.queues - 1))
            || self.ports.contains(&0)
            || self
                .grants
                .iter()
                .any(|&n| n != 2 * cfg.plan.rcvbuf_request)
        {
            return Err(io::Error::other("unverified role binding"));
        }
        Ok(())
    }

    fn effective_digest(fields: &Value) -> String {
        let mut effective = fields.clone();
        for name in [
            "boot_id",
            "instance_id",
            "instance_start_ms",
            "pressure",
            "pid",
            "start_ticks",
            "operation_id",
            "desired_generation",
            "applied_generation",
        ] {
            if let Some(map) = effective.as_object_mut() {
                map.remove(name);
            }
        }
        format!("{:x}", Sha256::digest(effective.to_string()))
    }

    pub fn publish(&mut self, cfg: &Config, phase: Phase) -> io::Result<()> {
        let (phase, workers, links) = match phase {
            Phase::Preparing => ("preparing", false, false),
            Phase::Applied => ("applied", true, true),
            Phase::Degraded => ("failed", true, false),
            Phase::Failed => ("failed", false, false),
            Phase::Stopping => ("stopping", false, false),
        };
        let queues = workers;
        let ready = workers && links;
        if ready {
            self.validate_bindings(cfg)?;
        }
        let fields = &mut self.fields;
        fields["queue_ids"] = json!(self.ids);
        fields["port_ids"] = json!(self.ports);
        fields["rcvbuf_granted"] = json!(self.grants);
        fields["queue_ready"] = json!(queues && workers);
        if ready {
            fields["applied_generation"] = json!(cfg.plan.generation);
            self.applied = true;
        }
        let Some(path) = &cfg.plan.status_file else {
            return Ok(());
        };
        let mut status = fields.clone();
        let now = monotonic_ms()?;
        let digest = ready.then(|| Self::effective_digest(fields));
        let extra = json!({"schema_version":1,"owner":"ua2f-rs","phase":phase,"ready":ready,
            "request_id":null,"base_generation":null,"accepted":true,"degraded":!links,
            "checks":{"workers":workers,"queues":queues,"links":links,"ecn":links && workers},
            "monotonic_ms":now,"verified_ms":ready.then_some(now),"effective_digest":digest,
            "traffic_verified":false,"traffic_evidence_id":null,"code":if ready{"ok"}else{phase},
            "field":null,"retryable":!ready,"retry_after_s":if ready{0}else{1}});
        status
            .as_object_mut()
            .ok_or(io::ErrorKind::InvalidData)?
            .extend(extra.as_object().ok_or(io::ErrorKind::InvalidData)?.clone());
        let bytes = status.to_string();
        if bytes.len() > 4096 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        write_stats_atomic(Path::new(path), &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_options;
    #[test]
    fn counterfeit_queue_owners_and_short_grants_never_qualify() {
        let cfg = parse_options(&["-n".into(), "1".into()]).unwrap();
        let mut proof = Readiness::new(&cfg).unwrap();
        proof.bind(10010, (456, 262144));
        let row = "10010 456 0 2 65531 0 0 1 1\n";
        assert!(proof.reconcile_queues(&cfg, row).is_err());
        proof.grants[0] = 524288;
        assert!(proof.reconcile_queues(&cfg, &row.repeat(2)).is_err());
        assert!(proof
            .reconcile_queues(&cfg, &row.replace("456", "999"))
            .is_err());
        assert!(proof.reconcile_queues(&cfg, row).unwrap());
        assert!(!proof
            .reconcile_queues(&cfg, &row.replace(" 0 2 ", " 256 2 "))
            .unwrap());
    }
    #[test]
    fn pending_failure_retains_history_without_approving_new_generation() {
        let path = std::env::temp_dir().join(format!("uarf-receipt-{}", std::process::id()));
        let mut cfg = parse_options(&[
            "--generation".into(),
            "1".into(),
            "--operation-id".into(),
            "0".repeat(32),
            "--status-file".into(),
            path.to_string_lossy().into_owned(),
        ])
        .unwrap();
        let mut proof = Readiness::new(&cfg).unwrap();
        assert!(proof.publish(&cfg, Phase::Applied).is_err());
        proof.bind(10010, (123, 524288));
        proof.bind(10011, (456, 524288));
        proof.publish(&cfg, Phase::Applied).unwrap();
        cfg.plan.generation = Some(2);
        cfg.plan.operation_id = Some("1".repeat(32));
        let mut next = Readiness::new(&cfg).unwrap();
        for phase in [Phase::Preparing, Phase::Failed] {
            next.publish(&cfg, phase).unwrap();
            let doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(doc["applied_generation"], 1);
            assert_eq!(doc["desired_generation"], 2);
            assert_eq!(doc["ready"], false);
            assert!(next.snapshot()["applied_generation"].is_null());
            assert!(next.snapshot()["operation_id"].is_null());
        }
        fs::remove_file(path).unwrap();
    }
}
