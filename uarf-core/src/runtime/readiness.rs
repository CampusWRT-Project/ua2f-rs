//! Boot-scoped, worker-confirmed receipts. Traffic evidence is independent.
use crate::{
    config::Config,
    netlink::Subscription,
    queue_stats::{Progress, RuntimeStats},
    runtime::write_stats_atomic,
};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::{fs, io, path::Path};

// The enforced wire limits also bound mandatory replacements, even when
// counters grow between the status and stats publication ticks.
const STATUS_LIMIT: usize = 4096;
pub const STATS_LIMIT: usize = 32768;

fn directory(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

struct Space {
    unit: u128,
    blocks: u128,
    inodes: u128,
}

impl Space {
    // Existing files already count against availability. Each atomic rename
    // needs a new inode, a block-rounded payload and room for directory growth.
    fn reserve(&mut self, bytes: usize) -> bool {
        if self.unit == 0 || self.inodes == 0 {
            return false;
        }
        let needed = (bytes as u128).div_ceil(self.unit) + 1;
        if needed > self.blocks {
            return false;
        }
        self.blocks -= needed;
        self.inodes -= 1;
        true
    }
}

fn detail_fits(cfg: &Config, path: &Path, bytes: usize) -> io::Result<bool> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let parent = directory(path);
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_PATH)
        .open(parent)?;
    let device = dir.metadata()?.dev();
    let mut buf = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: dir owns a live descriptor and buf is one writable statvfs.
    if unsafe { libc::fstatvfs(dir.as_raw_fd(), buf.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatvfs initialized the entire result on success.
    let v = unsafe { buf.assume_init() };
    let space = Space {
        unit: v.f_frsize.into(),
        blocks: v.f_bavail.into(),
        inodes: v.f_favail.into(),
    };
    can_stage(cfg, space, bytes, |other| {
        Ok(other == parent || fs::metadata(other)?.dev() == device)
    })
}

fn can_stage(
    cfg: &Config,
    mut space: Space,
    bytes: usize,
    same_mount: impl Fn(&Path) -> io::Result<bool>,
) -> io::Result<bool> {
    for (target, limit) in [
        (cfg.plan.status_file.as_deref(), STATUS_LIMIT),
        (cfg.stats_file.as_deref(), STATS_LIMIT),
    ] {
        if let Some(target) = target {
            let other = directory(Path::new(target));
            if same_mount(other)? && !space.reserve(limit) {
                return Ok(false);
            }
        }
    }
    // Leave the entire simultaneous mandatory set free while staging detail.
    Ok(space.reserve(bytes))
}

pub fn publish_json(
    cfg: &Config,
    path: &Path,
    limit: usize,
    mut doc: Value,
    compact: impl FnOnce(&mut Value),
) -> io::Result<()> {
    doc["publication_tight"] = false.into();
    let full = doc.to_string();
    if full.len() <= limit && detail_fits(cfg, path, full.len()).unwrap_or(false) {
        match write_stats_atomic(path, &full) {
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {}
            result => return result,
        }
    }
    // A competing writer can consume the sampled space. Retry just the
    // mandatory fields with the original sample's timestamp and sequence.
    doc["publication_tight"] = true.into();
    compact(&mut doc);
    let required = doc.to_string();
    if required.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    write_stats_atomic(path, &required)
}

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
    progress: Vec<Progress>,
    subscription: Subscription,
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
            progress: Vec::with_capacity(plan.queues.into()),
            subscription: Subscription::default(),
            applied: false,
        })
    }

    pub fn listener(&mut self, state: Subscription) -> bool {
        let changed = self.subscription.grant != state.grant
            || self.subscription.generation != state.generation;
        self.subscription = state;
        self.fields["ct_rcvbuf_granted"] = json!(state.grant);
        changed
    }
    pub fn retirements(&self, total: &mut Value) -> Value {
        self.subscription.total.export(total);
        let mut window = json!({});
        self.subscription.window.export(&mut window);
        window
    }
    pub fn stalled(&self) -> bool {
        self.progress.iter().any(|q| q.stalled)
    }
    pub fn warning(&self) -> bool {
        self.progress.iter().any(Progress::warning)
    }

    fn evidence(&self, out: &mut Value) {
        out["ct_connected"] = self.subscription.grant.is_some().into();
        out["ct_last_recovery_ms"] = json!(self.subscription.last_recovery_ms);
        out["ct_subscription"] = self.subscription.generation.into();
        out["backlog_warning"] = self.warning().into();
        out["stalled_queue"] = json!(self
            .ids
            .iter()
            .zip(&self.progress)
            .find(|(_, q)| q.stalled)
            .map(|(id, q)| q.describe(*id)));
    }
    fn queue_details(&self, out: &mut Value) {
        out["queue_progress"] = Value::Array(
            self.ids
                .iter()
                .zip(&self.progress)
                .map(|(id, q)| q.describe(*id))
                .collect(),
        );
    }
    #[cfg(feature = "ebpf")]
    pub fn tc(&mut self, fp: &super::ebpf_loader::EbpfFastPath) {
        self.fields["tc_abi_version"] = json!(uarf_common::UARF_EBPF_ABI_VERSION);
        self.fields["tc_ifindex"] = json!(fp.ifindex);
        self.fields["tc_direction"] = json!(fp.attach_label());
        self.fields["tc_program_id"] = json!(fp.program_id);
    }
    pub fn pressure(&mut self, signal: &crate::budget::Signal) {
        self.fields["pressure"] = json!(signal.state().label());
    }
    pub fn snapshot(&self) -> Value {
        let mut snapshot = self.fields.clone();
        self.evidence(&mut snapshot);
        self.queue_details(&mut snapshot);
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
        self.progress.push(Progress::default());
    }

    // Queue files list queue number, port, backlog, copy mode, copy range,
    // kernel drops and userspace drops. Never infer ownership from the PID.
    pub fn queues(
        &mut self,
        cfg: &Config,
        stats: &[std::sync::Arc<RuntimeStats>],
    ) -> io::Result<bool> {
        let text = fs::read_to_string("/proc/net/netfilter/nfnetlink_queue")?;
        self.reconcile_queues(cfg, &text, stats, monotonic_ms()?)
    }

    fn reconcile_queues(
        &mut self,
        cfg: &Config,
        text: &str,
        stats: &[std::sync::Arc<RuntimeStats>],
        now: u64,
    ) -> io::Result<bool> {
        self.validate_bindings(cfg)?;
        let mut healthy = true;
        let mut drops = 0;
        for (i, (&id, &port)) in self.ids.iter().zip(&self.ports).enumerate() {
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
            let depth = number()?;
            healthy &= depth < cfg.plan.maxlen;
            if number()? != 2 || number()? != crate::netlink::MAX_PACKET_COPY {
                return Err(io::Error::other("queue copy mode mismatch"));
            }
            drops += u64::from(number()?) + u64::from(number()?);
            self.progress[i].sample(
                now,
                port,
                depth,
                cfg.plan.maxlen,
                stats.get(i).and_then(|s| s.reading()),
            );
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
        let workers = workers && !self.stalled();
        let phase = if queues && !workers { "failed" } else { phase };
        let ready = workers && links;
        if ready {
            self.validate_bindings(cfg)?;
        }
        let mut fields = self.fields.clone();
        fields["queue_ids"] = json!(self.ids);
        fields["port_ids"] = json!(self.ports);
        fields["rcvbuf_granted"] = json!(self.grants);
        fields["queue_ready"] = json!(queues && workers);
        if ready {
            fields["applied_generation"] = json!(cfg.plan.generation);
        }
        let Some(path) = &cfg.plan.status_file else {
            self.fields = fields;
            self.applied |= ready;
            return Ok(());
        };
        let mut status = fields.clone();
        let now = monotonic_ms()?;
        let digest = ready.then(|| Self::effective_digest(&fields));
        self.evidence(&mut status);
        self.queue_details(&mut status);
        let extra = json!({"schema_version":1,"owner":"ua2f-rs","phase":phase,"ready":ready,
            "request_id":null,"base_generation":null,"accepted":true,"degraded":!links || (queues && !workers),
            "checks":{"workers":workers,"queues":queues,"links":links,"ecn":links && workers},
            "monotonic_ms":now,"verified_ms":ready.then_some(now),"effective_digest":digest,
            "traffic_verified":false,"traffic_evidence_id":null,"code":if ready{"ok"}else{phase},
            "field":null,"retryable":!ready,"retry_after_s":if ready{0}else{1}});
        status
            .as_object_mut()
            .ok_or(io::ErrorKind::InvalidData)?
            .extend(extra.as_object().ok_or(io::ErrorKind::InvalidData)?.clone());
        publish_json(cfg, Path::new(path), STATUS_LIMIT, status, |status| {
            status["queue_progress"] = Value::Null;
        })?;
        // A failed replacement cannot establish an applied generation for
        // a later failure receipt or stats snapshot.
        self.fields = fields;
        self.applied |= ready;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_options;

    #[test]
    fn detail_reserves_only_the_replacements_on_its_mount() {
        let mut cfg = parse_options(&[]).unwrap();
        cfg.plan.status_file = Some("receipts/status".into());
        cfg.stats_file = Some("telemetry/stats".into());
        // A 4097-byte detail needs two data blocks and directory growth.
        // Status needs two blocks, stats nine. Each replacement needs one inode.
        let fits = |blocks, inodes, mount: Option<&str>| {
            let space = Space {
                unit: 4096,
                blocks,
                inodes,
            };
            can_stage(&cfg, space, 4097, |dir| {
                Ok(mount.is_none_or(|name| dir == Path::new(name)))
            })
            .unwrap()
        };
        for (mount, blocks, inodes) in [
            (None, 14, 3),
            (Some("receipts"), 5, 2),
            (Some("telemetry"), 12, 2),
        ] {
            assert!(fits(blocks, inodes, mount));
            assert!(!fits(blocks - 1, inodes, mount));
            assert!(!fits(blocks, inodes - 1, mount));
        }
        cfg.stats_file = None;
        let space = Space {
            unit: 65536,
            blocks: 4,
            inodes: 2,
        };
        assert!(can_stage(&cfg, space, 100, |_| Ok(true)).unwrap());
    }

    #[test]
    fn failed_status_replacement_does_not_commit_readiness_to_stats() {
        let dir = std::env::temp_dir().join(format!("uarf-status-dir-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let mut cfg = parse_options(&[]).unwrap();
        cfg.plan.status_file = Some(dir.to_string_lossy().into_owned());
        cfg.plan.generation = Some(7);
        cfg.plan.operation_id = Some("a".repeat(32));
        let mut proof = Readiness::new(&cfg).unwrap();
        proof.bind(10010, (123, 524288));
        proof.bind(10011, (456, 524288));
        assert!(proof.publish(&cfg, Phase::Applied).is_err());
        assert_eq!(proof.snapshot()["queue_ready"], false);
        assert!(proof.snapshot()["applied_generation"].is_null());
        fs::remove_dir(&dir).unwrap();
        proof.publish(&cfg, Phase::Failed).unwrap();
        let status: Value = serde_json::from_slice(&fs::read(&dir).unwrap()).unwrap();
        assert!(status["applied_generation"].is_null());
        assert!(status["verified_ms"].is_null());
        fs::remove_file(dir).unwrap();
    }

    #[test]
    fn counterfeit_queue_owners_and_short_grants_never_qualify() {
        let cfg = parse_options(&["-n".into(), "1".into()]).unwrap();
        let mut proof = Readiness::new(&cfg).unwrap();
        proof.bind(10010, (456, 262144));
        let row = "10010 456 0 2 65531 0 0 1 1\n";
        assert!(proof.reconcile_queues(&cfg, row, &[], 0).is_err());
        proof.grants[0] = 524288;
        assert!(proof
            .reconcile_queues(&cfg, &row.repeat(2), &[], 0)
            .is_err());
        assert!(proof
            .reconcile_queues(&cfg, &row.replace("456", "999"), &[], 0)
            .is_err());
        assert!(proof.reconcile_queues(&cfg, row, &[], 0).unwrap());
        assert!(!proof
            .reconcile_queues(&cfg, &row.replace(" 0 2 ", " 256 2 "), &[], 0)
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
