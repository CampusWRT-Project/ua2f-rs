//! Guard allocates the aggregate. Each process can consume only its own grant.
use crate::tcp_stream::REPLAY_BYTES_PER_STREAM;
use serde_json::Value;
use std::fs;
use std::sync::atomic::{AtomicU8, Ordering};

pub const SHARDS: usize = 16;
pub const CT_REQUEST: i32 = 256 * 1024;
#[derive(Clone)]
pub struct ResourcePlan {
    pub role: String,
    pub queue_start: u16,
    pub queues: u16,
    pub maxlen: u32,
    pub rcvbuf_request: i32,
    pub session_limit: usize,
    pub shard_cap: usize,
    pub replay_limit: usize,
    pub reserve_kib: u64,
    pub generation: Option<u64>,
    pub operation_id: Option<String>,
    pub status_file: Option<String>,
}
impl Default for ResourcePlan {
    fn default() -> Self {
        Self {
            role: "standalone".into(),
            queue_start: uarf_common::DEFAULT_QUEUE_START,
            queues: 2,
            maxlen: 256,
            rcvbuf_request: 262144,
            session_limit: 2048,
            shard_cap: 128,
            replay_limit: 2048 * REPLAY_BYTES_PER_STREAM,
            reserve_kib: 16384,
            generation: None,
            operation_id: None,
            status_file: None,
        }
    }
}

impl ResourcePlan {
    // Ignore unrelated grants. A matching dual grant must describe exactly
    // this allocation and one peer, even when the roles are in reverse order.
    pub fn budget_peer(
        &self,
        budget: &Value,
        boot: &str,
    ) -> Result<Option<(u16, u16)>, &'static str> {
        if budget["schema_version"] != 1
            || boot.is_empty()
            || budget["boot_id"] != boot
            || self
                .operation_id
                .as_deref()
                .is_none_or(|id| budget["operation_id"] != id)
            || self
                .generation
                .is_none_or(|n| budget["desired_generation"] != n)
        {
            return Ok(None);
        }
        let invalid = "invalid dual queue grant";
        let roles = budget["roles"].as_array().ok_or(invalid)?;
        let [a, b] = roles.as_slice() else {
            return Err(invalid);
        };
        let (local, peer) = if a["role"] == self.role {
            (a, b)
        } else {
            (b, a)
        };
        let opposite = if self.role == "pc" { "mb" } else { "pc" };
        if local["role"] != self.role
            || local["queue_start"] != self.queue_start
            || local["queues"] != self.queues
            || peer["role"] != opposite
        {
            return Err(invalid);
        }
        let number = |key: &str| {
            peer[key]
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or(invalid)
        };
        Ok(Some((number("queue_start")?, number("queues")?)))
    }

    pub fn validate(&mut self, peer: Option<(u16, u16)>) -> Result<(), &'static str> {
        let dual = match self.role.as_str() {
            "single" | "standalone" => false,
            "pc" | "mb" => true,
            _ => return Err("invalid role"),
        };
        let scale = match self.reserve_kib {
            16384..=32767 => 1,
            32768..=65535 => 2,
            65536..=524288 => 4,
            _ => return Err("invalid board reserve"),
        };
        let roles = if dual { 2 } else { 1 };
        let workers = if dual {
            scale.min(2)
        } else if scale == 4 {
            4
        } else {
            2
        };
        if self.queues == 0
            || usize::from(self.queues) > workers
            || self.queue_start.checked_add(self.queues - 1).is_none()
            || !(1..=256 * scale as u32).contains(&self.maxlen)
            || !(131072..=262144 * scale as i32).contains(&self.rcvbuf_request)
        {
            return Err("queue range or socket exceeds role grant");
        }
        if dual {
            let default = if self.role == "pc" { 10020 } else { 10010 };
            let (start, count) = peer.unwrap_or((default, workers as u16));
            if count == 0 || usize::from(count) > workers {
                return Err("invalid peer queue count");
            }
            let end = start
                .checked_add(count - 1)
                .ok_or("invalid peer queue range")?;
            if self.queue_start <= end && start <= self.queue_start + (self.queues - 1) {
                return Err("conflicting dual queue ownership");
            }
        } else if peer.is_some() {
            return Err("peer queues require a dual role");
        }
        if !(1..=128 * scale / roles).contains(&self.shard_cap)
            || !(1..=SHARDS * self.shard_cap).contains(&self.session_limit)
        {
            return Err("invalid session or shard grant");
        }
        self.replay_limit = self
            .session_limit
            .checked_mul(REPLAY_BYTES_PER_STREAM)
            .ok_or("replay overflow")?;
        if self.operation_id.is_some() != self.generation.is_some()
            || self.generation == Some(0)
            || self.operation_id.as_ref().is_some_and(|id| {
                id.len() != 32
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            || self.role != "standalone"
                && (self.status_file.is_none() || self.generation.is_none())
        {
            return Err("missing or invalid operation identity");
        }
        Ok(())
    }

    pub fn preflight(&self) -> std::io::Result<()> {
        let roles = if matches!(self.role.as_str(), "pc" | "mb") {
            2
        } else {
            1
        };
        if usize::from(self.queues) * roles > std::thread::available_parallelism()?.get() {
            return Err(std::io::Error::other("insufficient CPUs for queue grant"));
        }
        let available =
            available_kib().ok_or_else(|| std::io::Error::other("MemAvailable unavailable"))?;
        let charge = if self.reserve_kib >= 65536 {
            81920
        } else if self.reserve_kib >= 32768 {
            40960
        } else {
            20480
        };
        if available < self.reserve_kib + charge / roles as u64 {
            return Err(std::io::Error::other("insufficient board headroom"));
        }
        Ok(())
    }
}

pub fn available_kib() -> Option<u64> {
    fs::read_to_string("/proc/meminfo")
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix("MemAvailable:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Pressure {
    #[default]
    Normal,
    Conserve,
    Critical,
    Recovering,
}
impl Pressure {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Conserve => "conserve",
            Self::Critical => "critical",
            Self::Recovering => "recovering",
        }
    }
}
pub enum Grant {
    Available,
    Full,
}
#[derive(Default)]
pub struct Controller {
    state: Pressure,
    low: u8,
    good: u8,
}
#[derive(Default)]
pub struct Signal(AtomicU8);
const MISSING: u8 = 4;
const HARD: u8 = 8;
impl Signal {
    pub fn state(&self) -> Pressure {
        let bits = self.0.load(Ordering::Acquire);
        if bits & HARD != 0 {
            return Pressure::Critical;
        }
        match bits & 3 {
            0 => Pressure::Normal,
            1 => Pressure::Conserve,
            2 => Pressure::Critical,
            _ => Pressure::Recovering,
        }
    }
    pub fn exhausted(&self) {
        self.0.fetch_or(HARD, Ordering::Release);
    }
    pub fn open(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }
    pub fn reason(&self) -> &'static str {
        match self.0.load(Ordering::Acquire) {
            n if n & HARD != 0 => "hard_grant",
            n if n & MISSING != 0 => "sensor_missing",
            n if n & 16 != 0 => "backlog",
            0 => "ok",
            3 => "recovering",
            _ => "memory",
        }
    }
}
impl Controller {
    pub fn sample(
        &mut self,
        signal: &Signal,
        available: Option<u64>,
        reserve: u64,
        healthy: Option<bool>,
        grant: Grant,
    ) {
        use Pressure::*;
        let full = matches!(grant, Grant::Full);
        let previous = signal.0.load(Ordering::Acquire);
        let mut flags = 0;
        if previous & HARD != 0 {
            self.state = Critical;
            self.good = 0;
        }
        if full || available.is_some_and(|a| a < reserve) {
            self.state = Critical;
            self.low = 0;
            self.good = 0;
            if full {
                flags = HARD;
            }
        } else if let (Some(a), Some(backlog_ok)) = (available, healthy) {
            if !backlog_ok {
                flags = 16
            }
            if a >= 2 * reserve && backlog_ok {
                self.low = 0;
                self.good = self.good.saturating_add(1);
                if self.good >= 10 {
                    self.state = Normal
                } else if self.state != Normal {
                    self.state = Recovering
                }
            } else {
                self.good = 0;
                self.low = if a < reserve + reserve / 2 || !backlog_ok {
                    self.low.saturating_add(1)
                } else {
                    0
                };
                if self.state == Recovering || self.low >= 3 && self.state == Normal {
                    self.state = Conserve;
                }
            }
        } else {
            self.low = 0;
            self.good = 0;
            flags = MISSING;
        }
        // Preserve a concurrent worker's exhaustion event until the next tick.
        let value = self.state as u8 | flags;
        if signal
            .0
            .compare_exchange(previous, value, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.state = Critical;
        }
    }
}

// A leading indicator only. Never consumed by Controller or Signal.
#[derive(Default)]
pub struct Backlog {
    depths: [u32; 5],
    count: u8,
    rising: u8,
}
impl Backlog {
    pub fn sample(&mut self, depth: u32, limit: u32, delta: u64) {
        if depth == 0 || delta == 0 {
            *self = Self::default();
            return;
        }
        let draining = depth < self.depths[4];
        self.depths.rotate_left(1);
        self.depths[4] = depth.min(limit);
        self.count = self.count.saturating_add(1);
        // 10 * (mean2 - mean5), in queue slots. Grants cap limit at 1024.
        let recent = 5 * (self.depths[3] + self.depths[4]);
        let prior = 2 * self.depths.iter().sum::<u32>();
        self.rising = if !draining
            && self.count >= 5
            && depth >= (limit * 3).div_ceil(5)
            && recent >= prior + limit
        {
            self.rising.saturating_add(1)
        } else {
            0
        };
    }
    pub fn warning(&self) -> bool {
        self.rising >= 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dual_ranges_allow_adjacency_and_reject_overlap_from_either_side() {
        for (role, start) in [("pc", 10020), ("mb", 10010)] {
            let mut plan = ResourcePlan {
                role: role.into(),
                queue_start: start,
                reserve_kib: 32768,
                generation: Some(42),
                operation_id: Some("a".repeat(32)),
                status_file: Some("/tmp/receipt".into()),
                ..Default::default()
            };
            let conflict = Err("conflicting dual queue ownership");
            assert_eq!(plan.validate(None), conflict);
            for offset in [start - 1, start, start + 1] {
                assert_eq!(plan.validate(Some((offset, 2))), conflict);
            }
            for offset in [start - 2, start + 2, 10030, 65534] {
                assert_eq!(plan.validate(Some((offset, 2))), Ok(()));
            }
        }
    }

    #[test]
    fn guard_allocations_are_bound_to_boot_operation_generation_and_local_range() {
        let mut plan = ResourcePlan {
            role: "pc".into(),
            queue_start: 10020,
            reserve_kib: 32768,
            generation: Some(42),
            operation_id: Some("a".repeat(32)),
            status_file: Some("/tmp/pc".into()),
            ..Default::default()
        };
        let mut grant = json!({
            "schema_version": 1, "boot_id": "boot", "operation_id": plan.operation_id,
            "desired_generation": 42, "roles": [
                {"role":"pc", "queue_start":10020, "queues":2},
                {"role":"mb", "queue_start":10030, "queues":2}
            ]
        });
        let peer = plan.budget_peer(&grant, "boot").unwrap();
        assert_eq!(peer, Some((10030, 2)));
        assert_eq!(plan.validate(peer), Ok(()));
        for (key, wrong) in [
            ("schema_version", json!(2)),
            ("boot_id", json!("stale")),
            ("operation_id", json!("b".repeat(32))),
            ("desired_generation", json!(41)),
        ] {
            let mut stale = grant.clone();
            stale[key] = wrong;
            assert_eq!(plan.budget_peer(&stale, "boot"), Ok(None));
        }
        plan.role = "mb".into();
        plan.queue_start = 10030;
        assert_eq!(plan.budget_peer(&grant, "boot"), Ok(Some((10020, 2))));
        grant["roles"][0]["queue_start"] = json!(10029);
        let peer = plan.budget_peer(&grant, "boot").unwrap();
        assert_eq!(plan.validate(peer), Err("conflicting dual queue ownership"));
        for bad in [json!(65536), json!(-1), json!("10020"), Value::Null] {
            grant["roles"][0]["queue_start"] = bad;
            assert!(plan.budget_peer(&grant, "boot").is_err());
        }
        grant["roles"][0]["queue_start"] = json!(10020);
        grant["roles"][1]["queues"] = json!(1);
        assert!(plan.budget_peer(&grant, "boot").is_err());
        grant["roles"][1]["queues"] = json!(2);
        grant["roles"][0]["role"] = json!("mb");
        assert!(plan.budget_peer(&grant, "boot").is_err());
    }
}
