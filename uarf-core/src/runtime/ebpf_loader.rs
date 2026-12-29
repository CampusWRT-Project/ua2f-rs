use std::fs;
use std::path::Path;

use aya::maps::{Map, PerCpuArray};
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::util::nr_cpus;
use aya::{Ebpf, EbpfLoader};
use sha2::{Digest, Sha256};
use uarf_common::{PacketConfig, Stats, UARF_EBPF_ABI_VERSION};

// Bind the release pair before Aya allocates any maps. This also authenticates
// the classifier, endianness, definition words and field order as one object.
const ELF_SHA256: &str = "31506c8374c4f0ccd146efd967b6c60c4a6772928e3ca1a39a58ae49a4c976d7";
const MAPS: [(&str, usize); 3] = [
    ("PKT_CONFIG", size_of::<PacketConfig>()),
    ("SCRATCH", 264),
    ("STATS", size_of::<Stats>()),
];

pub(crate) fn verify_object(bytes: &[u8]) -> Result<(), String> {
    if cfg!(target_endian = "big") || format!("{:x}", Sha256::digest(bytes)) != ELF_SHA256 {
        return Err(format!("eBPF ABI v{UARF_EBPF_ABI_VERSION} object mismatch"));
    }
    Ok(())
}

fn check_maps(bpf: &Ebpf, ncpus: usize) -> Result<(), String> {
    if bpf.maps().count() != MAPS.len() || ncpus == 0 {
        return Err("unexpected eBPF map set or CPU count".into());
    }
    for (name, bytes) in MAPS {
        let Some(Map::PerCpuArray(map)) = bpf.map(name) else {
            return Err(format!("missing or invalid {name} per-CPU array"));
        };
        let info = map.info().map_err(|e| format!("{name} info: {e}"))?;
        if info.key_size() != 4
            || info.value_size() as usize != bytes
            || info.max_entries() != 1
            || info.map_flags() != 0
        {
            return Err(format!("{name} map ABI mismatch"));
        }
    }
    let stats = PerCpuArray::<_, Stats>::try_from(bpf.map("STATS").ok_or("STATS missing")?)
        .map_err(|e| format!("STATS cast: {e}"))?
        .get(&0, 0)
        .map_err(|e| format!("STATS readback: {e}"))?;
    if stats.len() != ncpus || stats.iter().any(|s| *s != Stats::default()) {
        return Err("expected fresh STATS slots before attach".into());
    }
    Ok(())
}

pub struct EbpfFastPath {
    bpf: Ebpf,
    iface: String,
    attach_type: TcAttachType,
    pub ifindex: u32,
    pub program_id: u32,
}

impl EbpfFastPath {
    pub fn load_and_attach(
        obj_path: &Path,
        iface: &str,
        direction: &str,
        mut pkt_cfg: PacketConfig,
    ) -> Result<Self, String> {
        let read_index = || {
            fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
        };
        let ifindex = read_index().ok_or("missing TC interface")?;
        let bytes = fs::read(obj_path)
            .map_err(|e| format!("failed to read eBPF object {}: {e}", obj_path.display()))?;
        verify_object(&bytes)?;
        let mut loader = EbpfLoader::new();
        loader.btf(None);
        let mut bpf = loader
            .load(&bytes)
            .map_err(|e| format!("failed to load eBPF ELF into kernel: {e}"))?;
        drop(loader);
        drop(bytes);
        #[cfg(target_env = "gnu")]
        // SAFETY: glibc accepts a zero retention size and manages its own allocator locks.
        unsafe {
            libc::malloc_trim(0);
        }

        let ncpus = nr_cpus().map_err(|(_, e)| format!("nr_cpus failed: {e}"))?;
        check_maps(&bpf, ncpus)?;
        pkt_cfg.is_ingress = if direction == "egress" { 0 } else { 1 };
        {
            let m = bpf.map_mut("PKT_CONFIG").ok_or("PKT_CONFIG missing")?;
            let per_cpu_cfg = aya::maps::PerCpuValues::try_from(vec![pkt_cfg; ncpus])
                .map_err(|e| format!("PKT_CONFIG PerCpuValues init failed: {e}"))?;
            let mut cfg_map: PerCpuArray<_, PacketConfig> = m
                .try_into()
                .map_err(|e| format!("PKT_CONFIG map cast failed: {e}"))?;
            cfg_map
                .set(0, per_cpu_cfg, 0)
                .map_err(|e| format!("PKT_CONFIG map set failed: {e}"))?;
            let granted = cfg_map.get(&0, 0).map_err(|e| e.to_string())?;
            if granted.len() != ncpus || granted.iter().any(|v| *v != pkt_cfg) {
                return Err("PKT_CONFIG readback mismatch".into());
            }
        }

        // TCX can still attach without clsact. Preserve the diagnostic for older kernels.
        if let Err(err) = tc::qdisc_add_clsact(iface) {
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                eprintln!("[uarf-core] cannot create clsact on {iface}: {err}");
            }
        }

        let attach_type = match direction {
            "egress" => TcAttachType::Egress,
            _ => TcAttachType::Ingress,
        };

        let prog: &mut SchedClassifier = bpf
            .program_mut("uarf_tc_fastpath")
            .ok_or_else(|| "program uarf_tc_fastpath not found".to_string())?
            .try_into()
            .map_err(|e| format!("program cast to SchedClassifier failed: {e}"))?;
        prog.load()
            .map_err(|e| format!("eBPF verifier rejected uarf_tc_fastpath: {e}"))?;
        prog.attach(iface, attach_type)
            .map_err(|e| format!("failed to attach TC {direction} on {iface}: {e}"))?;

        let program_id = prog.info().map_err(|e| e.to_string())?.id();
        let attached = Self {
            ifindex,
            program_id,
            bpf,
            iface: iface.to_string(),
            attach_type,
        };
        if !attached.verified() {
            return Err("TC program readback mismatch".into());
        }
        Ok(attached)
    }

    pub fn verified(&self) -> bool {
        let index = fs::read_to_string(format!("/sys/class/net/{}/ifindex", self.iface))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        if index != Some(self.ifindex) {
            return false;
        }
        if let Ok((_, programs)) = SchedClassifier::query_tcx(&self.iface, self.attach_type) {
            if programs.iter().any(|p| p.id() == self.program_id) {
                return true;
            }
        }
        // Older kernels have classic classifiers only. Check the numeric
        // program ID on the intended hook, never just the display name.
        std::process::Command::new("tc")
            .args(["filter", "show", "dev", &self.iface, self.attach_label()])
            .output()
            .is_ok_and(|o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout).lines().any(|line| {
                        let mut words = line.split_whitespace();
                        words.any(|s| s == "id")
                            && words.next().and_then(|v| v.parse::<u32>().ok())
                                == Some(self.program_id)
                    })
            })
    }

    pub fn read_stats(&self) -> Option<Stats> {
        let map = self.bpf.map("STATS")?;
        let array = PerCpuArray::<_, Stats>::try_from(map).ok()?;
        // A copy can race the entry/terminal stores. Retry a torn sample
        // without repairing totals or reporting fabricated healthy zeroes.
        for _ in 0..3 {
            let vals = array.get(&0, 0).ok()?;
            if vals.is_empty() || vals.iter().any(|cpu| !cpu.conserved()) {
                continue;
            }
            let mut total = Stats::default();
            for cpu in vals.iter() {
                total.accumulate(cpu)?;
            }
            return Some(total);
        }
        None
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }

    pub fn attach_label(&self) -> &'static str {
        match self.attach_type {
            TcAttachType::Egress => "egress",
            TcAttachType::Ingress => "ingress",
            _ => "tc",
        }
    }
}
