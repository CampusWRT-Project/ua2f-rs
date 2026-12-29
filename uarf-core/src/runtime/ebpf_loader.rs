use std::fs;
use std::path::Path;

use aya::maps::PerCpuArray;
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::util::nr_cpus;
use aya::{Ebpf, EbpfLoader};
use uarf_common::{PacketConfig, Stats, UaTemplate, MAX_UA_TEMPLATE_LEN};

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
        ua_template: &[u8],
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

        // Populate per-CPU UA replacement template map before attaching TC hook.
        let mut tpl = UaTemplate::default_f();
        if !ua_template.is_empty() {
            tpl.mode = 1;
            tpl.len = ua_template.len().min(MAX_UA_TEMPLATE_LEN) as u32;
            for i in 0..MAX_UA_TEMPLATE_LEN {
                tpl.buf[i] = if i < ua_template.len() {
                    ua_template[i]
                } else {
                    b' '
                };
            }
        }

        let ncpus = nr_cpus().map_err(|(_, e)| format!("nr_cpus failed: {e}"))?;
        let per_cpu_tpl = aya::maps::PerCpuValues::try_from(vec![tpl; ncpus])
            .map_err(|e| format!("PerCpuValues init failed: {e}"))?;
        let mut tpl_map: PerCpuArray<_, UaTemplate> = bpf
            .map_mut("UA_TEMPLATE")
            .ok_or_else(|| "UA_TEMPLATE map not found in eBPF object".to_string())?
            .try_into()
            .map_err(|e| format!("UA_TEMPLATE map cast failed: {e}"))?;
        tpl_map
            .set(0, per_cpu_tpl, 0)
            .map_err(|e| format!("UA_TEMPLATE map set failed: {e}"))?;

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
            if granted.len() != ncpus
                || granted
                    .iter()
                    .any(|v| v.clear_ecn != pkt_cfg.clear_ecn || v.is_ingress != pkt_cfg.is_ingress)
            {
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
        let vals = PerCpuArray::<_, Stats>::try_from(map)
            .ok()?
            .get(&0, 0)
            .ok()?;
        let mut total = Stats::default();
        for s in vals.iter() {
            total.accumulate(s);
        }
        Some(total)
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
