//! Daemon components shared by startup, workers and periodic publication.
pub mod config;
#[cfg(feature = "ebpf")]
pub mod ebpf_loader;
pub mod queue_stats;
pub mod readiness;
pub mod worker;
use std::{fs, path::Path};

pub mod sample;

// Read a single, bounded file from the publishing user without following links
// or blocking on a pipe. Receipts are private, grants must be owner-writable only.
fn read_owned_json(path: &str, forbidden_mode: u32) -> Option<serde_json::Value> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file()
        || meta.uid() != fs::metadata("/proc/self").ok()?.uid()
        || meta.len() > 4096
        || meta.mode() & forbidden_mode != 0
    {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

pub fn write_stats_atomic(path: &Path, json: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing stats filename")
    })?;
    // Never unlink a stale or unrelated file in a caller-selected directory.
    for attempt in 0..16 {
        let mut tmp_name = name.to_owned();
        tmp_name.push(format!(".tmp.{}.{attempt}", std::process::id()));
        let tmp_path = path.with_file_name(tmp_name);
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        };
        let result = file.write_all(json.as_bytes());
        drop(file);
        let result = result.and_then(|()| fs::rename(&tmp_path, path));
        if result.is_err() {
            if let Err(err) = fs::remove_file(&tmp_path) {
                eprintln!("[uarf-core] stats cleanup failed: {err}");
            }
        }
        return result;
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no unused stats temporary name",
    ))
}
