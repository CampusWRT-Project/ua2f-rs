use std::env;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

#[derive(Clone, Copy, PartialEq)]
enum Profile {
    Debug,
    Release,
}

#[derive(Clone, Copy, PartialEq)]
enum Ebpf {
    Enabled,
    Disabled,
}

fn workspace_root() -> Result<PathBuf, String> {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(std::path::Path::to_owned)
        .ok_or_else(|| "xtask has no workspace parent".into())
}

fn run(cmd: &mut Command) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("failed to spawn {:?}: {}", cmd, e))?;
    if !status.success() {
        return Err(format!("command {:?} exited with {}", cmd, status));
    }
    Ok(())
}

fn build_ebpf(profile: Profile) -> Result<(), String> {
    let root = workspace_root()?;
    let ebpf_dir = root.join("uarf-ebpf");
    if !ebpf_dir.join("Cargo.toml").exists() {
        return Err("uarf-ebpf/Cargo.toml not found".to_string());
    }
    let toolchain = env::var("EBPF_TOOLCHAIN").unwrap_or_else(|_| "nightly-2025-12-01".to_string());
    // Resolve relative overrides before switching the child to the eBPF crate.
    let target_dir = match env::var_os("CARGO_TARGET_DIR") {
        Some(dir) => env::current_dir().map_err(|e| e.to_string())?.join(dir),
        None => ebpf_dir.join("target"),
    };
    let mut cmd = Command::new("cargo");
    cmd.env("CARGO_TARGET_DIR", &target_dir);
    cmd.current_dir(&ebpf_dir).args([
        &format!("+{toolchain}"),
        "build",
        "--locked",
        "--target=bpfel-unknown-none",
        "-Z",
        "build-std=core",
    ]);
    if profile == Profile::Release {
        cmd.arg("--release");
    }
    run(&mut cmd)?;
    if profile == Profile::Release {
        let built = target_dir.join("bpfel-unknown-none/release/uarf-ebpf");
        let openwrt_ebpf_dir = root.join("openwrt/uarf/files");
        if !built.is_file() {
            return Err(format!("missing built eBPF object: {}", built.display()));
        }
        if openwrt_ebpf_dir.exists() {
            std::fs::copy(&built, openwrt_ebpf_dir.join("uarf-ebpf"))
                .map_err(|e| format!("failed to sync openwrt/uarf/files/uarf-ebpf: {e}"))?;
        }
    }
    Ok(())
}

fn target_supports_ebpf(target: Option<&str>) -> bool {
    !matches!(target, Some(t) if t.starts_with("mips"))
}

fn target_needs_build_std(target: Option<&str>) -> bool {
    matches!(target, Some(t) if t.starts_with("mips"))
}

fn build_core(profile: Profile, target: Option<&str>, ebpf: Ebpf) -> Result<(), String> {
    let root = workspace_root()?;
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&root);

    if target_needs_build_std(target) {
        let toolchain =
            env::var("NIGHTLY_TOOLCHAIN").unwrap_or_else(|_| "nightly-2025-12-01".to_string());
        cmd.arg(format!("+{toolchain}"));
    }

    cmd.args(["build", "--locked", "-p", "uarf-core"]);
    if profile == Profile::Release {
        cmd.arg("--release");
    }
    if ebpf == Ebpf::Disabled {
        cmd.arg("--no-default-features");
    }
    if let Some(t) = target {
        cmd.args(["--target", t]);
    }
    if target_needs_build_std(target) {
        cmd.args(["-Z", "build-std=std,panic_abort"]);
    }
    run(&mut cmd)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let sub = args.first().map(String::as_str).unwrap_or("build");
    let profile = if args.iter().any(|a| a == "--release") {
        Profile::Release
    } else {
        Profile::Debug
    };
    let no_ebpf = args.iter().any(|a| a == "--no-ebpf");
    let target = args
        .windows(2)
        .find(|w| w[0] == "--target")
        .map(|w| w[1].as_str());

    let ebpf = if no_ebpf || !target_supports_ebpf(target) {
        Ebpf::Disabled
    } else {
        Ebpf::Enabled
    };
    let res = match sub {
        "build-ebpf" => build_ebpf(profile),
        "build-core" => build_core(profile, target, ebpf),
        "build" => {
            if ebpf == Ebpf::Disabled {
                build_core(profile, target, ebpf)
            } else {
                build_ebpf(profile).and_then(|_| build_core(profile, target, ebpf))
            }
        }
        _ => {
            eprintln!("Usage: cargo run -p xtask -- [build|build-ebpf|build-core] [--release] [--no-ebpf] [--target <triple>]");
            return ExitCode::FAILURE;
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask error: {}", e);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{target_needs_build_std, target_supports_ebpf};

    #[test]
    fn mips_targets_disable_ebpf_and_require_build_std() {
        for target in ["mipsel-unknown-linux-musl", "mips-unknown-linux-musl"] {
            assert!(
                !target_supports_ebpf(Some(target)),
                "{target} lacks aya-obj bindings and must build uarf-core with --no-default-features"
            );
            assert!(
                target_needs_build_std(Some(target)),
                "{target} is a Rust Tier-3 target and must build with nightly -Z build-std=std,panic_abort"
            );
        }

        for target in [
            None,
            Some("x86_64-unknown-linux-musl"),
            Some("aarch64-unknown-linux-musl"),
        ] {
            assert!(
                target_supports_ebpf(target),
                "{target:?} should keep the default ebpf feature enabled"
            );
            assert!(
                !target_needs_build_std(target),
                "{target:?} has prebuilt rust-std and must not force nightly build-std"
            );
        }
    }
}
