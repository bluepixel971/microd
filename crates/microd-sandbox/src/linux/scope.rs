//! Resource limits and process-tree control through a systemd user scope.

use super::{SYSTEMCTL, io_err};
use crate::{Result, SandboxError};
use microd_policy::EffectivePolicy;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub fn unit(id: &str) -> String {
    format!("microd-{id}.scope")
}

pub fn properties(p: &EffectivePolicy) -> Vec<String> {
    vec![
        format!("MemoryMax={}M", p.memory_mb),
        // Keeps the cell's in-memory home off the disk.
        "MemorySwapMax=0".into(),
        format!("TasksMax={}", p.processes),
        format!("CPUQuota={}%", (p.cpus * 100.0).round() as u64),
        "OOMPolicy=kill".into(),
    ]
}

fn show(id: &str, property: &str) -> Option<String> {
    let out = Command::new(SYSTEMCTL)
        .args(["--user", "show", "-P", property, &unit(id)])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let s = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

pub fn cgroup(id: &str) -> Option<PathBuf> {
    let path = Path::new("/sys/fs/cgroup").join(show(id, "ControlGroup")?.strip_prefix('/')?);
    path.is_dir().then_some(path)
}

/// systemd ignores limits it can't apply, so read them back from the kernel.
pub fn verify(cg: &Path, p: &EffectivePolicy) -> Result<()> {
    let expect = |file: &str, want: String| {
        let got = std::fs::read_to_string(cg.join(file)).unwrap_or_default();
        if got.trim() == want {
            Ok(())
        } else {
            Err(SandboxError::Unavailable(format!("{file} is {:?}, expected {want:?}", got.trim())))
        }
    };
    expect("memory.max", (p.memory_mb << 20).to_string())?;
    expect("memory.swap.max", "0".into())?;
    expect("pids.max", p.processes.to_string())?;
    let cpu = std::fs::read_to_string(cg.join("cpu.max")).unwrap_or_default();
    let ratio = cpu
        .split_whitespace()
        .map(str::parse::<f64>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()
        .filter(|v| v.len() == 2)
        .map(|v| v[0] / v[1]);
    if ratio.is_none_or(|r| (r - p.cpus).abs() > 0.011) {
        return Err(SandboxError::Unavailable(format!("cpu.max is {:?}, expected {} CPUs", cpu.trim(), p.cpus)));
    }
    Ok(())
}

pub fn ran_out_of_memory(id: &str) -> bool {
    show(id, "Result").as_deref() == Some("oom-kill")
}

pub fn forget(id: &str) {
    let _ = Command::new(SYSTEMCTL)
        .args(["--user", "reset-failed", &unit(id)])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn pids(cg: &Path) -> Vec<i32> {
    std::fs::read_to_string(cg.join("cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .collect()
}

/// Ask everything in the cell to finish, then kill whatever is left.
/// Returns false if the cell was not running.
pub fn stop(id: &str, grace: Duration) -> Result<bool> {
    let Some(cg) = cgroup(id) else { return Ok(false) };
    if !grace.is_zero() {
        for pid in pids(&cg) {
            // bubblewrap itself must outlive the agent to report its exit.
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
            if exe != Path::new(super::BWRAP)
                && let Some(pid) = rustix::process::Pid::from_raw(pid)
            {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            }
        }
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline && !pids(&cg).is_empty() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    match std::fs::write(cg.join("cgroup.kill"), "1") {
        Err(e) if cg.exists() => Err(io_err("cannot kill the cell", e)),
        _ => Ok(true),
    }
}
