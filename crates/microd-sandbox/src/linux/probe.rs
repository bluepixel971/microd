//! What this machine can enforce, found by trying it rather than by guessing.

use super::{BWRAP, SYSTEMCTL, SYSTEMD_RUN};
use crate::{Capability, Result, SandboxError, Status};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

const FLAGS: &[&str] = &[
    "--bind-fd",
    "--ro-bind-fd",
    "--ro-bind-data",
    "--add-seccomp-fd",
    "--json-status-fd",
    "--block-fd",
    "--disable-userns",
    "--remount-ro",
    "--perms",
];

fn trusted_binary(path: &str) -> std::result::Result<(), String> {
    let m = Path::new(path).metadata().map_err(|_| format!("{path} is not installed"))?;
    if m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(format!("{path} must be owned by root and writable only by root"));
    }
    Ok(())
}

fn platform() -> std::result::Result<String, String> {
    if cfg!(target_arch = "x86_64") {
        Ok("Linux on x86_64".into())
    } else {
        Err(format!("the syscall filter is only written for x86_64, not {}", std::env::consts::ARCH))
    }
}

fn namespaces() -> std::result::Result<String, String> {
    trusted_binary(BWRAP)?;
    for l in ["bin", "sbin", "lib", "lib64"] {
        if Path::new("/").join(l).read_link().ok().as_deref() != Some(&Path::new("usr").join(l)) {
            return Err(format!("/{l} is not a link to usr/{l}; this system layout isn't supported"));
        }
    }
    let help = Command::new(BWRAP).arg("--help").output().map_err(|e| e.to_string())?;
    let help = [help.stdout, help.stderr].concat();
    let help = String::from_utf8_lossy(&help);
    if let Some(f) = FLAGS.iter().find(|f| !help.contains(**f)) {
        return Err(format!("bubblewrap is too old: it has no {f}"));
    }
    let out = Command::new(BWRAP)
        .args(["--unshare-all", "--unshare-user", "--disable-userns", "--ro-bind", "/usr", "/usr"])
        .args(["--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "/usr/bin/true"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        return Err(format!("bubblewrap can't create namespaces here: {}", why.trim().escape_debug()));
    }
    Ok("files, processes, users and network are separate (bubblewrap)".into())
}

fn limits() -> std::result::Result<String, String> {
    trusted_binary(SYSTEMD_RUN)?;
    trusted_binary(SYSTEMCTL)?;
    let out = Command::new(SYSTEMCTL)
        .args(["--user", "show", "-P", "ControlGroup", "--", "-.slice"])
        .output()
        .map_err(|e| e.to_string())?;
    let cg = String::from_utf8_lossy(&out.stdout);
    let cg = cg.trim();
    if !out.status.success() || cg.is_empty() {
        return Err("there is no systemd user session".into());
    }
    let have = std::fs::read_to_string(format!("/sys/fs/cgroup{cg}/cgroup.controllers")).unwrap_or_default();
    for c in ["cpu", "memory", "pids"] {
        if !have.split_whitespace().any(|h| h == c) {
            return Err(format!("the {c} controller isn't available to your user session"));
        }
    }
    Ok("memory, CPU and process limits; whole-tree kill (cgroup v2)".into())
}

fn checks() -> Vec<(&'static str, std::result::Result<String, String>)> {
    vec![("platform", platform()), ("namespaces", namespaces()), ("resource-limits", limits())]
}

pub fn require() -> Result<()> {
    for (name, r) in checks() {
        r.map_err(|e| SandboxError::Unavailable(format!("{name}: {e}")))?;
    }
    Ok(())
}

pub fn capabilities() -> Vec<Capability> {
    let mut out: Vec<Capability> = checks()
        .into_iter()
        .map(|(name, r)| match r {
            Ok(detail) => Capability { name, status: Status::Enforced, detail },
            Err(detail) => Capability { name, status: Status::Missing, detail },
        })
        .collect();
    let ok = out.iter().all(|c| c.status == Status::Enforced);
    let on = |s| if ok { s } else { Status::Missing };
    let row = |name, status, detail: &str| Capability { name, status, detail: detail.into() };
    out.extend([
        row("syscall-filter", on(Status::Enforced), "deny list (seccomp); not a complete kernel barrier"),
        row("network-none", on(Status::Enforced), "no network at all"),
        row("disposable-home", on(Status::Enforced), "in memory, gone when the session ends"),
        row("network-allowlist", Status::Planned, "domain allowlist through a proxy"),
        row("persistent-home", Status::Planned, "waits for encryption; microd won't store it in the clear"),
        row("brain", Status::Planned, "encrypted memory per agent"),
        row("landlock", Status::Planned, "extra filesystem layer"),
        row("vm", Status::Planned, "own kernel per cell; until then a kernel exploit can escape"),
    ]);
    out
}
