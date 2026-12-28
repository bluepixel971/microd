//! Linux backend: bubblewrap namespaces, a seccomp filter and a cgroup.

mod paths;
mod probe;
mod scope;
mod seccomp;

use crate::{CELL_HOME, CELL_WORKSPACE, CellSpec, Exit, ExitCause, Result, SandboxError};
use microd_policy::{Access, NetworkMode};
use paths::{Mount, MountKind, Opened, Workspace};
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, PipeReader, PipeWriter, Read, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

pub use paths::remove_placeholders;
pub use probe::capabilities;
pub use scope::stop;

const BWRAP: &str = "/usr/bin/bwrap";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const CELL_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// The only parts of /etc a cell sees. None of these hold secrets.
const ETC: &[&str] = &[
    "/etc/alternatives",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/localtime",
    "/etc/ssl/certs",
];

fn io_err(what: impl Into<String>, source: std::io::Error) -> SandboxError {
    SandboxError::Io { what: what.into(), source }
}

/// A checked cell that has not been started. Nothing on disk has changed yet.
pub struct Prepared {
    spec: CellSpec,
    ws: Workspace,
    grants: Vec<Opened>,
    program: Program,
}

struct Program {
    path: OsString,
    /// Set when the file isn't already visible in the cell.
    bind: Option<OwnedFd>,
    /// The granted folder it was found in, which often holds its interpreter.
    dir: Option<PathBuf>,
}

pub fn prepare(spec: &CellSpec) -> Result<Prepared> {
    if spec.id.is_empty() || !spec.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return Err(SandboxError::Setup("invalid session ID".into()));
    }
    if spec.policy.network != NetworkMode::None {
        return Err(SandboxError::Unavailable(
            "network allowlists are not implemented yet; only `none` can be enforced".into(),
        ));
    }
    probe::require()?;
    let ws = paths::workspace(spec)?;
    let mut grants = vec![];
    for g in &spec.policy.read_only {
        let o = paths::open(g)?;
        paths::check_shareable(&o, spec)?;
        grants.push(o);
    }
    let program = find_program(spec, &ws, &grants)?;
    Ok(Prepared { spec: spec.clone(), ws, grants, program })
}

fn find_program(spec: &CellSpec, ws: &Workspace, grants: &[Opened]) -> Result<Program> {
    let name = spec.command.first().ok_or_else(|| SandboxError::NotFound(OsString::new()))?;
    let missing = || SandboxError::NotFound(name.clone());
    let found = if Path::new(name).components().count() > 1 {
        PathBuf::from(name)
    } else {
        let host = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(CELL_PATH)
            .chain(std::env::split_paths(&host))
            .filter(|d| d.is_absolute())
            .map(|d| d.join(name))
            .find(|p| p.is_file())
            .ok_or_else(missing)?
    };
    let o = paths::open(&found).map_err(|_| missing())?;
    if o.is_dir {
        return Err(missing());
    }
    if let Ok(rel) = o.real.strip_prefix(&ws.root.real) {
        return Ok(Program { path: Path::new(CELL_WORKSPACE).join(rel).into(), bind: None, dir: None });
    }
    if o.real.starts_with("/usr") {
        // Keep the name it was called by: some programs look at it.
        let path = if found.starts_with("/usr") { found } else { o.real };
        return Ok(Program { path: path.into(), bind: None, dir: None });
    }
    if grants.iter().any(|g| o.real.starts_with(&g.real)) {
        let dir = found.parent().and_then(|d| d.canonicalize().ok());
        let dir = dir.filter(|d| {
            grants.iter().any(|g| d.starts_with(&g.real)) && !d.as_os_str().as_encoded_bytes().contains(&b':')
        });
        return Ok(Program { path: o.real.into(), bind: None, dir });
    }
    paths::check_shareable(&o, spec)?;
    let file = Path::new(name).file_name().ok_or_else(missing)?;
    Ok(Program { path: Path::new("/run/microd").join(file).into(), bind: Some(o.fd), dir: None })
}

/// Builds bubblewrap's arguments and keeps the descriptors they refer to.
struct Args {
    args: Vec<OsString>,
    fds: Vec<OwnedFd>,
}

impl Args {
    fn add<S: AsRef<OsStr>>(&mut self, items: impl IntoIterator<Item = S>) {
        self.args.extend(items.into_iter().map(|s| s.as_ref().to_owned()));
    }
    fn fd(&mut self, flag: &str, fd: OwnedFd, dest: Option<&Path>) {
        self.add([OsStr::new(flag), OsStr::new(&fd.as_raw_fd().to_string())]);
        self.args.extend(dest.map(|d| d.as_os_str().to_owned()));
        self.fds.push(fd);
    }
    fn data(&mut self, flag: &str, bytes: &[u8], dest: Option<&Path>) -> Result<()> {
        let make = || -> std::io::Result<OwnedFd> {
            let fd = rustix::fs::memfd_create("microd", rustix::fs::MemfdFlags::CLOEXEC)?;
            let mut f = std::fs::File::from(fd);
            f.write_all(bytes)?;
            f.rewind()?;
            Ok(f.into())
        };
        self.fd(flag, make().map_err(|e| io_err("cannot create a memory file", e))?, dest);
        Ok(())
    }
}

impl Prepared {
    /// Names that will be created in the workspace while the cell runs.
    /// Record them before calling `launch`, so a crash can be cleaned up.
    pub fn placeholders(&self) -> &[String] {
        &self.ws.placeholders
    }

    pub fn warnings(&self) -> &[String] {
        &self.ws.warnings
    }

    pub fn launch(self) -> Result<RunningCell> {
        let workspace = self.ws.root.real.clone();
        let names = self.ws.placeholders.clone();
        let result = self.launch_inner();
        if result.is_err() {
            remove_placeholders(&workspace, &names);
        }
        result
    }

    fn launch_inner(mut self) -> Result<RunningCell> {
        let p = &self.spec.policy;
        let mut a = Args { args: vec![], fds: vec![] };
        a.add(["--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent"]);
        a.add(["--hostname", "cell", "--clearenv"]);

        // Template: the host's own system files, read-only.
        a.add(["--ro-bind", "/usr", "/usr"]);
        for l in ["bin", "sbin", "lib", "lib64"] {
            a.add(["--symlink", &format!("usr/{l}"), &format!("/{l}")]);
        }
        if Path::new("/usr/lib/wsl").is_dir() {
            a.add(["--tmpfs", "/usr/lib/wsl", "--remount-ro", "/usr/lib/wsl"]);
        }
        for e in ETC {
            a.add(["--ro-bind-try", e, e]);
        }
        let (uid, gid) = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        let passwd = format!("agent:x:{uid}:{gid}::{CELL_HOME}:/bin/sh\n");
        a.data("--ro-bind-data", passwd.as_bytes(), Some(Path::new("/etc/passwd")))?;
        a.data("--ro-bind-data", format!("agent:x:{gid}:\n").as_bytes(), Some(Path::new("/etc/group")))?;
        a.data("--ro-bind-data", b"127.0.0.1 localhost\n::1 localhost\n", Some(Path::new("/etc/hosts")))?;

        a.add(["--proc", "/proc", "--dev", "/dev", "--remount-ro", "/dev", "--tmpfs", "/dev/shm"]);
        // In memory only, so nothing an agent keeps in its home reaches disk.
        a.add(["--perms", "0700", "--tmpfs", CELL_HOME, "--perms", "1777", "--tmpfs", "/tmp"]);

        for g in std::mem::take(&mut self.grants) {
            a.fd("--ro-bind-fd", g.fd, Some(&g.real));
        }
        if let Some(fd) = self.program.bind.take() {
            a.fd("--ro-bind-fd", fd, Some(Path::new(&self.program.path)));
        }

        let root = Path::new(CELL_WORKSPACE);
        let extra = paths::create_placeholders(&self.ws)?;
        let flag = if p.workspace_access == Access::ReadWrite { "--bind-fd" } else { "--ro-bind-fd" };
        a.fd(flag, self.ws.root.fd, Some(root));
        let (pins, rest): (Vec<Mount>, Vec<Mount>) =
            self.ws.mounts.into_iter().partition(|m| matches!(m.kind, MountKind::Pin(_)));
        for m in pins.into_iter().chain(extra).chain(rest) {
            let dest = root.join(&m.rel);
            match m.kind {
                MountKind::Pin(fd) => a.fd("--bind-fd", fd, Some(&dest)),
                MountKind::ReadOnly(fd) => a.fd("--ro-bind-fd", fd, Some(&dest)),
                MountKind::HideFile => a.data("--ro-bind-data", b"", Some(&dest))?,
                MountKind::HideDir => {
                    a.add([OsStr::new("--tmpfs"), dest.as_os_str(), OsStr::new("--remount-ro"), dest.as_os_str()])
                }
            }
        }
        a.add(["--remount-ro", "/", "--chdir", CELL_WORKSPACE]);

        let term = std::env::var("TERM")
            .ok()
            .filter(|t| t.len() < 64 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._+".contains(&b)))
            .unwrap_or_else(|| "dumb".into());
        let mut path = OsString::new();
        if let Some(d) = &self.program.dir {
            path.push(d);
            path.push(":");
        }
        path.push(CELL_PATH);
        a.add([OsStr::new("--setenv"), OsStr::new("PATH"), &path]);
        for (k, v) in [
            ("HOME", CELL_HOME),
            ("USER", "agent"),
            ("LOGNAME", "agent"),
            ("SHELL", "/bin/sh"),
            ("LANG", "C.UTF-8"),
            ("TMPDIR", "/tmp"),
            ("TERM", &term),
            ("MICROD_SESSION", &self.spec.id),
        ] {
            a.add(["--setenv", k, v]);
        }

        for f in seccomp::filters().map_err(|e| SandboxError::Setup(format!("syscall filter: {e}")))? {
            a.data("--add-seccomp-fd", &f, None)?;
        }

        // bubblewrap reports on `status`, then waits on `gate` so that we can
        // confirm the limits before the agent's first instruction.
        let pipe = || std::io::pipe().map_err(|e| io_err("cannot create a pipe", e));
        let (status, status_w) = pipe()?;
        let (gate_r, gate) = pipe()?;
        a.fd("--json-status-fd", status_w.into(), None);
        a.fd("--block-fd", gate_r.into(), None);
        a.add(["--"]);
        a.args.push(self.program.path);
        a.args.extend(self.spec.command.iter().skip(1).cloned());

        let mut cmd = Command::new(SYSTEMD_RUN);
        cmd.args(["--user", "--scope", "--quiet", "--unit", &scope::unit(&self.spec.id)]);
        for prop in scope::properties(p) {
            cmd.args(["-p", &prop]);
        }
        cmd.arg("--").arg(BWRAP).args(&a.args);
        // A cell can read /proc/1/environ, which is bubblewrap's own
        // environment, so the user's variables must not reach bubblewrap.
        cmd.env_clear();
        for k in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
            cmd.envs(std::env::var_os(k).map(|v| (k, v)));
        }
        only_inherit(&mut cmd, a.fds.iter().map(AsRawFd::as_raw_fd).collect());

        let child = cmd.spawn().map_err(|e| io_err("cannot start systemd-run", e))?;
        drop(a.fds);
        let mut cell =
            RunningCell { id: self.spec.id.clone(), child, status: BufReader::new(status), cgroup: PathBuf::new() };
        match cell.confirm(p, gate) {
            Ok(()) => Ok(cell),
            Err(e) => {
                let _ = scope::stop(&cell.id, Duration::ZERO);
                let _ = cell.child.kill();
                let _ = cell.child.wait();
                scope::forget(&cell.id);
                Err(e)
            }
        }
    }
}

/// Pass exactly these descriptors (and stdio) to the child. Anything else the
/// caller left open, such as a handle to the home folder, would otherwise be
/// usable inside the cell.
#[allow(unsafe_code)]
fn only_inherit(cmd: &mut Command, keep: Vec<RawFd>) {
    // SAFETY: the closure runs between fork and exec and only makes direct,
    // async-signal-safe system calls. It doesn't allocate.
    unsafe {
        cmd.pre_exec(move || {
            if libc::syscall(libc::SYS_close_range, 3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in &keep {
                if libc::fcntl(*fd, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

pub struct RunningCell {
    id: String,
    child: Child,
    status: BufReader<PipeReader>,
    cgroup: PathBuf,
}

impl RunningCell {
    fn confirm(&mut self, p: &microd_policy::EffectivePolicy, mut gate: PipeWriter) -> Result<()> {
        let mut line = String::new();
        self.status.read_line(&mut line).map_err(|e| io_err("cannot read the cell's status", e))?;
        if !line.contains("child-pid") {
            return Err(SandboxError::Setup("bubblewrap stopped; its message is above".into()));
        }
        self.cgroup =
            scope::cgroup(&self.id).ok_or_else(|| SandboxError::Unavailable("the cell has no cgroup".into()))?;
        scope::verify(&self.cgroup, p)?;
        gate.write_all(b"1").map_err(|e| io_err("cannot start the agent", e))
    }

    pub fn peak_memory(&self) -> Option<u64> {
        std::fs::read_to_string(self.cgroup.join("memory.peak")).ok()?.trim().parse().ok()
    }

    pub fn poll(&mut self) -> Result<Option<Exit>> {
        let Some(st) = self.child.try_wait().map_err(|e| io_err("cannot wait for the cell", e))? else {
            return Ok(None);
        };
        // Everything that held the other end is gone, so this can't block.
        let mut rest = String::new();
        let _ = self.status.read_to_string(&mut rest);
        let reported = rest
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find_map(|v| v.get("exit-code")?.as_i64());
        let oom = scope::ran_out_of_memory(&self.id);
        scope::forget(&self.id);
        Ok(Some(match reported {
            _ if oom => Exit { code: 137, cause: ExitCause::OutOfMemory },
            Some(code) => Exit { code: code as i32, cause: ExitCause::Exited },
            None => Exit { code: st.code().unwrap_or(137), cause: ExitCause::Killed },
        }))
    }
}
