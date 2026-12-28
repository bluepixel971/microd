//! Running a session from start to finish.

use crate::registry::Ending;
use crate::{Dirs, Error, Registry, Result, State, io};
use microd_policy::{EffectivePolicy, PolicyFile};
use microd_sandbox::{CellSpec, ExitCause};
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const STOP_GRACE: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(50);
const MAX_POLICY_BYTES: u64 = 64 * 1024;

pub struct RunRequest {
    pub workspace: PathBuf,
    pub cli: PolicyFile,
    pub command: Vec<OsString>,
}

/// `untrusted` files must not be links; your own config may be one.
fn read_policy(path: &Path, untrusted: bool) -> Result<PolicyFile> {
    // Non-blocking, so a planted pipe can't hang us.
    let flags = libc::O_NONBLOCK | if untrusted { libc::O_NOFOLLOW } else { 0 };
    let f = match std::fs::File::options().read(true).custom_flags(flags).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(PolicyFile::default()),
        Err(e) => return Err(io(format!("cannot open {path:?}"))(e)),
    };
    let meta = f.metadata().map_err(io(format!("cannot read {path:?}")))?;
    if !meta.is_file() || meta.len() > MAX_POLICY_BYTES {
        return Err(Error::Invalid(format!("{path:?} is not a normal policy file")));
    }
    let mut text = String::new();
    f.take(MAX_POLICY_BYTES).read_to_string(&mut text).map_err(io(format!("cannot read {path:?}")))?;
    // An empty file restricts nothing. It is also what a running cell leaves
    // in place of a missing one.
    if text.is_empty() {
        return Ok(PolicyFile::default());
    }
    PolicyFile::parse(&text).map_err(|e| Error::Invalid(format!("{path:?}: {e}")))
}

/// Combine your config, the command line and the project's own file.
pub fn compile_policy(dirs: &Dirs, workspace: &Path, cli: &PolicyFile) -> Result<EffectivePolicy> {
    let user = read_policy(&dirs.config.join("config.toml"), false)?;
    let project = read_policy(&workspace.join(".microd.toml"), true)?;
    Ok(microd_policy::compile(&user, cli, &project)?)
}

/// Runs the command in a new cell and returns its exit code.
/// `notify` receives messages for the user.
pub fn run(dirs: &Dirs, req: RunRequest, notify: &mut dyn FnMut(&str)) -> Result<i32> {
    let workspace = req.workspace.canonicalize().map_err(io(format!("cannot open {:?}", req.workspace)))?;
    let policy = compile_policy(dirs, &workspace, &req.cli)?;
    let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_owned();
    // Only the program's name is kept: arguments often contain secrets.
    let program = req.command.first().map(|c| c.to_string_lossy().into_owned()).unwrap_or_default();
    let spec = CellSpec {
        id: id.clone(),
        workspace: workspace.clone(),
        policy,
        command: req.command,
        state_dir: dirs.state.clone(),
        config_dir: dirs.config.clone(),
    };

    let mut reg = Registry::open(&dirs.state)?;
    let prepared = microd_sandbox::prepare(&spec)?;
    for w in prepared.warnings() {
        notify(&format!("warning: {w}"));
    }
    let placeholders = prepared.placeholders().to_vec();

    // Ctrl-C reaches the agent through the terminal; we stay to record the end.
    let term = Arc::new(AtomicBool::new(false));
    let interrupt = Arc::new(AtomicBool::new(false));
    for (sig, flag) in [
        (signal_hook::consts::SIGTERM, &term),
        (signal_hook::consts::SIGHUP, &term),
        (signal_hook::consts::SIGINT, &interrupt),
        (signal_hook::consts::SIGQUIT, &interrupt),
    ] {
        signal_hook::flag::register(sig, Arc::clone(flag)).map_err(io("cannot handle signals"))?;
    }

    let _lease = reg.begin(&id, &program, &workspace, &spec.policy, &placeholders)?;
    notify(&format!("session {id}: offline, home is temporary, shares this machine's kernel"));
    let outcome = (|| -> Result<_> {
        let mut cell = prepared.launch()?;
        reg.running(&id)?;
        let mut peak = None;
        loop {
            if let Some(exit) = cell.poll()? {
                return Ok((exit, peak));
            }
            peak = cell.peak_memory().or(peak);
            if term.swap(false, Ordering::Relaxed) {
                reg.request_stop(&id)?;
                microd_sandbox::stop(&id, STOP_GRACE)?;
            }
            std::thread::sleep(POLL);
        }
    })();

    match outcome {
        Ok((exit, peak)) => {
            microd_sandbox::remove_placeholders(&workspace, &placeholders);
            let cause = match exit.cause {
                ExitCause::OutOfMemory => "out-of-memory",
                _ if reg.stop_requested(&id)? => "stopped",
                ExitCause::Exited => "exited",
                ExitCause::Killed => "killed",
            };
            reg.end(&id, Ending { state: State::Exited, code: Some(exit.code), cause, peak })?;
            if exit.cause == ExitCause::OutOfMemory {
                notify(&format!("session {id} was killed: it reached its {} MB memory limit", spec.policy.memory_mb));
            }
            Ok(exit.code)
        }
        Err(e) => {
            // Never leave a cell running that nobody supervises.
            let _ = microd_sandbox::stop(&id, Duration::ZERO);
            microd_sandbox::remove_placeholders(&workspace, &placeholders);
            reg.end(&id, Ending { state: State::Failed, code: None, cause: "setup-failed", peak: None })?;
            Err(e)
        }
    }
}

pub fn stop(reg: &mut Registry, id: &str) -> Result<String> {
    let s = reg.get(id)?;
    if !s.state.is_live() {
        return Err(Error::Invalid(format!("session {} is not running ({})", s.id, s.state.as_str())));
    }
    reg.request_stop(&s.id)?;
    microd_sandbox::stop(&s.id, STOP_GRACE)?;
    Ok(s.id)
}

pub fn destroy(reg: &mut Registry, id: &str) -> Result<String> {
    let s = reg.get(id)?;
    if s.state.is_live() {
        return Err(Error::Invalid(format!("session {} is running; stop it first", s.id)));
    }
    reg.mark_destroyed(&s.id)?;
    Ok(s.id)
}
