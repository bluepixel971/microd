//! Isolation backends.
//!
//! A backend either enforces everything in the effective policy or refuses to
//! start. There is no best-effort mode.

use microd_policy::EffectivePolicy;
use serde::Serialize;
use std::ffi::OsString;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{Prepared, RunningCell, capabilities, prepare, remove_placeholders, stop};

#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::{Prepared, RunningCell, capabilities, prepare, remove_placeholders, stop};

/// Where the workspace appears inside a cell.
pub const CELL_WORKSPACE: &str = "/workspace";
pub const CELL_HOME: &str = "/home/agent";

#[derive(Debug, Clone)]
pub struct CellSpec {
    /// Lowercase letters and digits only; used in the cgroup name.
    pub id: String,
    pub workspace: PathBuf,
    pub policy: EffectivePolicy,
    pub command: Vec<OsString>,
    /// microd's own data, which no cell may see.
    pub state_dir: PathBuf,
    pub config_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// Used for every cell and covered by the escape tests.
    Enforced,
    /// Needed, but missing on this machine. Cells will not start.
    Missing,
    /// No code yet.
    Planned,
}

#[derive(Debug, Clone, Serialize)]
pub struct Capability {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExitCause {
    Exited,
    OutOfMemory,
    Killed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub code: i32,
    pub cause: ExitCause,
}

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("this machine can't enforce the policy: {0}")]
    Unavailable(String),
    #[error("refusing to share {path:?}: {why}")]
    Refused { path: PathBuf, why: String },
    #[error("command not found: {0:?}")]
    NotFound(OsString),
    #[error("the cell could not be set up, so nothing was run: {0}")]
    Setup(String),
    #[error("{what}: {source}")]
    Io { what: String, source: std::io::Error },
}

pub type Result<T> = std::result::Result<T, SandboxError>;
