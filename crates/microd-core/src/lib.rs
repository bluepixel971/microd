//! The control plane: sessions, the registry and the audit trail.
//!
//! Front ends (the CLI now; MCP and an API later) go through this crate, so
//! there is one place where decisions are made and recorded.

pub mod agents;
mod registry;
mod run;

pub use registry::{Event, Registry, Session, State};
pub use run::{RunRequest, compile_policy, destroy, run, stop};

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Policy(#[from] microd_policy::PolicyError),
    #[error(transparent)]
    Sandbox(#[from] microd_sandbox::SandboxError),
    #[error("session registry: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{what}: {source}")]
    Io { what: String, source: std::io::Error },
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn io(what: impl Into<String>) -> impl FnOnce(std::io::Error) -> Error {
    let what = what.into();
    move |source| Error::Io { what, source }
}

#[derive(Debug, Clone)]
pub struct Dirs {
    pub state: PathBuf,
    pub config: PathBuf,
}

impl Dirs {
    pub fn from_env() -> Result<Self> {
        let home = std::env::home_dir().ok_or_else(|| Error::Invalid("cannot determine your home folder".into()))?;
        let dir = |var: &str, default: &str| {
            std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(default))
                .join("microd")
        };
        Ok(Self { state: dir("XDG_STATE_HOME", ".local/state"), config: dir("XDG_CONFIG_HOME", ".config") })
    }
}
