//! Platforms without a backend. Every launch fails; nothing runs unprotected.

use crate::{Capability, CellSpec, Exit, Result, SandboxError, Status};
use std::path::Path;
use std::time::Duration;

fn unavailable<T>() -> Result<T> {
    Err(SandboxError::Unavailable(format!("there is no {} backend yet", std::env::consts::OS)))
}

pub enum Prepared {}
pub enum RunningCell {}

impl Prepared {
    pub fn placeholders(&self) -> &[String] {
        match *self {}
    }
    pub fn warnings(&self) -> &[String] {
        match *self {}
    }
    pub fn launch(self) -> Result<RunningCell> {
        match self {}
    }
}

impl RunningCell {
    pub fn poll(&mut self) -> Result<Option<Exit>> {
        match *self {}
    }
    pub fn peak_memory(&self) -> Option<u64> {
        match *self {}
    }
}

pub fn prepare(_: &CellSpec) -> Result<Prepared> {
    unavailable()
}
pub fn stop(_: &str, _: Duration) -> Result<bool> {
    unavailable()
}
pub fn remove_placeholders(_: &Path, _: &[String]) {}
pub fn capabilities() -> Vec<Capability> {
    vec![Capability {
        name: "backend",
        status: Status::Missing,
        detail: format!("no {} backend yet", std::env::consts::OS),
    }]
}
