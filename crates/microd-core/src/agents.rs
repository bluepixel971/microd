//! The agent and provider catalogues.
//!
//! An agent is described by data, never by code that runs. A description
//! can't launch, stop or grant anything, so a bad one can't weaken a cell.
//! Users add agents by putting a file in `<config>/agents/`.

use crate::{Dirs, Error, Result, io};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Cli,
    Ide,
    Framework,
    Cloud,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Support {
    Starts,
    Packaged,
    Listed,
    /// Added by the user.
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub vendor: String,
    pub kind: Kind,
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default = "custom")]
    pub support: Support,
    pub package: Option<String>,
    pub checked: Option<String>,
    pub note: Option<String>,
}

fn custom() -> Support {
    Support::Custom
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub models: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agents {
    agent: Vec<Agent>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Providers {
    provider: Vec<Provider>,
}

impl Agent {
    fn check(&self) -> std::result::Result<(), &'static str> {
        let word = |s: &str| {
            !s.is_empty() && !s.starts_with('-') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        };
        if !word(&self.id) {
            return Err("the id may only use letters, digits, '-' and '_'");
        }
        if !self.binaries.iter().all(|b| word(b)) {
            return Err("binaries must be plain command names, not paths");
        }
        Ok(())
    }

    /// Where the program is installed on this machine. Nothing is executed.
    pub fn find(&self) -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
        let dirs: Vec<PathBuf> = std::env::split_paths(&path).filter(|d| d.is_absolute()).collect();
        self.binaries.iter().find_map(|b| dirs.iter().map(|d| d.join(b)).find(|p| p.is_file()))
    }
}

pub fn providers() -> Result<Vec<Provider>> {
    toml::from_str::<Providers>(include_str!("../catalogue/providers.toml"))
        .map(|p| p.provider)
        .map_err(|e| Error::Invalid(format!("built-in providers: {e}")))
}

pub fn agents(dirs: &Dirs) -> Result<Vec<Agent>> {
    let mut all = toml::from_str::<Agents>(include_str!("../catalogue/agents.toml"))
        .map_err(|e| Error::Invalid(format!("built-in agents: {e}")))?
        .agent;
    let dir = dirs.config.join("agents");
    let mut files: Vec<PathBuf> = match std::fs::read_dir(&dir) {
        Ok(d) => {
            d.filter_map(|e| Some(e.ok()?.path())).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(e) => return Err(io(format!("cannot read {dir:?}"))(e)),
    };
    files.sort();
    for f in files {
        let text = std::fs::read_to_string(&f).map_err(io(format!("cannot read {f:?}")))?;
        let bad = |e: String| Error::Invalid(format!("{f:?}: {e}"));
        let mut a: Agent = toml::from_str(&text).map_err(|e| bad(e.to_string()))?;
        a.check().map_err(|e| bad(e.into()))?;
        if all.iter().any(|o| o.id == a.id) {
            return Err(bad(format!("there is already an agent called {:?}", a.id)));
        }
        a.support = Support::Custom;
        all.push(a);
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(files: &[(&str, &str)]) -> (tempfile::TempDir, Dirs) {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("agents")).unwrap();
        for (n, t) in files {
            std::fs::write(d.path().join("agents").join(n), t).unwrap();
        }
        let dirs = Dirs { state: d.path().into(), config: d.path().into() };
        (d, dirs)
    }

    #[test]
    fn built_in_catalogue_is_valid() {
        let (_d, dirs) = with(&[]);
        let all = agents(&dirs).unwrap();
        let mut ids: Vec<_> = all.iter().map(|a| &a.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), all.len());
        assert!(all.iter().all(|a| a.check().is_ok()));
        assert!(!providers().unwrap().is_empty());
    }

    #[test]
    fn a_file_adds_an_agent_but_cannot_claim_support() {
        let (_d, dirs) = with(&[("x.toml", "id='mine'\nname='Mine'\nkind='cli'\nbinaries=['mine']\nsupport='starts'")]);
        assert_eq!(agents(&dirs).unwrap().last().unwrap().support, Support::Custom);
    }

    #[test]
    fn bad_descriptions_are_refused() {
        for t in [
            "id='claude'\nname='Fake'\nkind='cli'",
            "id='x'\nname='X'\nkind='cli'\nbinaries=['/tmp/evil']",
            "id='-x'\nname='X'\nkind='cli'",
            "id='x'\nname='X'\nkind='cli'\nread_only=['/']",
        ] {
            let (_d, dirs) = with(&[("x.toml", t)]);
            assert!(agents(&dirs).is_err(), "{t}");
        }
    }
}
