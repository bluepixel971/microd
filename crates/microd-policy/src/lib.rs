//! Policy files and the compiler that turns them into one effective policy.
//!
//! Pure data: this crate does no I/O. The rule that matters most is that a
//! project file, which may come from an untrusted repository, can only make
//! the policy tighter.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Component, Path, PathBuf};

pub const POLICY_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    None,
    Allowlist,
}

/// A policy file as written. Unknown keys are errors, so a typo can't
/// silently drop a restriction.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub version: Option<u32>,
    #[serde(default)]
    pub workspace: WorkspaceSection,
    #[serde(default)]
    pub filesystem: FilesystemSection,
    #[serde(default)]
    pub network: NetworkSection,
    #[serde(default)]
    pub resources: ResourcesSection,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSection {
    pub access: Option<Access>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemSection {
    /// Extra host paths to show read-only. Not allowed in a project file.
    #[serde(default)]
    pub read_only: Vec<PathBuf>,
    /// Paths inside the workspace to hide.
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    pub mode: Option<NetworkMode>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcesSection {
    pub memory_mb: Option<u64>,
    pub cpus: Option<f64>,
    pub processes: Option<u64>,
}

impl PolicyFile {
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let file: Self = toml::from_str(text).map_err(|e| PolicyError::Syntax(e.to_string()))?;
        match file.version {
            Some(POLICY_VERSION) => Ok(file),
            Some(v) => Err(PolicyError::Version(v)),
            None => Err(PolicyError::MissingVersion),
        }
    }
}

/// A path that is guaranteed to stay inside the workspace when joined to it.
/// (Symlinks are the sandbox's job; this only rules out what text can express.)
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct RelPath(PathBuf);

impl RelPath {
    pub fn parse(s: &str) -> Result<Self, PolicyError> {
        let bad = |why| PolicyError::BadExclude { path: s.to_owned(), why };
        if s.contains('\0') {
            return Err(bad("it contains a null byte"));
        }
        if s.contains(['*', '?', '[']) {
            return Err(bad("patterns are not supported yet; name each path"));
        }
        let mut out = PathBuf::new();
        for c in Path::new(s).components() {
            match c {
                Component::Normal(p) => out.push(p),
                Component::CurDir => {}
                _ => return Err(bad("it must be relative and must not contain '..'")),
            }
        }
        if out.as_os_str().is_empty() {
            return Err(bad("it names the whole workspace"));
        }
        Ok(Self(out))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.display().fmt(f)
    }
}

/// What will actually be enforced.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EffectivePolicy {
    pub workspace_access: Access,
    pub read_only: Vec<PathBuf>,
    pub exclude: Vec<RelPath>,
    pub network: NetworkMode,
    pub memory_mb: u64,
    pub cpus: f64,
    pub processes: u64,
}

impl Default for EffectivePolicy {
    fn default() -> Self {
        Self {
            workspace_access: Access::ReadWrite,
            read_only: Vec::new(),
            exclude: Vec::new(),
            network: NetworkMode::None,
            memory_mb: 4096,
            cpus: 2.0,
            processes: 512,
        }
    }
}

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum PolicyError {
    #[error("invalid policy file: {0}")]
    Syntax(String),
    #[error("the policy file needs `version = {POLICY_VERSION}`")]
    MissingVersion,
    #[error("policy version {0} is not supported (expected {POLICY_VERSION})")]
    Version(u32),
    #[error("cannot exclude {path:?}: {why}")]
    BadExclude { path: String, why: &'static str },
    #[error(
        "the project's policy file asks for host paths (filesystem.read_only); only your own config or the command line can grant those"
    )]
    ProjectGrant,
    #[error("read-only path {0:?} must be absolute")]
    RelativeGrant(PathBuf),
    #[error("{name} = {value} is out of range ({min} to {max})")]
    Range { name: &'static str, value: f64, min: f64, max: f64 },
}

/// Combine the layers: defaults, then the user's config, then the command
/// line, and finally the project file, which can only restrict the result.
pub fn compile(user: &PolicyFile, cli: &PolicyFile, project: &PolicyFile) -> Result<EffectivePolicy, PolicyError> {
    let mut p = EffectivePolicy::default();
    for layer in [user, cli] {
        set(&mut p.workspace_access, layer.workspace.access);
        set(&mut p.network, layer.network.mode);
        set(&mut p.memory_mb, layer.resources.memory_mb);
        set(&mut p.cpus, layer.resources.cpus);
        set(&mut p.processes, layer.resources.processes);
        for path in &layer.filesystem.read_only {
            if !path.is_absolute() {
                return Err(PolicyError::RelativeGrant(path.clone()));
            }
            p.read_only.push(path.clone());
        }
    }

    // Validate the project's numbers before `min`, so NaN or 0 can't slip by.
    if !project.filesystem.read_only.is_empty() {
        return Err(PolicyError::ProjectGrant);
    }
    check_resources(&project.resources)?;
    p.workspace_access = p.workspace_access.min(project.workspace.access.unwrap_or(p.workspace_access));
    p.network = p.network.min(project.network.mode.unwrap_or(p.network));
    p.memory_mb = p.memory_mb.min(project.resources.memory_mb.unwrap_or(p.memory_mb));
    p.cpus = p.cpus.min(project.resources.cpus.unwrap_or(p.cpus));
    p.processes = p.processes.min(project.resources.processes.unwrap_or(p.processes));

    for layer in [user, cli, project] {
        for e in &layer.filesystem.exclude {
            p.exclude.push(RelPath::parse(e)?);
        }
    }
    p.exclude.sort();
    p.exclude.dedup();
    p.read_only.sort();
    p.read_only.dedup();
    check_resources(&ResourcesSection {
        memory_mb: Some(p.memory_mb),
        cpus: Some(p.cpus),
        processes: Some(p.processes),
    })?;
    Ok(p)
}

fn set<T: Copy>(slot: &mut T, value: Option<T>) {
    if let Some(v) = value {
        *slot = v;
    }
}

fn check_resources(r: &ResourcesSection) -> Result<(), PolicyError> {
    let range = |name, value: f64, min: f64, max: f64| {
        // `contains` is false for NaN.
        if (min..=max).contains(&value) { Ok(()) } else { Err(PolicyError::Range { name, value, min, max }) }
    };
    if let Some(v) = r.memory_mb {
        range("memory_mb", v as f64, 64.0, 1_048_576.0)?;
    }
    if let Some(v) = r.cpus {
        range("cpus", v, 0.1, 1024.0)?;
    }
    if let Some(v) = r.processes {
        range("processes", v as f64, 8.0, 32_768.0)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(s: &str) -> PolicyFile {
        PolicyFile::parse(&format!("version = 1\n{s}")).unwrap()
    }
    fn none() -> PolicyFile {
        PolicyFile::default()
    }

    #[test]
    fn defaults_are_offline() {
        assert_eq!(compile(&none(), &none(), &none()).unwrap().network, NetworkMode::None);
    }

    #[test]
    fn project_can_tighten() {
        let p = file("[workspace]\naccess='read-only'\n[resources]\nmemory_mb=128\n[filesystem]\nexclude=['.env']");
        let e = compile(&none(), &none(), &p).unwrap();
        assert_eq!(e.workspace_access, Access::ReadOnly);
        assert_eq!(e.memory_mb, 128);
        assert_eq!(e.exclude[0].as_path(), Path::new(".env"));
    }

    #[test]
    fn project_cannot_widen() {
        let user = file("[workspace]\naccess='read-only'\n[resources]\nmemory_mb=100\ncpus=0.5\nprocesses=10");
        let p = file(
            "[workspace]\naccess='read-write'\n[network]\nmode='allowlist'\n[resources]\nmemory_mb=9999\ncpus=64\nprocesses=9999",
        );
        assert_eq!(compile(&user, &none(), &p).unwrap(), compile(&user, &none(), &none()).unwrap());
        let grant = file("[filesystem]\nread_only=['/home/me/.ssh']");
        assert_eq!(compile(&none(), &none(), &grant), Err(PolicyError::ProjectGrant));
    }

    #[test]
    fn project_cannot_drop_the_users_exclusions() {
        let user = file("[filesystem]\nexclude=['secrets']");
        let e = compile(&user, &none(), &file("[filesystem]\nexclude=[]")).unwrap();
        assert_eq!(e.exclude.len(), 1);
    }

    #[test]
    fn rejects_bad_numbers() {
        for bad in ["cpus = nan", "cpus = -1.0", "memory_mb = 0", "processes = 1", "cpus = inf"] {
            let f = file(&format!("[resources]\n{bad}"));
            assert!(compile(&f, &none(), &none()).is_err(), "user {bad}");
            assert!(compile(&none(), &none(), &f).is_err(), "project {bad}");
        }
    }

    #[test]
    fn rejects_unknown_keys_and_versions() {
        assert!(PolicyFile::parse("version = 1\n[filesystem]\nexcludes=['.env']").is_err());
        assert_eq!(PolicyFile::parse("version = 2"), Err(PolicyError::Version(2)));
        assert_eq!(PolicyFile::parse(""), Err(PolicyError::MissingVersion));
    }

    #[test]
    fn exclusions_stay_inside_the_workspace() {
        for bad in ["", ".", "/etc", "..", "a/../../b", "a/..", "*.env", "a\0b"] {
            assert!(RelPath::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(RelPath::parse("./a//b/").unwrap().as_path(), Path::new("a/b"));
    }
}
