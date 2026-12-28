//! Deciding which host paths may be shared, and holding them open so that they
//! can't be swapped between the check and the mount.

use super::io_err;
use crate::{CellSpec, Result, SandboxError};
use microd_policy::{Access, RelPath};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use std::ffi::OsString;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

/// Never shared, whoever asks. Relative to the user's home.
const SENSITIVE: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".vault-token",
    ".password-store",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".config/gcloud",
    ".config/gh",
    ".config/op",
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/Code",
    ".mozilla",
    ".local/share/keyrings",
    ".bash_history",
    ".zsh_history",
    ".claude",
    ".claude.json",
    ".codex",
    ".gemini",
    ".cursor",
];

const SYSTEM: &[&str] = &["/etc", "/proc", "/sys", "/dev", "/run", "/boot", "/var", "/root", "/usr", "/init"];

/// Things in a project that make tools on the *host* run code. They are
/// read-only in a writable workspace. All of `.git` is covered, not just its
/// hooks: writing `.git/commondir` is enough to take over the next `git status`.
const PROTECTED: &[(&str, bool)] = &[
    (".git", true),
    (".vscode", true),
    (".idea", true),
    (".husky", true),
    (".claude", true),
    (".codex", true),
    (".cursor", true),
    (".gemini", true),
    (".envrc", false),
    (".mcp.json", false),
    (".microd.toml", false),
];

const V9FS_MAGIC: i64 = 0x0102_1997;

pub struct Opened {
    pub fd: OwnedFd,
    pub real: PathBuf,
    pub is_dir: bool,
}

pub struct Mount {
    /// Relative to the workspace.
    pub rel: PathBuf,
    pub kind: MountKind,
}

pub enum MountKind {
    /// Mounting a folder on itself stops it from being renamed away.
    Pin(OwnedFd),
    ReadOnly(OwnedFd),
    HideDir,
    HideFile,
}

pub struct Workspace {
    pub root: Opened,
    pub mounts: Vec<Mount>,
    pub placeholders: Vec<String>,
    pub warnings: Vec<String>,
}

fn refused<T>(path: &Path, why: impl Into<String>) -> Result<T> {
    Err(SandboxError::Refused { path: path.to_owned(), why: why.into() })
}

pub fn open(path: &Path) -> Result<Opened> {
    let real = path.canonicalize().map_err(|e| io_err(format!("cannot open {path:?}"), e))?;
    let fd = rustix::fs::open(&real, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
        .map_err(|e| io_err(format!("cannot open {real:?}"), e.into()))?;
    let link = format!("/proc/self/fd/{}", fd.as_raw_fd());
    if std::fs::read_link(&link).map_err(|e| io_err("cannot check an open path", e))? != real {
        return refused(&real, "it changed while it was being opened");
    }
    let stat = rustix::fs::fstat(&fd).map_err(|e| io_err("cannot inspect a path", e.into()))?;
    let is_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
    Ok(Opened { fd, real, is_dir })
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Rules shared by workspaces and read-only grants.
pub fn check_shareable(o: &Opened, spec: &CellSpec) -> Result<()> {
    let real = &o.real;
    let home = std::env::home_dir()
        .and_then(|h| h.canonicalize().ok())
        .ok_or_else(|| SandboxError::Unavailable("cannot determine your home folder".into()))?;
    if home.starts_with(real) {
        return refused(real, "it contains your home folder");
    }
    if let Some(s) = SYSTEM.iter().find(|s| real.starts_with(s)) {
        return refused(real, format!("{s} belongs to the system"));
    }
    for own in [&spec.state_dir, &spec.config_dir] {
        let resolved = own.canonicalize().unwrap_or_else(|_| own.clone());
        if overlaps(real, own) || overlaps(real, &resolved) {
            return refused(real, "it overlaps microd's own data");
        }
    }
    for s in SENSITIVE {
        let p = home.join(s);
        if overlaps(real, &p) || p.canonicalize().is_ok_and(|r| overlaps(real, &r)) {
            return refused(real, format!("it overlaps ~/{s}, which can hold credentials or private history"));
        }
    }
    let fs = rustix::fs::fstatfs(&o.fd).map_err(|e| io_err("cannot inspect a filesystem", e.into()))?;
    if fs.f_type as i64 == V9FS_MAGIC {
        return refused(
            real,
            "it is on a Windows drive, where exclusions can't be enforced reliably; copy it to the Linux filesystem",
        );
    }
    let mounts = std::fs::read("/proc/self/mountinfo").map_err(|e| io_err("cannot read the mount table", e))?;
    if let Some(m) = mount_points(&mounts).find(|m| m != real && m.starts_with(real)) {
        return refused(real, format!("another filesystem is mounted inside it, at {m:?}"));
    }
    Ok(())
}

fn mount_points(mountinfo: &[u8]) -> impl Iterator<Item = PathBuf> + '_ {
    mountinfo.split(|b| *b == b'\n').filter_map(|l| l.split(|b| *b == b' ').nth(4)).map(unescape)
}

/// The kernel writes space, tab, newline and backslash as `\ooo`.
fn unescape(s: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let octal = s
            .get(i + 1..i + 4)
            .filter(|_| s[i] == b'\\')
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        out.push(octal.unwrap_or(s[i]));
        i += if octal.is_some() { 4 } else { 1 };
    }
    PathBuf::from(OsString::from_vec(out))
}

pub fn workspace(spec: &CellSpec) -> Result<Workspace> {
    let root = open(&spec.workspace)?;
    if !root.is_dir {
        return refused(&root.real, "a workspace must be a folder");
    }
    check_shareable(&root, spec)?;
    if let Some(home) = std::env::home_dir().and_then(|h| h.canonicalize().ok())
        && let Ok(rest) = root.real.strip_prefix(&home)
        && rest.iter().next().is_some_and(|c| c.as_encoded_bytes().starts_with(b"."))
    {
        return refused(&root.real, "hidden folders in your home hold app data and settings");
    }
    let stat = rustix::fs::fstat(&root.fd).map_err(|e| io_err("cannot inspect the workspace", e.into()))?;
    if stat.st_uid != rustix::process::getuid().as_raw() {
        return refused(&root.real, "you don't own it");
    }

    let mut ws = Workspace { root, mounts: vec![], placeholders: vec![], warnings: vec![] };
    let writable = spec.policy.workspace_access == Access::ReadWrite;

    // Drop exclusions already covered by a parent.
    let all = &spec.policy.exclude;
    let covered = |e: &RelPath| all.iter().any(|o| o != e && e.as_path().starts_with(o.as_path()));
    let mut hidden: Vec<(&Path, bool)> = vec![];
    for e in all.iter().filter(|e| !covered(e)) {
        match lookup(&ws.root, e.as_path())? {
            Some((_, is_dir)) => hidden.push((e.as_path(), is_dir)),
            None => ws.warnings.push(format!("excluded path {:?} doesn't exist, so nothing was hidden", e.as_path())),
        }
    }

    if writable {
        // Order matters: pins from the top down, then protection, then hiding.
        let mut pins: Vec<PathBuf> = hidden
            .iter()
            .flat_map(|(p, _)| p.ancestors().skip(1).filter(|a| !a.as_os_str().is_empty()).map(Path::to_owned))
            .filter(|a| !PROTECTED.iter().any(|(p, _)| a.starts_with(p)))
            .collect();
        pins.sort();
        pins.dedup();
        for rel in pins {
            let Some((fd, _)) = lookup(&ws.root, &rel)? else {
                return refused(&ws.root.real.join(rel), "it changed while the cell was being prepared");
            };
            ws.mounts.push(Mount { rel, kind: MountKind::Pin(fd) });
        }
        for (name, _) in PROTECTED {
            match lookup(&ws.root, Path::new(name))? {
                Some((fd, _)) => ws.mounts.push(Mount { rel: name.into(), kind: MountKind::ReadOnly(fd) }),
                None => ws.placeholders.push((*name).to_owned()),
            }
        }
    }
    for (p, is_dir) in hidden {
        let kind = if is_dir { MountKind::HideDir } else { MountKind::HideFile };
        ws.mounts.push(Mount { rel: p.to_owned(), kind });
    }
    Ok(ws)
}

/// Open a path inside the workspace without following any symlink.
fn lookup(root: &Opened, rel: &Path) -> Result<Option<(OwnedFd, bool)>> {
    let linked = || refused(&root.real.join(rel), "it involves a symbolic link, so it can't be protected");
    let how = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rustix::fs::openat2(&root.fd, rel, flags, Mode::empty(), how) {
        Ok(fd) => {
            let st = rustix::fs::fstat(&fd).map_err(|e| io_err("cannot inspect a path", e.into()))?;
            let kind = FileType::from_raw_mode(st.st_mode);
            // With O_PATH | O_NOFOLLOW the kernel returns a final link itself.
            if kind == FileType::Symlink {
                return linked();
            }
            Ok(Some((fd, kind == FileType::Directory)))
        }
        Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
        Err(Errno::LOOP) => linked(),
        Err(e) => Err(io_err(format!("cannot open {rel:?} in the workspace"), e.into())),
    }
}

/// Create an empty stand-in for each missing protected path, so the agent
/// can't create the real thing. Returns the mounts that make them read-only.
pub fn create_placeholders(ws: &Workspace) -> Result<Vec<Mount>> {
    let mut mounts = vec![];
    for name in &ws.placeholders {
        let is_dir = PROTECTED.iter().any(|(n, d)| n == name && *d);
        let made = if is_dir {
            rustix::fs::mkdirat(&ws.root.fd, name, Mode::RWXU)
        } else {
            let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC;
            rustix::fs::openat(&ws.root.fd, name, flags, Mode::RUSR | Mode::WUSR).map(drop)
        };
        match made {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(io_err(format!("cannot protect {name:?} in the workspace"), e.into())),
        }
        let Some((fd, _)) = lookup(&ws.root, Path::new(name))? else {
            return refused(&ws.root.real.join(name), "it changed while the cell was being prepared");
        };
        mounts.push(Mount { rel: name.into(), kind: MountKind::ReadOnly(fd) });
    }
    Ok(mounts)
}

/// Remove stand-ins that are still empty. Anything with content is left alone.
pub fn remove_placeholders(workspace: &Path, names: &[String]) {
    let Ok(root) = open(workspace) else { return };
    for (name, is_dir) in PROTECTED.iter().filter(|(n, _)| names.iter().any(|m| m == n)) {
        if *is_dir {
            // Fails, as intended, if the folder is not empty.
            let _ = rustix::fs::unlinkat(&root.fd, *name, AtFlags::REMOVEDIR);
        } else if let Ok(st) = rustix::fs::statat(&root.fd, *name, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && st.st_size == 0
        {
            let _ = rustix::fs::unlinkat(&root.fd, *name, AtFlags::empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_mountinfo() {
        let line = b"36 35 98:0 / /mnt/a\\040b\\134c rw - ext4 /dev/x rw\n";
        assert_eq!(mount_points(line).next().unwrap(), Path::new("/mnt/a b\\c"));
        assert_eq!(unescape(b"end\\04"), Path::new("end\\04"));
    }

    #[test]
    fn overlap_compares_whole_components() {
        assert!(overlaps(Path::new("/h/.config"), Path::new("/h/.config/gh")));
        assert!(!overlaps(Path::new("/h/.sshx"), Path::new("/h/.ssh")));
    }
}
