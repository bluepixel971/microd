//! Durable session records and the audit trail.
//!
//! A live session holds a file lock for its whole life. If the lock is free
//! but the record says "running", the supervisor died and the session is lost.
//! That survives crashes, reboots and reused process IDs.

use crate::{Error, Result, io};
use microd_policy::Access;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{DirBuilder, File, TryLockError};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    Preparing,
    Running,
    Exited,
    Failed,
    /// The supervisor or the machine died, so the outcome is unknown.
    Lost,
    Destroyed,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Preparing => "preparing",
            State::Running => "running",
            State::Exited => "exited",
            State::Failed => "failed",
            State::Lost => "lost",
            State::Destroyed => "destroyed",
        }
    }
    fn parse(s: &str) -> Self {
        [State::Preparing, State::Running, State::Exited, State::Failed, State::Destroyed]
            .into_iter()
            .find(|v| v.as_str() == s)
            .unwrap_or(State::Lost)
    }
    pub fn is_live(self) -> bool {
        matches!(self, State::Preparing | State::Running)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub id: String,
    pub state: State,
    pub program: String,
    pub workspace: PathBuf,
    /// The effective policy as JSON, exactly as it was enforced.
    pub policy: serde_json::Value,
    pub created_ms: i64,
    pub ended_ms: Option<i64>,
    pub exit_code: Option<i32>,
    pub exit_cause: Option<String>,
    pub peak_memory: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub seq: i64,
    pub at_ms: i64,
    pub session: String,
    pub kind: String,
    pub detail: String,
    pub hash: String,
}

pub struct Registry {
    db: Connection,
    dir: PathBuf,
}

/// Proof that this process supervises a session. Released when dropped.
pub struct Lease(#[allow(dead_code)] File);

pub(crate) struct Ending<'a> {
    pub state: State,
    pub code: Option<i32>,
    pub cause: &'a str,
    pub peak: Option<u64>,
}

const SCHEMA_VERSION: i64 = 1;
const SCHEMA: &str = "
CREATE TABLE session (
    id TEXT PRIMARY KEY, state TEXT NOT NULL, program TEXT NOT NULL, workspace TEXT NOT NULL,
    writable INTEGER NOT NULL, policy TEXT NOT NULL, placeholders TEXT NOT NULL,
    created_ms INTEGER NOT NULL, ended_ms INTEGER, exit_code INTEGER, exit_cause TEXT,
    peak_memory INTEGER, stop_requested INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE event (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, session TEXT NOT NULL,
    kind TEXT NOT NULL, detail TEXT NOT NULL, hash TEXT NOT NULL
) STRICT;
PRAGMA user_version = 1;";

const COLUMNS: &str = "id, state, program, workspace, policy, created_ms, ended_ms, exit_code, exit_cause, peak_memory";

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        id: r.get(0)?,
        state: State::parse(&r.get::<_, String>(1)?),
        program: r.get(2)?,
        workspace: PathBuf::from(r.get::<_, String>(3)?),
        policy: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
        created_ms: r.get(5)?,
        ended_ms: r.get(6)?,
        exit_code: r.get(7)?,
        exit_cause: r.get(8)?,
        peak_memory: r.get(9)?,
    })
}

fn chain(prev: &str, at: i64, session: &str, kind: &str, detail: &str) -> String {
    let mut h = Sha256::new();
    for part in [prev, &at.to_string(), session, kind, detail] {
        // Length first, so fields can't be shifted into one another.
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn record(db: &Connection, session: &str, kind: &str, detail: &str) -> rusqlite::Result<()> {
    let prev: Option<String> =
        db.query_row("SELECT hash FROM event ORDER BY seq DESC LIMIT 1", [], |r| r.get(0)).optional()?;
    let at = now();
    let hash = chain(prev.as_deref().unwrap_or(""), at, session, kind, detail);
    db.execute(
        "INSERT INTO event (at_ms, session, kind, detail, hash) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![at, session, kind, detail, hash],
    )?;
    Ok(())
}

impl Registry {
    /// Opens the registry and settles any session whose supervisor died.
    pub fn open(state_dir: &Path) -> Result<Self> {
        let locks = state_dir.join("locks");
        DirBuilder::new().recursive(true).mode(0o700).create(&locks).map_err(io(format!("cannot create {locks:?}")))?;
        std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(io(format!("cannot restrict {state_dir:?}")))?;
        let mut db = Connection::open(state_dir.join("registry.db"))?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        match tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? {
            0 => tx.execute_batch(SCHEMA)?,
            SCHEMA_VERSION => {}
            v => return Err(Error::Invalid(format!("the session registry is version {v}, from a newer microd"))),
        }
        tx.commit()?;
        let mut me = Self { db, dir: state_dir.to_owned() };
        me.recover()?;
        Ok(me)
    }

    fn lock_path(&self, id: &str) -> PathBuf {
        self.dir.join("locks").join(id)
    }

    fn try_lease(&self, id: &str) -> Result<Option<Lease>> {
        let path = self.lock_path(id);
        let f = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(io(format!("cannot open {path:?}")))?;
        match f.try_lock() {
            Ok(()) => Ok(Some(Lease(f))),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(io(format!("cannot lock {path:?}"))(e)),
        }
    }

    fn recover(&mut self) -> Result<()> {
        for s in self.sessions(false)?.into_iter().filter(|s| s.state.is_live()) {
            let Some(_lease) = self.try_lease(&s.id)? else { continue };
            // Holding the lock, read again: it may have just ended normally.
            if !self.get(&s.id)?.state.is_live() {
                continue;
            }
            microd_sandbox::stop(&s.id, Duration::ZERO)?;
            microd_sandbox::remove_placeholders(&s.workspace, &self.placeholders(&s.id)?);
            self.end(&s.id, Ending { state: State::Lost, code: None, cause: "supervisor-died", peak: None })?;
        }
        Ok(())
    }

    fn placeholders(&self, id: &str) -> Result<Vec<String>> {
        let s: String = self.db.query_row("SELECT placeholders FROM session WHERE id = ?1", [id], |r| r.get(0))?;
        Ok(serde_json::from_str(&s).unwrap_or_default())
    }

    /// Register a new session. Refuses a workspace that overlaps one in use,
    /// unless both only read: otherwise two cells could reach each other.
    pub(crate) fn begin(
        &mut self,
        id: &str,
        program: &str,
        workspace: &Path,
        policy: &microd_policy::EffectivePolicy,
        placeholders: &[String],
    ) -> Result<Lease> {
        let ws = workspace.to_str().ok_or_else(|| Error::Invalid("the workspace path must be valid UTF-8".into()))?;
        let writable = policy.workspace_access == Access::ReadWrite;
        let json = |e: serde_json::Error| Error::Invalid(format!("cannot store the policy: {e}"));
        let policy_json = serde_json::to_string(policy).map_err(json)?;
        let holders = serde_json::to_string(placeholders).map_err(json)?;
        let lease = self.try_lease(id)?.ok_or_else(|| Error::Invalid("session ID is already in use".into()))?;

        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut q =
                tx.prepare("SELECT id, workspace, writable FROM session WHERE state IN ('preparing', 'running')")?;
            let live =
                q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?)))?;
            for l in live {
                let (other, path, other_writable) = l?;
                let overlap = workspace.starts_with(&path) || Path::new(&path).starts_with(workspace);
                if overlap && (writable || other_writable) {
                    return Err(Error::Invalid(format!(
                        "session {other} is already using this workspace; stop it, or use a separate copy"
                    )));
                }
            }
        }
        tx.execute(
            "INSERT INTO session (id, state, program, workspace, writable, policy, placeholders, created_ms)
             VALUES (?1, 'preparing', ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, program, ws, writable, policy_json, holders, now()],
        )?;
        record(&tx, id, "session.created", &policy_json)?;
        tx.commit()?;
        Ok(lease)
    }

    pub(crate) fn running(&mut self, id: &str) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("UPDATE session SET state = 'running' WHERE id = ?1", [id])?;
        record(&tx, id, "session.started", "")?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn end(&mut self, id: &str, e: Ending<'_>) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE session SET state = ?2, exit_code = ?3, exit_cause = ?4, peak_memory = ?5, ended_ms = ?6 WHERE id = ?1",
            params![id, e.state.as_str(), e.code, e.cause, e.peak.map(|p| p as i64), now()],
        )?;
        let detail = serde_json::json!({ "state": e.state, "code": e.code, "cause": e.cause }).to_string();
        record(&tx, id, "session.ended", &detail)?;
        tx.commit()?;
        let _ = std::fs::remove_file(self.lock_path(id));
        Ok(())
    }

    pub(crate) fn request_stop(&mut self, id: &str) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("UPDATE session SET stop_requested = 1 WHERE id = ?1", [id])?;
        record(&tx, id, "session.stop-requested", "")?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn stop_requested(&self, id: &str) -> Result<bool> {
        Ok(self.db.query_row("SELECT stop_requested FROM session WHERE id = ?1", [id], |r| r.get(0))?)
    }

    pub(crate) fn mark_destroyed(&mut self, id: &str) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("UPDATE session SET state = 'destroyed' WHERE id = ?1", [id])?;
        record(&tx, id, "session.destroyed", "")?;
        tx.commit()?;
        Ok(())
    }

    /// Newest first.
    pub fn sessions(&self, include_destroyed: bool) -> Result<Vec<Session>> {
        let sql =
            format!("SELECT {COLUMNS} FROM session WHERE ?1 OR state != 'destroyed' ORDER BY created_ms DESC, id");
        let mut q = self.db.prepare(&sql)?;
        let rows = q.query_map([include_destroyed], row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Find a session by ID or by an unambiguous start of one.
    pub fn get(&self, id: &str) -> Result<Session> {
        let sql = format!("SELECT {COLUMNS} FROM session WHERE substr(id, 1, length(?1)) = ?1 LIMIT 2");
        let mut q = self.db.prepare(&sql)?;
        let mut found = q.query_map([id], row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        match (found.pop(), found.is_empty()) {
            (Some(s), true) if !id.is_empty() => Ok(s),
            (Some(_), _) => Err(Error::Invalid(format!("{id:?} matches more than one session"))),
            (None, _) => Err(Error::Invalid(format!("no session {id:?}"))),
        }
    }

    pub fn events(&self, session: Option<&str>) -> Result<Vec<Event>> {
        let mut q = self.db.prepare(
            "SELECT seq, at_ms, session, kind, detail, hash FROM event WHERE ?1 IS NULL OR session = ?1 ORDER BY seq",
        )?;
        let rows = q.query_map([session], |r| {
            Ok(Event {
                seq: r.get(0)?,
                at_ms: r.get(1)?,
                session: r.get(2)?,
                kind: r.get(3)?,
                detail: r.get(4)?,
                hash: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Returns the first event that doesn't match the chain, if any.
    /// This finds accidents and partial edits. Someone running as the same
    /// user could still rewrite the whole chain.
    pub fn verify_audit(&self) -> Result<Option<i64>> {
        let mut prev = String::new();
        for (i, e) in self.events(None)?.into_iter().enumerate() {
            if e.seq != i as i64 + 1 || chain(&prev, e.at_ms, &e.session, &e.kind, &e.detail) != e.hash {
                return Ok(Some(e.seq));
            }
            prev = e.hash;
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use microd_policy::EffectivePolicy;

    fn temp() -> (tempfile::TempDir, Registry) {
        let d = tempfile::tempdir().unwrap();
        let r = Registry::open(&d.path().join("s")).unwrap();
        (d, r)
    }

    #[test]
    fn overlapping_workspaces_are_refused() {
        let (_d, mut r) = temp();
        let rw = EffectivePolicy::default();
        let ro = EffectivePolicy { workspace_access: Access::ReadOnly, ..rw.clone() };
        let _a = r.begin("a", "x", Path::new("/w/p"), &rw, &[]).unwrap();
        for (id, p) in [("b", "/w/p"), ("c", "/w"), ("d", "/w/p/sub")] {
            assert!(r.begin(id, "x", Path::new(p), &ro, &[]).is_err(), "{p}");
        }
        let _e = r.begin("e", "x", Path::new("/w/p2"), &ro, &[]).unwrap();
        let _f = r.begin("f", "x", Path::new("/w/p2"), &ro, &[]).unwrap();
    }

    #[test]
    fn a_dead_supervisor_means_lost_and_history_is_kept() {
        let (d, mut r) = temp();
        let lease = r.begin("a", "x", Path::new("/w"), &EffectivePolicy::default(), &[]).unwrap();
        r.running("a").unwrap();
        assert_eq!(Registry::open(&d.path().join("s")).unwrap().get("a").unwrap().state, State::Running);
        drop(lease);
        assert_eq!(Registry::open(&d.path().join("s")).unwrap().get("a").unwrap().state, State::Lost);
    }

    #[test]
    fn audit_notices_edits_and_deletions() {
        let (_d, mut r) = temp();
        let _l = r.begin("a", "x", Path::new("/w"), &EffectivePolicy::default(), &[]).unwrap();
        r.running("a").unwrap();
        r.request_stop("a").unwrap();
        assert_eq!(r.verify_audit().unwrap(), None);
        r.db.execute("UPDATE event SET detail = 'forged' WHERE seq = 2", []).unwrap();
        assert_eq!(r.verify_audit().unwrap(), Some(2));
        r.db.execute("DELETE FROM event WHERE seq = 2", []).unwrap();
        assert!(r.verify_audit().unwrap().is_some());
    }

    #[test]
    fn prefixes_must_be_unambiguous() {
        let (_d, mut r) = temp();
        let p = EffectivePolicy::default();
        let _a = r.begin("ab1", "x", Path::new("/1"), &p, &[]).unwrap();
        let _b = r.begin("ab2", "x", Path::new("/2"), &p, &[]).unwrap();
        assert_eq!(r.get("ab1").unwrap().id, "ab1");
        for bad in ["ab", "", "zz", "%"] {
            assert!(r.get(bad).is_err(), "{bad:?}");
        }
    }
}
