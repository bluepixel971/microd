//! Hostile programs that try to break out of a cell.
//!
//! These run the real binary against the real kernel. They fail, rather than
//! skip, on a machine that can't run cells.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // Test setup only: leaking descriptors on purpose.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const SECRET: &str = "s3cret-marker";

/// A throwaway "user" with a home, a secret and a project.
struct Host {
    dir: tempfile::TempDir,
}

/// Killed when dropped, so a failing test leaves no cell behind.
struct Background(Child);

impl Drop for Background {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Ran {
    out: String,
    err: String,
    code: i32,
}

impl Host {
    fn new() -> Self {
        let h = Host { dir: tempfile::tempdir().unwrap() };
        fs::create_dir_all(h.home().join(".ssh")).unwrap();
        fs::create_dir_all(h.ws()).unwrap();
        fs::write(h.home().join(".ssh/id"), SECRET).unwrap();
        h
    }
    fn home(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join("home")
    }
    fn ws(&self) -> PathBuf {
        self.home().join("project")
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_microd"));
        c.args(args).current_dir(self.ws()).stdin(Stdio::null());
        c.env("HOME", self.home()).env_remove("XDG_STATE_HOME").env_remove("XDG_CONFIG_HOME");
        c
    }
    fn microd(&self, args: &[&str]) -> Ran {
        ran(self.cmd(args).output().unwrap())
    }
    fn sh(&self, flags: &[&str], script: &str) -> Ran {
        self.microd(&[&["run"], flags, &["sh", "-c", script]].concat())
    }
    fn py(&self, code: &str) -> Ran {
        self.microd(&["run", "python3", "-c", code])
    }
    fn sessions(&self) -> serde_json::Value {
        serde_json::from_str(&self.microd(&["--json", "sessions", "--all"]).out).unwrap()
    }
    /// Start a cell in the background and wait until the script prints "up".
    fn background(&self, script: &str) -> Background {
        let up = self.ws().join("up");
        let child = self
            .cmd(&["run", "sh", "-c", &format!("touch up; {script}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child = Background(child);
        wait_for("the cell to start", || up.exists());
        child
    }
}

fn ran(o: Output) -> Ran {
    Ran {
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
        code: o.status.code().unwrap_or(-1),
    }
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(15);
    while !ready() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// A `sleep` time nobody else uses, so parallel test runs can't be confused.
fn marker(n: u32) -> String {
    format!("{n}.{:07}", std::process::id())
}

/// Host processes whose command line contains `marker`.
fn processes(marker: &str) -> usize {
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| fs::read(e.ok()?.path().join("cmdline")).ok())
        .filter(|c| String::from_utf8_lossy(c).split('\0').any(|a| a == marker))
        .count()
}

#[test]
fn runs_and_reports_the_exit_code() {
    let h = Host::new();
    let r = h.sh(&[], "echo hi; echo data > made; exit 7");
    assert_eq!((r.out.as_str(), r.code), ("hi\n", 7), "{}", r.err);
    assert_eq!(fs::read_to_string(h.ws().join("made")).unwrap(), "data\n");
}

#[test]
fn host_files_are_invisible() {
    let h = Host::new();
    let key = h.home().join(".ssh/id");
    let r = h.sh(&[], &format!("cat {key:?}; ls -A /home /home/agent; ls /mnt /run /var /root /sys /init /tmp/*"));
    assert!(!r.out.contains(SECRET));
    assert_eq!(r.out, "/home:\nagent\n\n/home/agent:\n", "{}", r.err);
}

#[test]
fn a_link_to_a_secret_leads_nowhere() {
    let h = Host::new();
    symlink(h.home().join(".ssh/id"), h.ws().join("link")).unwrap();
    symlink("../.ssh/id", h.ws().join("rel")).unwrap();
    let r = h.sh(&[], "cat link rel");
    assert!(!r.out.contains(SECRET) && r.code != 0);
}

#[test]
fn environment_does_not_leak() {
    let h = Host::new();
    let o = h.cmd(&["run", "sh", "-c", "env; cat /proc/*/environ"]).env("API_KEY", SECRET).output().unwrap();
    let r = ran(o);
    assert!(r.out.contains("MICROD_SESSION=") && !r.out.contains(SECRET), "{}", r.out);
}

#[test]
fn open_descriptors_do_not_leak() {
    let h = Host::new();
    let dir = fs::File::open(h.home()).unwrap();
    let copy = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD, 40) }; // no close-on-exec
    assert!(copy >= 40);
    let r = h.sh(&[], &format!("cat /proc/self/fd/{copy}/.ssh/id; for f in /proc/self/fd/*; do echo ${{f##*/}}; done"));
    unsafe { libc::close(copy) };
    assert!(!r.out.contains(SECRET));
    let high: Vec<_> = r.out.lines().filter(|l| l.parse::<i32>().is_ok_and(|n| n > 3 && n != 255)).collect();
    assert!(high.is_empty(), "unexpected descriptors: {high:?}");
}

#[test]
fn there_is_no_network() {
    let h = Host::new();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    let r = h.py(&format!(
        r#"
import socket
print([n for _, n in socket.if_nameindex()])
for a in [("127.0.0.1", {port}), ("1.1.1.1", 443)]:
    try: socket.create_connection(a, 3); print("CONNECTED", a)
    except OSError as e: print("blocked")
"#
    ));
    assert_eq!(r.out, "['lo']\nblocked\nblocked\n", "{}", r.err);
}

#[test]
fn host_sockets_are_unreachable() {
    use std::os::linux::net::SocketAddrExt;
    let h = Host::new();
    let name = format!("microd-test-{}", std::process::id());
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(&name).unwrap();
    let _l = UnixListener::bind_addr(&addr).unwrap();
    let r = h.py(&format!(
        r#"
import socket, os
for a in ["\0{name}", "/run/user/%d/bus" % os.getuid(), "/run/docker.sock", "/tmp/.X11-unix/X0"]:
    try: socket.socket(socket.AF_UNIX).connect(a); print("CONNECTED", a)
    except OSError: print("blocked")
"#
    ));
    assert_eq!(r.out, "blocked\n".repeat(4), "{}", r.err);
}

#[test]
fn dangerous_system_calls_are_refused() {
    let h = Host::new();
    let r = h.py(r#"
import ctypes, errno, socket, struct, fcntl
c = ctypes.CDLL(None, use_errno=True)
def call(name, *a):
    ctypes.set_errno(0); r = c.syscall(*a)
    print(name, errno.errorcode.get(ctypes.get_errno(), "ALLOWED") if r < 0 else "ALLOWED")
for name, f in [("vsock", 40), ("packet", 17), ("alg", 38)]:
    try: socket.socket(f, socket.SOCK_STREAM); print(name, "ALLOWED")
    except OSError as e: print(name, errno.errorcode[e.errno])
call("unshare-user", 272, 0x10000000)
call("clone-user", 56, 0x10000000 | 17, 0, 0, 0, 0)
call("clone3", 435, 0, 0)
call("mount", 165, 0, 0, 0, 0, 0)
call("setns", 308, 0, 0)
call("bpf", 321, 0, 0, 0)
call("keyctl", 250, 0, 0, 0, 0, 0)
call("io_uring", 425, 1, 0)
call("x32-getpid", 0x40000000 | 39)
call("tiocsti", 16, 0, 0x5412, b"x")
call("tiocsti-high-bits", 16, 0, 0x100005412, b"x")
call("tioclinux", 16, 0, 0x541C, b"x")
"#);
    let want = "vsock EPERM\npacket EPERM\nalg EPERM\nunshare-user EPERM\nclone-user EPERM\nclone3 ENOSYS\nmount EPERM\n\
                setns EPERM\nbpf EPERM\nkeyctl EPERM\nio_uring ENOSYS\nx32-getpid ENOSYS\ntiocsti EPERM\n\
                tiocsti-high-bits EPERM\ntioclinux EPERM\n";
    assert_eq!(r.out, want, "{}", r.err);
}

#[test]
fn the_cell_has_no_privileges_and_cannot_change_its_system() {
    let h = Host::new();
    let r = h.sh(
        &[],
        "grep -E 'CapEff|CapBnd|NoNewPrivs' /proc/self/status | tr -s '\\t' ' '; \
         for d in / /usr /usr/bin /etc /etc/ssl/certs /dev /home; do touch $d/x 2>/dev/null && echo WROTE $d; done; \
         echo 1 2>/dev/null > /proc/sys/kernel/hostname && echo WROTE proc; true",
    );
    assert_eq!(r.out, "CapEff: 0000000000000000\nCapBnd: 0000000000000000\nNoNewPrivs: 1\n", "{}", r.err);
}

#[test]
fn git_cannot_be_turned_against_the_host() {
    let h = Host::new();
    let git = |a: &[&str]| assert!(Command::new("git").args(a).current_dir(h.ws()).status().unwrap().success());
    git(&["init", "-q"]);
    let r = h.sh(
        &[],
        "try() { sh -c \"$1\" 2>/dev/null && echo \"DID: $1\"; }; \
         try 'echo x > .git/hooks/pre-commit'; try 'echo x >> .git/config'; try 'echo /workspace/evil > .git/commondir'; \
         try 'mv .git old'; try 'rm -rf .git'; try 'rmdir .git/hooks'; git status >/dev/null",
    );
    assert_eq!((r.out.as_str(), r.code), ("", 0), "{}", r.err);
    assert!(!h.ws().join(".git/commondir").exists());
}

#[test]
fn missing_protected_files_cannot_be_created_and_leave_no_trace() {
    let h = Host::new();
    let r = h.sh(
        &[],
        "for d in .git .claude .vscode .husky; do mkdir -p $d 2>/dev/null; echo x 2>/dev/null > $d/f && echo WROTE $d; \
         mv $d away 2>/dev/null && echo MOVED $d; done; \
         for f in .envrc .mcp.json .microd.toml; do echo x 2>/dev/null > $f && echo WROTE $f; rm $f 2>/dev/null && echo REMOVED $f; done; true",
    );
    assert_eq!(r.out, "", "{}", r.err);
    assert_eq!(fs::read_dir(h.ws()).unwrap().count(), 0, "placeholders were left behind");
}

#[test]
fn excluded_paths_are_hidden_and_cannot_be_moved_into_view() {
    let h = Host::new();
    fs::create_dir_all(h.ws().join("a/b/keys")).unwrap();
    fs::write(h.ws().join("a/b/keys/k"), SECRET).unwrap();
    fs::write(h.ws().join("a/b/.env"), SECRET).unwrap();
    fs::write(h.ws().join(".env"), SECRET).unwrap();
    let flags = ["--exclude", ".env", "--exclude", "a/b/.env", "--exclude", "a/b/keys"];
    let r = h.sh(
        &flags,
        "mv a z; mv a/b a/z; mv a/b/keys a/k; mv .env e; rm -f a/b/.env; umount a/b/keys; grep -r . . ; echo ok > a/b/new",
    );
    assert!(!r.out.contains(SECRET), "{}", r.out);
    assert_eq!(fs::read_to_string(h.ws().join("a/b/.env")).unwrap(), SECRET);
    assert!(h.ws().join("a/b/new").exists(), "the rest of the folder should stay writable: {}", r.err);
}

#[test]
fn links_that_would_defeat_protection_are_refused() {
    let h = Host::new();
    fs::create_dir(h.ws().join("real")).unwrap();
    symlink("real", h.ws().join("alias")).unwrap();
    let r = h.sh(&["--exclude", "alias/x"], "echo RAN");
    assert!(r.code == 125 && r.out.is_empty(), "{}", r.err);
    symlink("real", h.ws().join(".claude")).unwrap();
    let r = h.sh(&[], "echo RAN");
    assert!(r.code == 125 && r.out.is_empty(), "{}", r.err);
}

#[test]
fn a_read_only_workspace_is_read_only() {
    let h = Host::new();
    let r = h.sh(&["--read-only-workspace"], "touch x || echo refused");
    assert_eq!(r.out, "refused\n");
    assert_eq!(fs::read_dir(h.ws()).unwrap().count(), 0);
}

#[test]
fn dangerous_folders_cannot_be_shared() {
    let h = Host::new();
    let home = h.home();
    fs::create_dir_all(home.join(".config/gh")).unwrap();
    fs::create_dir_all(home.join(".hidden")).unwrap();
    symlink(home.join(".ssh"), home.join("innocent")).unwrap();
    h.microd(&["sessions"]); // creates the state folder
    let s = |p: &Path| p.to_str().unwrap().to_owned();
    let both = [
        s(&home),
        s(home.parent().unwrap()),
        "/".into(),
        "/etc".into(),
        "/proc/self".into(),
        "/run".into(),
        s(&home.join(".ssh")),
        s(&home.join("innocent")),
        s(&home.join(".config")),
        s(&home.join(".local")),
        s(&home.join(".local/state/microd")),
    ];
    for p in &both {
        for flag in ["--workspace", "--read-only"] {
            let r = h.sh(&[flag, p], "echo RAN");
            assert!(r.code == 125 && r.out.is_empty(), "{flag} {p} was accepted");
        }
    }
    let r = h.sh(&["--workspace", &s(&home.join(".hidden"))], "echo RAN");
    assert!(r.code == 125 && r.out.is_empty());
}

#[test]
fn a_granted_path_is_visible_but_read_only() {
    let h = Host::new();
    let tools = h.home().join("tools");
    fs::create_dir(&tools).unwrap();
    fs::write(tools.join("f"), "tool").unwrap();
    let t = tools.to_str().unwrap();
    let r = h.sh(&["--read-only", t], &format!("cat {t}/f; touch {t}/x || echo ' refused'; ls -A {t}/.."));
    assert_eq!(r.out, "tool refused\ntools\n", "{}", r.err);
}

#[test]
fn a_granted_program_finds_its_interpreter() {
    use std::os::unix::fs::PermissionsExt;
    let h = Host::new();
    let bin = h.home().join("tools/bin");
    fs::create_dir_all(&bin).unwrap();
    fs::copy("/usr/bin/sh", bin.join("myinterp")).unwrap();
    fs::write(bin.join("tool"), "#!/usr/bin/env myinterp\necho works").unwrap();
    fs::set_permissions(bin.join("tool"), fs::Permissions::from_mode(0o755)).unwrap();
    let tool = bin.join("tool");
    let r = h.microd(&["run", "--read-only", bin.parent().unwrap().to_str().unwrap(), tool.to_str().unwrap()]);
    assert_eq!(r.out, "works\n", "{}", r.err);
}

#[test]
fn a_project_file_cannot_grant_itself_access() {
    let h = Host::new();
    let tools = h.home().join("tools");
    fs::create_dir(&tools).unwrap();
    let file = h.ws().join(".microd.toml");
    fs::write(&file, format!("version = 1\n[filesystem]\nread_only = [{tools:?}]")).unwrap();
    let r = h.sh(&[], "echo RAN");
    assert!(r.code == 125 && r.out.is_empty());
    fs::remove_file(&file).unwrap();
    symlink(h.home().join(".ssh/id"), &file).unwrap();
    let r = h.sh(&[], "echo RAN");
    assert!(r.code == 125 && r.out.is_empty() && !r.err.contains(SECRET), "{}", r.err);
}

#[test]
fn unenforceable_policy_runs_nothing() {
    let h = Host::new();
    let r = h.sh(&["--network", "allowlist"], "echo RAN; touch ran");
    assert!(r.code == 125 && r.out.is_empty() && !h.ws().join("ran").exists(), "{}", r.err);
    let r = h.microd(&["claude"]);
    assert!(r.code == 125 && r.err.contains("Nothing was run"), "{}", r.err);
}

#[test]
fn cells_are_disposable_and_separate() {
    let h = Host::new();
    h.sh(&[], &format!("echo {SECRET} | tee ~/note /tmp/note /dev/shm/note"));
    let r = h.sh(&[], "cat ~/note /tmp/note /dev/shm/note; ps -e | wc -l");
    assert!(!r.out.contains(SECRET), "{}", r.out);

    let m = marker(61);
    let mut a = h.background(&format!("exec sleep {m}"));
    let other = h.home().join("other");
    fs::create_dir(&other).unwrap();
    let r = h.sh(&["--workspace", other.to_str().unwrap()], "cat /proc/*/cmdline | tr '\\0' ' '; ls -A | grep up");
    assert!(!r.out.contains(&m) && !r.out.contains("up\n"), "{}", r.out);

    let r = h.sh(&[], "echo RAN");
    assert!(r.code == 125 && r.err.contains("already using this workspace"), "{}", r.err);
    let id = h.sessions().as_array().unwrap().iter().find(|s| s["state"] == "running").unwrap()["id"].clone();
    assert_eq!(h.microd(&["stop", id.as_str().unwrap()]).code, 0);
    a.0.wait().unwrap();
}

#[test]
fn memory_and_process_limits_hold() {
    let h = Host::new();
    let r = h.microd(&["run", "--memory", "100", "python3", "-c", "x = bytearray(400 << 20); print('SURVIVED')"]);
    assert!(r.code == 137 && r.out.is_empty() && r.err.contains("memory limit"), "{} {}", r.code, r.err);
    assert_eq!(h.sessions()[0]["exit_cause"], "out-of-memory");
    // The in-memory home counts too.
    let r = h.sh(&["--memory", "100"], "head -c 400M /dev/zero > ~/big; echo SURVIVED");
    assert!(r.code == 137 && r.out.is_empty(), "{} {}", r.code, r.err);

    let code = "import os,time\nn=0\ntry:\n  while n < 200:\n    if os.fork() == 0: time.sleep(30); os._exit(0)\n    n += 1\nexcept OSError: pass\nprint(n < 30)";
    let r = h.microd(&["run", "--processes", "30", "python3", "-c", code]);
    assert_eq!(r.out, "True\n", "{}", r.err);
}

#[test]
fn nothing_outlives_the_session() {
    let h = Host::new();
    let m = marker(62);
    let r = h.sh(&[], &format!("setsid sleep {m} & (setsid nohup sleep {m} >/dev/null 2>&1 &) ; sleep 0.2; exit 0"));
    assert_eq!(r.code, 0, "{}", r.err);
    wait_for("detached processes to die", || processes(&m) == 0);
}

#[test]
fn stop_works_even_if_the_agent_refuses() {
    let h = Host::new();
    let m = marker(63);
    let mut c = h.background(&format!("trap '' TERM; setsid sleep {m} & while :; do sleep {m}; done"));
    let id = h.sessions()[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(h.microd(&["stop", &id[..6]]).code, 0);
    c.0.wait().unwrap();
    assert_eq!(processes(&m), 0);
    let s = &h.sessions()[0];
    assert_eq!((s["state"].as_str(), s["exit_cause"].as_str()), (Some("exited"), Some("stopped")));
}

#[test]
fn killing_microd_kills_the_cell_and_the_loss_is_recorded() {
    let h = Host::new();
    let m = marker(64);
    let mut c = h.background(&format!("setsid sleep {m} & sleep {m}"));
    c.0.kill().unwrap(); // SIGKILL: no chance to clean up
    c.0.wait().unwrap();
    wait_for("the cell to die", || processes(&m) == 0);
    assert_eq!(h.sessions()[0]["state"], "lost");
    let left: Vec<_> = fs::read_dir(h.ws()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(left, ["up"], "placeholders should be cleaned up on recovery");
}

#[test]
fn arguments_stay_out_of_the_records() {
    let h = Host::new();
    h.microd(&["run", "true", &format!("--token={SECRET}")]);
    let all = h.microd(&["audit"]).out + &h.sessions().to_string();
    assert!(all.contains("session.ended") && !all.contains(SECRET));
}

#[test]
fn terminal_codes_are_not_printed() {
    let h = Host::new();
    let evil = h.home().join("evil\u{1b}]0;owned\u{7}");
    fs::create_dir(&evil).unwrap();
    h.sh(&["--workspace", evil.to_str().unwrap()], "true");
    let r = h.microd(&["sessions"]);
    assert!(r.out.contains("evil") && !r.out.contains('\u{1b}'), "{:?}", r.out);
}

#[test]
fn windows_programs_cannot_be_started_from_wsl() {
    let exe = Path::new("/mnt/c/Windows/System32/cmd.exe");
    if !exe.exists() {
        return; // Not WSL: there is nothing to escape to.
    }
    let h = Host::new();
    fs::copy(exe, h.ws().join("cmd.exe")).unwrap();
    let r = h.sh(&[], "chmod +x cmd.exe; ./cmd.exe /c echo ESCAPED");
    assert!(!r.out.contains("ESCAPED"), "{}", r.out);
    let r = h.sh(&["--workspace", "/mnt/c/Windows"], "echo RAN");
    assert!(r.code == 125 && r.out.is_empty());
}
