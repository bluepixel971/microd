# Platform capabilities

What each platform can enforce. **"Planned" means there is no code yet.** `microd capabilities` reports the same for your machine.

## 1. Levels

| Level | Boundary | Stops | Doesn't stop |
|---|---|---|---|
| 1 | OS sandbox | Ordinary malicious code, credential theft, unwanted network use | Kernel exploits |
| 2 | Level 1 plus a tighter syscall list and an overlay workspace | Also: silent changes to your files; fewer kernel bugs reachable | Kernel exploits, though it is harder |
| 3 | Lightweight VM per cell | Also: kernel exploits inside the cell | Hypervisor exploits |
| 4 | Dedicated VM or machine, with service cells in VMs too | Closest to Qubes | Hardware attacks |

A level describes a mechanism; it is not a score. Level 1 on macOS is not equal to level 1 on Linux.

## 2. Platforms

| Guarantee | Linux L1 | macOS L1 | Windows L1 | VM (L3), any host |
|---|---|---|---|---|
| Unlisted files are invisible | Yes, mount namespace | No: denied, but paths may be detectable | No: denied by ACLs | Yes |
| Write limits | Yes | Yes, Seatbelt | Yes, write-restricted token | Yes |
| Network only through the provider | Yes, empty network namespace | Yes, Seatbelt rule | Only with a dedicated user and firewall rules; needs admin setup | Yes, no network card |
| Can't see host processes | Yes | Partly | Partly | Yes |
| Kill the whole process tree | Yes, cgroup | Best effort | Yes, Job Object | Yes |
| Hard memory and CPU limits | Yes, cgroup v2 | **No reliable equivalent** | Yes, Job Object | Yes |
| Pause and resume | Yes, cgroup freezer | Best effort | No supported way | Yes |
| Own kernel | No | No | No | **Yes** |
| microd status | **Implemented, offline only** (x86_64) | Planned | Planned | Planned, next backend |

Only the Linux column is implemented and tested, except pause and resume, which has no command yet. The rest comes from documentation and must be proven by tests before it is advertised.

### Linux

- **bubblewrap** builds the namespaces and mounts. It is widely used, needs no root, and saves us from writing the riskiest code ourselves. microd requires a root-owned system copy with the features it needs.
- **seccomp** filters are installed by bubblewrap just before the agent starts.
- **Landlock** is planned as a further layer, applied by a small program inside the cell (`microd-init`).
- **The filter denies**: new user namespaces, `AF_VSOCK`, `AF_PACKET`, `bpf`, `perf_event_open`, `keyctl`, mount calls, typing into your terminal (`TIOCSTI`), `io_uring` (it can open sockets without the filter seeing them) and foreign syscall ABIs. `clone3` returns "not implemented", because seccomp cannot read its arguments; programs then fall back to `clone`.
- **Landlock** features depend on its ABI version. Version 7 (this machine) has no control over UDP (version 10) or named Unix sockets (version 9), so the namespaces and seccomp are the primary controls for those.
- **cgroup v2** through the user's systemd session. If limits are requested and unavailable, the session does not start.
- **AppArmor and SELinux** stay under the distribution's control. Some distributions restrict user namespaces; `microd doctor` detects that and never turns the restriction off.

**WSL2** is treated as its own platform because Windows interop is an escape route (see the [threat model](../security/THREAT_MODEL.md)). Workspaces on Windows drives (`/mnt/c`) are refused: that filesystem ignores case, which can defeat exclusion rules.

### macOS

Seatbelt is the practical level 1. `sandbox-exec` has been deprecated for years but works, and agent vendors depend on it. Apple offers no supported replacement for sandboxing arbitrary command-line tools: App Sandbox needs signed, entitled apps. We treat it as **useful but at risk of removal**, detect it at run time and fail closed. Behaviour on current macOS releases still has to be checked. The durable answer is Virtualization.framework, with the limit that the guest is Linux, so Xcode builds can't run inside.

### Windows

The practical level 1 follows [the design OpenAI published for Codex](https://openai.com/index/building-codex-windows-sandbox/): dedicated local users, write-restricted tokens, Job Objects, and firewall rules bound to those users. It needs one-time admin setup, because Windows can't bind a firewall rule to a restricted token. They found AppContainer strong but too narrow for general development tools. Windows Sandbox isn't available on Home editions.

**Until then, Windows users can run microd inside WSL2.** That is a supported route, not a native backend, and we should say so.

### VM backend

This is the backend that makes microd Qubes-like, and one Linux guest serves all three hosts:

- Hypervisors: KVM on Linux, Virtualization.framework on macOS, Hyper-V on Windows.
- The guest runs the same `microd-init` and the same Landlock and seccomp layers.
- No network card: the only link is a socket carrying calls and proxy traffic.
- To evaluate: libkrun, Firecracker and Cloud Hypervisor, on file sharing, start time and licence.
