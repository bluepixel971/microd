# microd architecture

Status, 2026-12-28: **milestone 1 is implemented** (offline, disposable cells on Linux and WSL2). Everything else here is design. The [roadmap](../ROADMAP.md) says which is which.

This merges three specifications: the original brief, the brain and encryption extension, and the agent catalogue.

microd runs AI coding agents in separate compartments and controls everything that crosses between them. It applies the [Qubes OS](https://doc.qubes-os.org/en/latest/introduction/intro.html) model to agents: assume the software inside will be compromised, then **confine, control and contain the damage**. It applies that to what an agent can *do* and to what it can *remember*.

**Runtime:** [agent isolation](../security/AGENT_ISOLATION.md) · [platforms](PLATFORM_CAPABILITIES.md)
**Brain:** [architecture](../brain/BRAIN_ARCHITECTURE.md) · [memory and learning](../brain/MEMORY_AND_LEARNING.md)
**Security:** [threat model](../security/THREAT_MODEL.md) · [memory firewall](../security/MEMORY_FIREWALL.md) · [encryption and keys](../security/ENCRYPTION_AND_KEY_MANAGEMENT.md)
**Control:** [MCP](../mcp/MCP_CONTROL_PLANE.md) · [decisions](DECISIONS.md)

## 1. The model, taken from Qubes

| Qubes OS | microd | What carries over |
|---|---|---|
| Qube | **Cell** | A compartment with a purpose, a nature (template) and a level of trust |
| dom0 / admin qube | **Controller** | The only component that can create cells or change policy. Runs no agent code and has no network code |
| Template | **Template** | Read-only root with the OS and toolchains. A cell cannot modify its template |
| App qube | **Project cell** | Borrows the template root and keeps only its own home |
| Disposable | **Disposable cell** | Fresh state each time, destroyed on exit |
| Net qube, `sys-net`, `sys-firewall` | **Net provider** | A cell reaches the network only through a separate service. No provider means offline |
| qrexec and its policy | **Calls** | The only way across a boundary: named service, source, target, then `allow`, `ask` or `deny` |
| Admin API | **Admin calls** | Management uses the same calls and policy. The MCP server is a front end to it |
| Split GPG | **Split credentials** | A secret stays in a service; cells ask for an operation, not for the key |
| Coloured window borders | **Trust labels** | Each cell shows its trust level (see the limit below) |

We say "cell" rather than "qube" because microd is not part of or endorsed by the Qubes project.

### Where microd differs from Qubes

- **The boundary.** Qubes isolates with Xen virtual machines. microd's first backend shares the host kernel, so a kernel exploit escapes it. The VM backend (level 3) is the one that matches the Qubes idea, and the design is shaped around it from the start.
- **The host.** In Qubes, dom0 is offline and does almost nothing else. microd's controller runs on an ordinary desktop. If the host is already compromised, microd cannot help.
- **Labels.** Qubes borders are unforgeable because dom0 draws them. An agent controls its own terminal output and can imitate any label. The trustworthy view is `microd sessions` in another terminal.

## 2. Components

```text
 host user
    |  CLI            (later: dashboard / remote API)
    v
+---------------------- controller (trusted) ----------------------+
|  control plane: every request = principal + call + policy check  |
|  policy compiler | session lifecycle | registry | audit          |
+-----+----------------------+-------------------------+-----------+
      | launch, limits, kill | calls (one channel      | rules
      |                      |        per cell)        |
+-----v------+         +-----v------+           +------v-------+
|  cell A    |         |  cell B    |           | net provider |
|  init      |         |  init      |           | (own sandbox)|---> internet
|  agent     |         |  agent     |           +------^-------+
+-----+------+         +-----+------+                  |
      +----------------------+--- only network path ---+
```

- **Controller**: one supervisor process per session, plus a shared on-disk registry. There is no long-lived root daemon. It treats every byte from a cell as hostile.
- **microd-init**: a small static program that starts inside the cell, applies the last restrictions, relays calls and proxy traffic, then runs the agent. It is *not* trusted after the agent starts.
- **Net provider**: a separate, sandboxed process, so a bug in HTTP or DNS parsing is not a bug in the controller.
- **Backend**: creates the boundary. It must state what it can enforce; the policy compiler refuses anything it cannot.

**Rule for every interface:** a backend may only assume "files are shared by mount" and "calls travel over one byte stream". It must not rely on shared process IDs, passing file descriptors into the cell, or host paths existing inside it. Those would all break in a VM.

## 3. Agents, cells, sessions and lifecycle

| Thing | What it is | Lifetime |
|---|---|---|
| **Agent** | A security identity you create, such as `rust-agent`. It owns one brain, one set of keys and its permissions | Until you delete it |
| **Cell** | The compartment an agent runs in: template, policy, private home | Per agent, or disposable |
| **Session** | One run of a cell | Minutes to days; the record stays |
| **Program** | Claude Code, Codex and so on | Replaceable |
| **Provider** | The model service it talks to | Replaceable |

**Identity never comes from the program, provider, model or account.** Two Claude Code agents are as separate as Claude Code and Codex.

### Changing provider

The specifications ask for two things that pull against each other: a brain that survives a change of provider, and no provider ever seeing data gathered under another. microd settles it like this:

- Each agent lists the providers it may use. Starting it with any other is refused.
- Starting a different agent, or a new one, gets its own empty brain. That is the normal case.
- To move an agent to a new provider you say so (`microd agent rebind`). It shows what the new provider could now see, needs approval and is audited.
- The program's own files (`.claude`, `.codex`) are kept per agent **and** per program. They never move across; only the brain does.

### Lifecycle

```text
created -> preparing -> running <-> paused
               |           |          |
               |           +-> stopping -> exited
               +-> failed
running / paused / stopping --(supervisor or machine died)--> lost
exited / failed / lost --destroy--> destroyed (record kept, data removed)
```

- **preparing** compiles policy, checks capabilities and builds the boundary. Any problem goes to `failed`; the agent never starts with less than was asked for.
- **stopping** sends SIGTERM, waits, then kills the whole cgroup, including processes that detached themselves.
- **exited** records the cause: exit code, signal, out of memory, time limit or stopped by a user.
- **Recovery:** each supervisor holds a file lock. On the next command, a "running" record with a free lock becomes `lost`, and anything left over is cleaned up. IDs are never matched on PID alone, because PIDs are reused.

A session record will hold (today it lacks the agent version, owner, parent and platform): ID, cell, agent and detected version, platform, workspace, owner, parent session, timestamps, requested policy, **effective** policy, backend and isolation level, peak resource use and exit cause.

## 4. Agent and provider catalogues

An **agent program** manages tools and context. A **provider** serves a model. They are separate catalogues, in `crates/microd-core/catalogue/`.

An agent is described by **data, not code**. You can add one without touching microd by putting a file in `~/.config/microd/agents/`:

```toml
id = "mine"
name = "My agent"
kind = "cli"              # cli | ide | framework | cloud
binaries = ["mine"]
```

This differs from the suggested `AgentAdapter` trait, whose `launch` and `stop` methods would let an adapter start processes itself. The rule is that no adapter can bypass microd, so adapters get no way to try. Where an agent needs logic, such as finding its version, a small internal trait will return *descriptions* that the controller checks and acts on.

| Support | Meaning | Today |
|---|---|---|
| `starts` | Its binary has been started in a cell with `--version`. **Not a full task** | Claude Code, Codex |
| `packaged` | Its published package was looked up; not tried in a cell | 17 agents |
| `listed` | A target; nothing checked | 9 agents |

Before an agent moves up, someone checks its install method, platforms, config, credential and history locations, MCP support, headless mode, providers and network needs, and records the date.

- **GLM is a provider, not an agent program.** We have not confirmed that it has a command-line agent of its own, so there is no `microd glm`. It will be used through an agent that supports it.
- **Editors** (Cursor, Windsurf, and extensions such as Roo Code) run on your desktop, outside any cell. Only their command-line versions can be isolated, and microd says so.
- **Cloud agents** (Devin) run on their vendor's machines. microd can't isolate them.
- **Frameworks** (AutoGen, CrewAI, LangGraph) are libraries. Your program that uses them runs with `microd run`.
- **microd never installs or updates an agent.** `agents list` only looks for it on your `PATH`.
- **Your own agent config is never mounted.** `~/.claude` and `~/.codex` can hold tokens, hooks and MCP servers.
- **Nested sandboxes:** agents that bring their own sandbox usually need user namespaces, which cells block. Their inner sandbox gets turned off and the cell takes over; `inspect` will report it.

## 5. Workspace layout

```text
crates/
  microd-policy/    Policy files and the compiler. No I/O.          [done]
  microd-sandbox/   Backends and capability checks.                 [Linux]
  microd-core/      Control plane, sessions, audit, catalogues.     [done for M1]
  microd/           The CLI, and the escape tests.                  [done for M1]
  microd-net/       Net provider.                                   [M2]
  microd-init/      Runs inside the cell: relay, Landlock.          [M2]
  microd-crypto/    Keys, sealing, key stores.                      [M3]
  microd-brain/     Brain store, search, learning.                  [M4]
```

Eight crates instead of the 29 suggested across the two specifications. Memory, knowledge, methodology, retrieval and the factory are modules of `microd-brain`, because they share one store and one key. The memory firewall is not a crate at all: it is a property of how brains are stored and opened, and a separate component could be bypassed.

`unsafe` is denied by default, with one reviewed exception in `microd-sandbox` that closes leaked file descriptors.

### Dependencies

| Need | Choice | Notes (crates.io, 2026-12-28) |
|---|---|---|
| CLI, serialization | `clap` 4.6, `serde` 1, `toml` 1.2 | Standard, MIT/Apache-2.0 |
| Syscalls | `rustix` 1.1, `libc` | |
| Landlock | `landlock` 0.4.8 | M2 |
| seccomp | `seccompiler` 0.5 | Pure Rust, no C library. Last release 2025-03, so watch it |
| Registry | `rusqlite` 0.44, bundled SQLite | Needs Rust 1.89 |
| Encryption | `chacha20poly1305`, `argon2`, SQLCipher | M3; versions and audits to be reviewed then |
| Async | `tokio` 1.55 | Net provider and API only |
| MCP | `rmcp` 3.17 | Its source lists protocol 2026-07-28 and earlier revisions |
| Windows | `windows` 0.101 | |

Minimum Rust is 1.89. A licence and advisory check in CI is still to be added.
