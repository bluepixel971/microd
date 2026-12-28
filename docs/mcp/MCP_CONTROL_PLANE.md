# Control plane: calls, MCP and API

Status: design (M5). Only the CLI exists today.

## 1. One path for everything

As in Qubes, every request that crosses a boundary is a **call**, and the controller decides. The CLI, MCP and API are front ends that build the same request:

```rust
control.execute(principal, call, target, args) -> Result<Outcome>
```

There is no second route. That single function authenticates, checks policy, records the decision, then acts.

Rules are read top to bottom, first match wins, and **the default is deny**:

```text
# service             source          target          action
net.connect           cell:docs       *               deny
file.copy             cell:backend    cell:tests      ask
git.sign              label:trusted   svc:signer      ask
admin.session.create  cell:master     label:worker    allow max=5
admin.*               *               *               deny
```

`ask` prompts the human through a channel the agent doesn't control: `microd approvals` on the host, or later the dashboard.

| Principal | How it is identified |
|---|---|
| Host user | The operating system user |
| Cell | **The channel it speaks on.** The controller created that channel, so a cell can't claim another identity |
| Remote user or machine | OAuth or mutual TLS (later) |

## 2. MCP

### Where the master agent runs matters

If the master agent runs directly on the host, it can already do anything you can, and MCP permissions protect nothing. **The master must run in a cell too.** Its MCP server is then a call channel whose rights come from its cell. `microd mcp` also works from the host for convenience, and it says plainly that this mode isn't a security boundary.

### Rules

1. **Rights only shrink.** A child's effective policy must fit inside its creator's: paths, domains, limits, lifetime. Checked by the policy compiler, not by the tool.
2. **A master sees only its own descendants.**
3. **No policy widening over MCP.** It can request; a human approves outside MCP. The MCP client's own prompts don't count, because the agent's side controls them.
4. **No host command execution.** `microd_exec` runs an argument list inside an existing cell, under that cell's policy.
5. **Output from cells is untrusted data.** Logs are returned size-limited, cleaned and marked as untrusted, since one agent can use them to inject instructions into another.

### Tools

Fourteen tools instead of the 28 suggested: fewer tools are easier to secure and easier for a model to use well.

| Tool | Purpose | Default |
|---|---|---|
| `microd_capabilities` | What this machine can enforce | allow |
| `microd_session_list` | Own sessions and state | allow |
| `microd_session_inspect` | Effective policy, mounts, processes, usage | allow |
| `microd_session_logs` | Output, paged by cursor | allow |
| `microd_events` | Audit and security events, paged | allow |
| `microd_policy_check` | Compile a policy and explain it; changes nothing | allow |
| `microd_session_create` | Create a cell and start a session | allow within limits |
| `microd_exec` | Run a command in an owned cell | allow |
| `microd_process_kill` | End a process in an owned cell | allow |
| `microd_session_pause` | Pause or resume | allow |
| `microd_session_stop` | Stop | allow |
| `microd_session_destroy` | Delete the cell's data | ask if there are unapplied changes |
| `microd_copy` | Copy files between owned cells | ask |
| `microd_policy_request` | Ask for more access | always ask |

"Allow" applies only once a user has given that cell a master role. Other cells have no admin calls at all.

Not offered: changing mounts or network rules on a running session. You stop it and start one with a new policy, so the effective policy in the record is always the one that applied.

### Brain tools

Managing a brain and reading it are **different permissions**. A master that can back up a brain or see that it is healthy can't read a single memory.

| Tool | Needs | Default |
|---|---|---|
| `microd_brain_list`, `microd_brain_status` | `brain.manage` | allow |
| `microd_brain_create` | `brain.manage` | allow within limits |
| `microd_brain_backup` | `brain.manage` | allow; the result is encrypted and the caller can't open it |
| `microd_brain_restore`, `microd_brain_clone` | `brain.manage` | ask |
| `microd_brain_audit` | `brain.manage` | allow; shows actions, not content |
| `microd_brain_search` | `brain.read` for that brain | deny unless granted |
| `microd_brain_review` (validate, reject, archive) | `brain.review` for that brain | ask |
| `microd_brain_share` | `brain.share` | always ask |
| `microd_key_status` | `key.manage` | allow |
| `microd_key_rotate` | `key.manage` | ask |

That is 12 tools for the 30 suggested. Memory, knowledge, methodology and skills share the same tools with a `kind` argument, because the operations are the same.

An agent uses its **own** brain through a separate small server inside its cell, with two tools: `search` and `propose`. Neither accepts an agent name, so there is nothing to forge.

### Protocol

Target revision **2026-07-28**, which removed protocol sessions and the initialize handshake. That suits us: a microd session ID is an ordinary argument, checked against the caller on every request, and never treated as proof of identity. Earlier revisions are supported as far as the SDK allows. Transport is stdio first; Streamable HTTP arrives with the remote API and its OAuth. Long work returns a session ID to poll, so we don't depend on the optional tasks extension.

### Multi-agent work

```text
master cell (no workspace write, may create 5 workers)
  |- worker: backend   worktree A, read-write, crates.io
  |- worker: tests     worktree B, read-write, offline
  `- worker: review    worktree A, read-only, offline
```

Workers can't reach each other. They exchange files only through `microd_copy` or git. Git worktrees share one object store and config with the main checkout, so writable workers get separate clones instead.

## 3. API

- **Local:** HTTP and JSON over a Unix socket (named pipe on Windows), not a TCP port, so web pages can't reach it. Versioned under `/v1`, with an event stream. It needs a per-user service, started on demand.
- **Remote (later):** machines connect **out** to a management server, so nothing listens on developer laptops. Policy arrives signed, and an organisation's policy can only tighten.
- **Dashboard (later):** a client of that API with no special rights. The static GitHub Pages site in `web/` can be the product site, but it can't be the dashboard, which needs a server.

## 4. Audit

Events: session lifecycle, effective policy, every call and its decision, every connection attempt, limits hit, approvals.

- Stored in SQLite, exported as JSON Lines, each event carrying a hash of the previous one.
- The chain reveals accidental or partial edits. It **does not** stop someone running as the same user from rewriting the whole log. Real tamper evidence needs events shipped to another machine (enterprise phase).
- Not recorded at first: individual file reads and writes, or every process start. We should not imply otherwise.
- Command lines and URLs can contain secrets, so those fields are redacted by default.
