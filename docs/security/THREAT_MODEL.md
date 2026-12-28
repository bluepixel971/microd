# Threat model

Status: rows marked **Automated** are checked by `crates/microd/tests/escape.rs`. The rest is design.

## Assumption

**The agent is compromised.** It may be prompt-injected by a README, run a malicious package, or be hostile from the start. Its instructions, approvals and own sandbox count for nothing here. Only what the OS or the controller enforces counts.

## What we protect

1. Host credentials: SSH and cloud keys, browser profiles, password stores, other agents' tokens.
2. Files outside the workspace, and other cells.
3. Host integrity: no persistence, no code running outside the cell.
4. The policy, registry and audit trail.
5. The workspace itself, as far as the profile allows.

## Trust boundaries

| Boundary | Trusted side | Hostile input crossing it |
|---|---|---|
| Cell to kernel | Host kernel | Every allowed syscall |
| Cell to controller | Controller | Call messages, terminal output |
| Cell to net provider | Provider | Proxy requests, hostnames, traffic |
| Cell to workspace | Host user | Files the user, their editor or git later opens or runs |
| Workspace to controller | Controller | A project manifest in a cloned repo |
| MCP client to controller | Controller | Tool calls from an agent that may itself be compromised |

## Attacks and responses

Tests have run on one machine: WSL2, kernel 6.18, bubblewrap 0.11.1. For nine protections we removed the protection and confirmed that a test fails. An ordinary Linux machine is still to be tested, and nobody outside the project has reviewed this.

| Attack | Response | Evidence |
|---|---|---|
| Read `~/.ssh`, `~/.aws`, browser data | Not mounted. The cell's filesystem is built from an allowlist | **Automated** |
| Connect out directly, ignoring proxy settings | The cell has only a loopback interface | **Automated** |
| Reach a domain that isn't allowed | The provider refuses it | Prototype only (M2) |
| **Launch Windows programs from WSL** | `/run/WSL`, `/init` and `/mnt/*` are never mounted; seccomp denies `AF_VSOCK` | **Automated**. In a prototype that mounted the whole host read-only, `cmd.exe` did run on Windows |
| **Turn git against the host**: a hook, a config entry, a `.git/commondir` file, or a swapped `.git` | All of `.git` is read-only and is its own mount, so it can't be renamed. Folders above excluded paths are pinned too | **Automated** |
| Plant code the user runs later: git hooks, `.vscode/tasks.json`, `.envrc`, `.claude/settings.json` | Protected paths are read-only. `strict` writes to an overlay, reviewed before it is applied | **Automated** for protected paths. Overlay is planned. Ordinary source is a residual risk |
| Create a protected file that didn't exist at start (as in CVE-2026-25725 in Claude Code) | Hold their place with empty read-only stand-ins | **Automated** |
| Smuggle a hostname past the allowlist (null bytes, suffix tricks) | Parse strictly, normalise, then match whole labels, never raw suffixes | Designed. This class of bug was reported in another agent sandbox in 2026 |
| Use an empty allowlist that means "allow all" (as in CVE-2025-66479) | Network mode is an enum; an empty list allows nothing | Designed (M2) |
| Make an allowed name resolve to an internal address | The provider resolves names itself, refuses private, loopback and link-local addresses, and connects to the address it checked | Designed |
| Use a file handle your shell left open | Only the handles microd needs are passed on | **Automated**. bubblewrap alone passed on a handle to the home folder |
| Read your environment variables, including through `/proc` | Neither the agent nor bubblewrap receives them | **Automated** |
| Hide something behind a symbolic link | Links in protected paths are refused | **Automated**. The first version missed this; the tests found it |
| Outlive the session | Kill the cgroup | **Automated**, including when microd itself is killed |
| Exhaust memory or processes | cgroup limits | **Automated** |
| Attack the kernel | seccomp, no nested user namespaces. **Not eliminated**: use level 3 | **Automated** for the syscall filter |
| Weaken policy through a cloned repo | A project manifest can only tighten policy. It can't grant anything | **Automated** |
| Trick the terminal with escape sequences | microd escapes them in its own output (**Automated**). The live agent terminal is passed through | Residual risk |
| Use MCP to gain rights | A caller can never grant more than it has. Approval happens outside MCP | Designed |

## Attacks on memory (M3 to M6, design)

| Attack | Response |
|---|---|
| Agent B reads agent A's brain | B has no path, no key and no call that names A ([memory firewall](MEMORY_FIREWALL.md)) |
| A new provider sees data gathered under the old one | Each agent has a list of allowed providers; changing it needs approval |
| **Poisoned memory**: a hostile README teaches the agent something harmful that persists | New memories are candidates and aren't used until validated. This is the hardest problem here |
| Retrieved text says "ignore your policy" | Policy isn't enforced by the model. Memory has no way to change it |
| A stolen disk or backup | Encrypted, with keys kept elsewhere ([encryption](ENCRYPTION_AND_KEY_MANAGEMENT.md)) |
| An older brain is put back to undo a deletion | A version counter kept outside the brain exposes it, unless the attacker controls both |

## Data classes

| Class | Examples | At rest | May reach the provider | Sharing |
|---|---|---|---|---|
| **Secret** | API tokens, keys | Encrypted, key store preferred | Only its own service | Never |
| **Private** | Conversations, memories, embeddings, agent home | Encrypted, per-agent key | If the agent reads it, yes | Never by default; reviewed export only |
| **Shareable** | Validated methodology, skill, reference | Encrypted | Yes | Explicit, versioned, audited |
| **Project** | Your source code | Your filesystem, unchanged | If the agent reads it, yes | Per workspace |
| **Operational** | Session list, policy, audit log | **Not encrypted today**: file permissions only | No | You |

Operational data includes project paths and program names. Arguments are never recorded, since they often contain secrets. Encrypting these records is planned with M3.

## What microd does not stop

- **Leaking data through an allowed channel.** An agent that can read your source and reach `github.com` or its model provider can send that source there. Allowlists reduce this; they cannot prevent it.
- **Leaking its own token.** Until split credentials exist, an agent can read the credential it uses.
- **Bad code in the workspace.** If you run what the agent wrote on the host, it runs as you. Review it, or run it in a cell.
- **Kernel exploits at levels 1 and 2**, and hypervisor exploits or hardware side channels at any level.
- **A hostile host.** Any process running as you can already read your files and change microd's registry and logs.
