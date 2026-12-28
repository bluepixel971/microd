# Roadmap

## Status

| | Milestone | State |
|---|---|---|
| **M1** | Offline, disposable cells on Linux and WSL2; policy; sessions; audit; agent catalogue | **Implemented**, tested on one WSL2 machine |
| M2 | Network through an allowlist | Next |
| M3 | Agent identities, encryption, persistent homes and logins. Claude Code and Codex do real work. **MVP release** | |
| M4 | Encrypted brain and memory firewall | |
| M5 | Calls and MCP, for sessions and brains | |
| M6 | Learning engine, sharing, brain factory | |
| M7 | **VM backend**: own kernel per cell | |
| M8 | macOS: VM, then Seatbelt | |
| M9 | Windows: VM, then native | |
| M10 | Local API, split credentials | |
| M11 | Dashboard, RBAC, organizations | Needs its own design first |

This follows the priority order in the extension, with two changes. Network and encryption come before the brain, since an agent can't work without the first or keep anything without the second. MCP comes before learning, because reviewing proposals needs the control plane.

## What M1 does and doesn't do

`microd run <program>` runs any program with your project and nothing else: no network, no credentials, no other files. That is useful today for untrusted build scripts, tests and tools.

It **can't run an AI agent usefully**, because agents need their provider. `microd claude` says so and runs nothing.

Not included: network, persistent homes, logs of agent output (they can hold secrets, so they wait for encryption), profiles, pause and resume, Landlock.

## Acceptance tests from the extension

| # | Test | State |
|---|---|---|
| 1 | Agent A can't read agent B's files | **Automated** |
| 6 | Host Claude configuration isn't mounted | **Automated**: the host home is absent and `~/.claude` can't be shared |
| 14 | A crash doesn't corrupt data | Partly: an abrupt kill of microd is tested for session records |
| 17 | Sensitive data isn't in logs | Partly: arguments and environment |
| 18 | Temporary plaintext is controlled | Partly: homes are in memory with swap off |
| 2-5, 7-13, 15, 16, 19, 20 | Brain, keys, sharing, MCP, API | Not started |

Windows and macOS: no backend. microd refuses to run cells there.

## Before calling it an MVP

- Test on an ordinary Linux machine, and run the escape tests in CI.
- An outside security review of the boundary.
- One real task finished by each supported agent inside a cell.

## Risks

| Risk | Impact | Mitigation |
|---|---|---|
| **People expect Qubes-grade isolation now** | Real harm | Every session start says the kernel is shared; prioritise M7 |
| **Scope**: runtime, brain, encryption, MCP, 28 agents, three systems and a dashboard | Nothing finished well | One milestone at a time. The brain waits for a working M3 |
| A flaw in our boundary code | Critical | Small code, bubblewrap underneath, tests that must fail when a protection is removed, outside review |
| **Poisoned memory** | Lasting compromise of an agent | Candidates and review; see [learning](brain/MEMORY_AND_LEARNING.md) |
| Lost keys mean lost brains | Data loss | Recovery code, verified backups |
| Agents already ship sandboxes, and other runtimes exist (NVIDIA OpenShell also uses Landlock and seccomp) | No reason to switch | Compete on what one vendor won't offer: one policy, memory and audit across all agents |
| Agents change paths, domains or flags | Broken launches | Catalogue as data, checked regularly |
| Friction: agents can't commit in M1 | People switch protection off | A private clone per agent in M3 |
| Apple removes `sandbox-exec` | No macOS level 1 | VM first on macOS |

## Decisions needed

1. **Licence.** The repository is public without one, so nobody may legally reuse it. Recommendation: Apache-2.0.
2. **VM backend before native macOS and Windows.** Recommended: it is closest to Qubes and one design serves three systems.
3. **Persistent homes in memory, sealed to disk** ([why](security/ENCRYPTION_AND_KEY_MANAGEMENT.md)). Confirm before M3.
