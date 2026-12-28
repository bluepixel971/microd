# Decision records

D1 to D7, D9, D12, D14 and D15 shape the current code. The others are proposed.

**D1. Use the Qubes model as the core design.** Cells, templates, disposables, net providers and policy-checked calls are the primary concepts, not features added to an agent launcher. *Cost:* more to build than a wrapper. *Rejected:* a single sandbox around each agent, which can't express multi-agent work or management.

**D2. OS sandbox first, VM second, with interfaces designed for the VM.** Level 1 is useful soonest and starts fastest: bare namespace setup measured about 8 ms here. *Cost:* the first release shares the host kernel, and must say so. *Rejected:* VM first (slower to a usable product), or never (it wouldn't be the Qubes idea).

**D3. Build on bubblewrap instead of our own namespace code.** *Cost:* a system dependency, and its bugs become ours. *Rejected:* our own launcher, meaning more `unsafe` code in the most critical place, with possible AppArmor obstacles on some distributions. Revisit if we need something it can't do.

**D4. Build the cell's filesystem from an allowlist.** Never "mount everything read-only and hide the secrets". The WSL test showed why: that layout let a cell run Windows programs with networking off.

**D5. Fail instead of downgrading.** If any requested control is unavailable, the session doesn't start. *Cost:* more errors at first run, so `doctor` must explain fixes well.

**D6. Network through a user-space provider, with an empty network namespace.** No root, no firewall rules, no TLS interception. *Cost:* only proxy-aware programs have network; no UDP or SSH at first.

**D7. No root daemon.** One supervisor per session, running as the user. *Cost:* no protection for logs against that same user. A per-user service arrives with the API.

**D8. MCP is a front end to admin calls, and master agents run in cells.** Rights only shrink from parent to child, and approval happens outside MCP.

**D9. Policy can't change during a session.** The recorded policy is the one that applied. *Cost:* a restart to change access.

**D10. Eight crates at most, for now.** Split by trust and dependencies rather than one per feature.

**D11. Identity belongs to the agent, not the provider.** A brain survives a change of provider only through an explicit, approved rebind. *This settles a conflict between two requirements in the extension.*

**D12. No unencrypted agent data, so no persistence until encryption exists.** M1 homes live in memory. *Cost:* M1 can't hold a login. *Rejected:* a temporary plaintext mode, which tends to become permanent.

**D13. The memory firewall is structural.** One file, key and process per brain, rather than a filter over shared storage.

**D14. Agents are described by data.** Descriptions can't launch, stop or grant. *Rejected:* an adapter trait with `launch` and `stop`, which would give every integration a way around the runtime.

**D15. All of `.git` is read-only.** Protecting parts of it was shown to be bypassable. *Cost:* agents can't commit until each has its own clone.

**D16. Learning is off by default and only proposes.** *Cost:* review work for people.
