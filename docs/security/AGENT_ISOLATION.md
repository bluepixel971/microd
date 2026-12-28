# Agent isolation

How one agent is kept away from the host and from other agents. Items marked **M2** and later are design; the rest is implemented and covered by `crates/microd/tests/escape.rs`.

## 1. What each agent gets

| | Now (M1) | Later |
|---|---|---|
| Home folder | Its own, in memory, deleted at the end | Persistent and encrypted (M3) |
| Config paths (`~/.config`, `~/.cache`, `.claude`, `.codex`) | Inside that home, so separate by construction | Same |
| Environment variables | Only a fixed list. Yours are not passed on | Same |
| Processes, `/tmp`, shared memory, sockets | Its own | Same |
| Credentials | None | Only those you assign (M3) |
| Network | None | Its own allowlist (M2) |
| Provider login | None, so agents can't do real work yet | Per agent and program (M3) |
| Brain | None | Its own (M4) |

Changing `HOME` alone isn't isolation: a program can still open `/home/you/.claude` directly. In a cell, that path doesn't exist.

**Why homes aren't persistent yet.** An agent's home holds its conversations and login. The specification forbids storing those unencrypted, so microd deletes them until encryption exists.

## 2. Policy

```toml
# .microd.toml in a project, or ~/.config/microd/config.toml for yourself
version = 1

[workspace]
access = "read-write"          # or "read-only"

[filesystem]
exclude = [".env", "secrets"]
read_only = ["/opt/tools"]     # your own config only, never a project's

[network]
mode = "none"                  # "allowlist" is refused until M2

[resources]
memory_mb = 4096
cpus = 2.0
processes = 512
```

Defaults, then your config, then the command line, then the project file. Two rules keep this safe:

1. **A project file can only tighten.** It may come from a stranger's repository. It can lower limits and hide more, never the reverse.
2. **Compile, then run.** If any line can't be enforced, nothing runs and the message names the problem. Limits are read back from the kernel before the agent's first instruction.

Named profiles (`strict`, `standard`, `permissive`) arrive with the network, since that is mainly where they differ. An `overlay` mode, where you review changes before they reach your files, is planned for `strict`.

## 3. Filesystem rules

1. Start empty. Add system files read-only, a private `/tmp` and home, and the project at `/workspace`.
2. Open each path once, check it, and mount **that open handle**, so it can't be swapped in between.
3. Refuse to share: your home or anything above it, system folders, microd's own data, folders that hold credentials or agent history, hidden folders in your home, Windows drives, folders with another filesystem mounted inside, and projects you don't own.
4. In a writable project these are read-only, and can't be created if missing: `.git`, `.vscode`, `.idea`, `.husky`, `.claude`, `.codex`, `.cursor`, `.gemini`, `.envrc`, `.mcp.json`, `.microd.toml`.
5. Exclusions are covered by an empty mount, and the folders above them are pinned so they can't be renamed away.
6. Symbolic links in any protected or excluded path are refused.
7. A writable project can be used by one session at a time.

**Agents can't commit.** All of `.git` is read-only, because protecting only hooks and config isn't enough: writing `.git/commondir` made the host's next `git status` run an attacker's command. Giving each agent its own clone will solve this properly (M3).

### Known limits

- Missing protected paths appear as empty files and folders in your project while a session runs. They are removed afterwards. Git may list the files as untracked meanwhile.
- `exclude` takes exact paths that exist at launch, not patterns.
- A hard link to a sensitive file inside the project is an ordinary file and stays visible.
- A Git repository the agent creates in a **subfolder** can carry its own hooks. Don't run git there without looking.
- Unix sockets inside a shared folder can be connected to, even when it is shared read-only.
- Installed system software (`/usr`) is visible.
- Ctrl-C ends the whole session unless the program handles the keyboard itself, as most agents do.
- You are trusted: processes you run outside microd can read microd's records and a running cell's memory.

## 4. Network rules (M2)

```text
agent -> loopback in the cell -> microd-init -> Unix socket -> net provider -> internet
```

| Control | Enforced by |
|---|---|
| No route except the provider | **OS** |
| Domain allowlist, DNS, private address block, logging | **microd's provider** (user space) |
| Using the proxy variables | Nobody: a program that ignores them just has no network |

- Port 443 with `CONNECT` first, plain HTTP on request. No DNS inside the cell, no UDP, no inbound.
- `github.com` matches only itself. `*.github.com` matches subdomains only. IP addresses must be listed explicitly.
- The provider sees hostnames and byte counts, not content. We don't intercept TLS: it would break pinned clients and put a powerful signing key on the host. The hostname is therefore what the client *asked* for, so domain fronting is possible on some CDNs.
- Git over SSH won't work at first; use HTTPS.
