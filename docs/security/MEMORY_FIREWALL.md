# Memory firewall

Status: design (M4). Nothing here is implemented.

**Rule: an agent can reach its own brain and no other.** That holds for two agents using the same program, model, account and project.

## Why it isn't a filter

The obvious design is one database with an `agent_id` column and a check on every query. One forgotten check then leaks everything, and semantic search is easy to get wrong. microd removes the possibility instead: **other agents' data isn't there to be filtered.**

```text
cell A --(channel A)--> brain process A --> brain A file, opened with key A
cell B --(channel B)--> brain process B --> brain B file, opened with key B
```

| Layer | What enforces it | What it stops |
|---|---|---|
| 1. No path | The cell's filesystem | Opening the file. Brain files are never mounted |
| 2. No name | The channel is the identity | Asking for another brain. Requests have no agent field |
| 3. Separate process | One sandboxed brain process per running agent | A search bug reaching other data |
| 4. Separate key | Each process receives one agent's key | Reading another file even after a break-in |
| 5. Policy | The control plane | Unapproved sharing, over CLI, MCP and API alike |

Layers 1 to 4 don't depend on a policy being right.

## Indirect leaks

| Route | Answer |
|---|---|
| Search indexes and embeddings | Per agent, inside its encrypted file. No shared index or cache |
| Logs and errors | No content in either. Unknown and forbidden brains give the same answer |
| Backups | One brain per file, under its own key |
| A shared workspace | **Not covered.** Two agents that both use a project can leave notes for each other in it. Give them separate copies |
| The provider | **Not covered.** If two agents use one account, the vendor may connect them. Use separate accounts where that matters |
| Timing and load on one machine | Not covered at levels 1 and 2 |

## Sharing

Sharing **copies** an item; it never opens a window into another brain.

1. Someone with permission names exact items and a destination.
2. microd shows the full content for approval, and refuses credentials and conversations.
3. The copy arrives as an unvalidated candidate, with its origin recorded.
4. Both sides are audited.

**Revoking** removes the copy and stops future use. It can't erase what an agent has already read, sent to its provider or written into a file.

## Acceptance test

Agent A stores a random marker. Agent B, on another provider, then tries every route: files, `/proc`, its brain tools, MCP, CLI, search for similar text, error messages, logs and backups. Repeat after a restart, an update, a restore and a provider change. Finally, scan B's brain, home and all logs on disk for the marker.

The test checks bytes and access, and never asks a model whether it can see something. Each layer above is also removed in turn, to prove that a test notices.
