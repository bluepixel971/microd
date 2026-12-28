# Brain architecture

Status: design (M4). Nothing here is implemented.

A brain is an agent's long-term memory: encrypted, local, owned by you and independent of any vendor. It belongs to the **agent identity**, so it survives sessions, updates and a change of model.

## Contents

The six parts are kinds of item in one store. They share versioning, search and protection, and each can be listed and managed separately.

| Kind | Holds | Who can write it |
|---|---|---|
| Identity | Role, instructions, preferences | You only |
| Memory | Decisions, events, project context | Proposed by the agent, then validated |
| Knowledge | Documents and references | Imported by you, or proposed |
| Methodology | How to do kinds of work | Proposed, then validated |
| Skills | Reusable procedures | You, or proposed; **any code in one is treated as untrusted** |
| Experience | What worked and what failed | Proposed, then validated |

**Identity describes behaviour, not power.** Permissions live in policy, outside the brain. Nothing in a brain can change what a cell may do.

## Item

```text
id, kind, scope, content
source (session, document, import, person), agent, project, session, created
state, confidence, trust, reviewer
version, previous version, review-by date
```

`confidence` is the agent's own guess. `trust` is set by microd from where the item came from and who reviewed it. An agent can't raise it.

## How the agent uses it

- **Search:** two tools inside the cell, `search` and `propose`.
- **At launch:** approved instructions and skills are written into the agent's home in the format its program expects, such as `CLAUDE.md`. These are copies; changes to them don't flow back.

Results are labelled as reference material, with their source. That helps a well-behaved model but it isn't a boundary. The cell is the boundary.

The programs' **own** memory, such as Claude Code's `.claude` folder, stays in the encrypted home. It isn't imported into the brain unless you ask.

## Search

Full-text search first: it is local, exact and explainable. Semantic search comes later with a local model, because sending memories to an embedding service would break the promise that nothing leaves the machine.

## What reaches the provider

Anything the agent reads can be sent to its provider, and encryption doesn't change that. The controls are the limits on items per search, scopes, a "never retrieve" flag, and a log of which items were read in which session.

## Brain factory

| Operation | Carries over |
|---|---|
| Create, or create from a template | Only what the template lists |
| Clone | Items you select. **Never** credentials, conversations or private memories by default. New keys |
| Back up and restore | Everything, encrypted |
| Move to another machine | Everything, re-wrapped for the new machine's key store |

Ending or destroying a session never touches the brain. Deleting a brain is a separate command that asks for confirmation.
