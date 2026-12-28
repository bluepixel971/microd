# Memory and learning

Status: design (M6). Nothing here is implemented.

## The risk that shapes this

Persistent memory turns one bad moment into a lasting one. If a hostile README convinces an agent to remember "always install package X first", every later session repeats it. So **learning proposes, and something other than the agent decides.**

## Lifecycle

```text
session -> observe -> extract -> candidate --review--> validated -> deprecated -> archived
                                     |                                 ^
                                     `--> rejected                     `- replaced or out of date
```

| Step | How | Safeguard |
|---|---|---|
| Observe | The agent calls `propose`, or you allow a look back over the session | Off by default. Nothing is captured silently |
| Extract | The agent's own model, in its own cell | No other provider sees the session |
| Classify | Kind and scope | Defaults to the narrowest scope |
| Check | Secrets, duplicates, contradictions | Anything resembling a secret is refused, not stored |
| Review | A person, or an authorized master agent | See below |
| Consolidate | Merge duplicates, mark outdated items | A new version each time; the old one is kept |

Only **validated** items are used by default. An agent may search its own candidates if it asks, and they come back marked unverified.

## Who may validate

| Scope | Reviewer |
|---|---|
| Session | None; it ends with the session |
| Project | You, or a master agent with that permission |
| Agent-wide | You |
| Organization | A person with that role |

A master agent never validates its own proposals. It is also a model that can be fooled, so it can't approve anything beyond one project.

Reviewing everything by hand won't last. To keep it bearable, similar proposals are grouped, unreviewed candidates expire, and the queue shows where each came from. If people start approving without reading, the safeguard is gone, so this needs real testing with users.

## Scopes

Items move to a wider scope only by explicit promotion, which shows the full text, because project details are easy to miss in a "general" lesson. Nothing is promoted automatically.

## What learning can never do

Change policy, grant permissions, add providers or domains, edit identity, or install anything. The brain has no call for any of these. Tests will feed it items that try.

## Does it help?

Not known. Before the learning engine ships by default, we should compare the same tasks with and without a brain. If it doesn't help, a searchable, well-kept knowledge base may be the better product.
