# microd

Runs AI coding agents and other untrusted programs in isolated cells. Built on the [Qubes OS](https://www.qubes-os.org/) idea of security by compartmentalization: assume the software inside will be compromised, and contain the damage.

> **Early development.** Cells work on Linux and WSL2 (x86_64), offline only. AI agents need a network, so they can't do real work in a cell yet. Cells share your machine's kernel, so a kernel exploit can escape. No outside security review has been done.

## Try it

You need Rust 1.89+, bubblewrap (tested with 0.11.1) and a systemd user session.

```sh
cargo install --path crates/microd
microd doctor                       # can this machine run cells?

cd my-project
microd run ./build.sh               # sees this project, none of your other files
microd run --exclude .env make test # hide a file too
microd sessions
microd inspect <id>                 # the policy that was enforced
```

Inside a cell there is no network, no access to your home folder, credentials or environment, and `.git` and editor settings are read-only. If microd can't enforce something, it runs nothing.

[Known limits](docs/security/AGENT_ISOLATION.md#known-limits) · [Roadmap](docs/ROADMAP.md)

## Design

- [Architecture](docs/architecture/MASTER_ARCHITECTURE.md), [platforms](docs/architecture/PLATFORM_CAPABILITIES.md), [decisions](docs/architecture/DECISIONS.md)
- [Threat model](docs/security/THREAT_MODEL.md), [agent isolation](docs/security/AGENT_ISOLATION.md), [memory firewall](docs/security/MEMORY_FIREWALL.md), [encryption](docs/security/ENCRYPTION_AND_KEY_MANAGEMENT.md)
- [Brain](docs/brain/BRAIN_ARCHITECTURE.md), [memory and learning](docs/brain/MEMORY_AND_LEARNING.md)
- [MCP](docs/mcp/MCP_CONTROL_PLANE.md)

## Development

```sh
cargo test                          # includes hostile programs trying to escape
cargo clippy --all-targets
```

microd is not affiliated with or endorsed by the Qubes OS Project.
