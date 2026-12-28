use clap::{Args, Parser, Subcommand, ValueEnum};
use microd_core::{Dirs, Error, Registry, Result, RunRequest, agents};
use microd_policy::{
    Access, FilesystemSection, NetworkMode, NetworkSection, PolicyFile, ResourcesSection, WorkspaceSection,
};
use microd_sandbox::Status;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

/// microd's own failures, so scripts can tell them from the agent's.
const FAILED: u8 = 125;

/// Run AI coding agents in isolated cells.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Print JSON where the command supports it.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a program in a new disposable cell, offline
    Run {
        #[command(flatten)]
        policy: PolicyArgs,
        /// The program and its arguments
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<OsString>,
    },
    /// List sessions
    Sessions {
        /// Include destroyed sessions
        #[arg(long)]
        all: bool,
    },
    /// Show one session, including the policy that was enforced
    Inspect { id: String },
    /// Stop a running session
    Stop { id: String },
    /// Hide a finished session. Its audit events are kept
    Destroy { id: String },
    /// Show audit events and check that the log is intact
    Audit { id: Option<String> },
    /// Work with policies
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Check whether this machine can run cells
    Doctor,
    /// Show what microd can and can't enforce here
    Capabilities,
    /// The agent catalogue
    #[command(subcommand)]
    Agents(AgentsCmd),
    /// The model provider catalogue
    #[command(subcommand)]
    Providers(ProvidersCmd),
    /// microd <agent>
    #[command(external_subcommand)]
    Agent(Vec<OsString>),
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Show the policy that would be enforced here
    Show {
        #[command(flatten)]
        policy: PolicyArgs,
    },
}

#[derive(Subcommand)]
enum AgentsCmd {
    /// List known agents and whether they are installed
    List,
    /// Show one agent
    Inspect { id: String },
}

#[derive(Subcommand)]
enum ProvidersCmd {
    /// List known providers
    List,
}

#[derive(Clone, Copy, ValueEnum)]
enum Network {
    None,
    Allowlist,
}

#[derive(Args)]
struct PolicyArgs {
    /// Project folder to share with the cell
    #[arg(short, long, default_value = ".")]
    workspace: PathBuf,
    /// Share the project folder read-only
    #[arg(long)]
    read_only_workspace: bool,
    /// Hide a path inside the project (repeatable)
    #[arg(long, value_name = "PATH")]
    exclude: Vec<String>,
    /// Show another host path to the cell, read-only (repeatable)
    #[arg(long, value_name = "PATH")]
    read_only: Vec<PathBuf>,
    #[arg(long, value_enum)]
    network: Option<Network>,
    #[arg(long, value_name = "MB")]
    memory: Option<u64>,
    #[arg(long, value_name = "N")]
    cpus: Option<f64>,
    #[arg(long, value_name = "N")]
    processes: Option<u64>,
}

impl PolicyArgs {
    fn into_layer(self) -> Result<(PathBuf, PolicyFile)> {
        let abs = |p: PathBuf| {
            std::path::absolute(&p).map_err(|source| Error::Io { what: format!("cannot resolve {p:?}"), source })
        };
        let layer = PolicyFile {
            version: None,
            workspace: WorkspaceSection { access: self.read_only_workspace.then_some(Access::ReadOnly) },
            filesystem: FilesystemSection {
                read_only: self.read_only.into_iter().map(abs).collect::<Result<_>>()?,
                exclude: self.exclude,
            },
            network: NetworkSection {
                mode: self.network.map(|n| match n {
                    Network::None => NetworkMode::None,
                    Network::Allowlist => NetworkMode::Allowlist,
                }),
            },
            resources: ResourcesSection { memory_mb: self.memory, cpus: self.cpus, processes: self.processes },
        };
        Ok((self.workspace, layer))
    }
}

fn main() -> ExitCode {
    match execute(Cli::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("microd: {e}");
            ExitCode::from(FAILED)
        }
    }
}

/// Names and paths can contain terminal escape codes; never print them raw.
fn clean(s: impl AsRef<str>) -> String {
    s.as_ref().chars().flat_map(|c| if c.is_control() { c.escape_default().collect() } else { vec![c] }).collect()
}

fn json(v: &impl serde::Serialize) -> Result<()> {
    let s = serde_json::to_string_pretty(v).map_err(|e| Error::Invalid(e.to_string()))?;
    println!("{s}");
    Ok(())
}

fn execute(cli: Cli) -> Result<u8> {
    let dirs = Dirs::from_env()?;
    match cli.command {
        Cmd::Run { policy, command } => {
            let (workspace, cli) = policy.into_layer()?;
            let code = microd_core::run(&dirs, RunRequest { workspace, cli, command }, &mut |m| {
                eprintln!("microd: {}", clean(m));
            })?;
            return Ok(u8::try_from(code).unwrap_or(1));
        }
        Cmd::Sessions { all } => {
            let list = Registry::open(&dirs.state)?.sessions(all)?;
            if cli.json {
                json(&list)?;
            } else if list.is_empty() {
                println!("No sessions yet. Start one with: microd run <program>");
            } else {
                println!("{:<14}{:<11}{:<20}WORKSPACE", "ID", "STATE", "PROGRAM");
                for s in list {
                    let ws = s.workspace.to_string_lossy().into_owned();
                    println!("{:<14}{:<11}{:<20}{}", s.id, s.state.as_str(), clean(&s.program), clean(ws));
                }
            }
        }
        Cmd::Inspect { id } => json(&Registry::open(&dirs.state)?.get(&id)?)?,
        Cmd::Stop { id } => {
            println!("Stopped {}", microd_core::stop(&mut Registry::open(&dirs.state)?, &id)?);
        }
        Cmd::Destroy { id } => {
            println!("Destroyed {}", microd_core::destroy(&mut Registry::open(&dirs.state)?, &id)?);
        }
        Cmd::Audit { id } => {
            let reg = Registry::open(&dirs.state)?;
            let id = id.map(|i| reg.get(&i)).transpose()?.map(|s| s.id);
            let events = reg.events(id.as_deref())?;
            if cli.json {
                json(&events)?;
            } else {
                for e in events {
                    println!("{:<6}{:<15}{:<14}{:<24}{}", e.seq, e.at_ms, e.session, e.kind, clean(&e.detail));
                }
            }
            if let Some(seq) = reg.verify_audit()? {
                return Err(Error::Invalid(format!("the audit log was changed or damaged at event {seq}")));
            }
        }
        Cmd::Policy(PolicyCmd::Show { policy }) => {
            let (workspace, layer) = policy.into_layer()?;
            json(&microd_core::compile_policy(&dirs, &workspace, &layer)?)?;
        }
        cmd @ (Cmd::Doctor | Cmd::Capabilities) => {
            let doctor = matches!(cmd, Cmd::Doctor);
            let mut caps = microd_sandbox::capabilities();
            let ready = caps.iter().all(|c| c.status != Status::Missing);
            if doctor {
                caps.retain(|c| c.status != Status::Planned);
            }
            if cli.json {
                json(&caps)?;
            } else {
                for c in caps {
                    let s = match c.status {
                        Status::Enforced => "enforced",
                        Status::Missing => "MISSING",
                        Status::Planned => "planned",
                    };
                    println!("{:<19}{:<10}{}", c.name, s, clean(&c.detail));
                }
            }
            if doctor && !ready {
                return Err(Error::Invalid(
                    "cells can't start on this machine until the missing items are fixed".into(),
                ));
            }
        }
        Cmd::Agents(AgentsCmd::List) => {
            let all = agents::agents(&dirs)?;
            if cli.json {
                json(&all)?;
            } else {
                println!("{:<11}{:<21}{:<11}{:<10}INSTALLED", "ID", "NAME", "KIND", "SUPPORT");
                for a in all {
                    let installed = if a.find().is_some() { "yes" } else { "-" };
                    let (kind, support) = (word(&a.kind), word(&a.support));
                    println!("{:<11}{:<21}{kind:<11}{support:<10}{installed}", a.id, clean(&a.name));
                }
                println!("\nNo agent can do real work yet: cells are offline until the network milestone.");
            }
        }
        Cmd::Agents(AgentsCmd::Inspect { id }) => json(&find_agent(&dirs, &id)?)?,
        Cmd::Providers(ProvidersCmd::List) => {
            let all = agents::providers()?;
            if cli.json {
                json(&all)?;
            } else {
                for p in all {
                    println!("{:<12}{:<23}{}", p.id, p.name, p.models);
                }
            }
        }
        Cmd::Agent(args) => {
            let id = args.first().map(|a| a.to_string_lossy().into_owned()).unwrap_or_default();
            let a = find_agent(&dirs, &id)?;
            return Err(Error::Invalid(format!(
                "{} needs network access and a saved login, and microd can't provide either safely yet. Nothing was run.",
                clean(&a.name)
            )));
        }
    }
    Ok(0)
}

fn word(v: &impl serde::Serialize) -> String {
    serde_json::to_value(v).ok().and_then(|v| Some(v.as_str()?.to_owned())).unwrap_or_default()
}

fn find_agent(dirs: &Dirs, id: &str) -> Result<agents::Agent> {
    agents::agents(dirs)?.into_iter().find(|a| a.id == id).ok_or_else(|| {
        Error::Invalid(format!("no command or agent called {id:?}; see `microd --help` and `microd agents list`"))
    })
}
