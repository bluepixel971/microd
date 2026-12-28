const repo = "https://github.com/bluepixel971/microd";
const doc = (path: string) => `${repo}/blob/main/${path}`;

// Real output from microd 0.1, with the per-session status line left out.
const session = [
  { command: "microd run ls", output: "notes.txt", blocked: false },
  {
    command: "microd run curl -sS https://example.com",
    output: "curl: (6) Could not resolve host: example.com",
    blocked: true,
  },
  {
    command: "microd run sh -c 'cat ~/.claude/.credentials.json'",
    output: "cat: /home/agent/.claude/.credentials.json: No such file or directory",
    blocked: true,
  },
  {
    command: "microd run touch .git/hooks/pre-commit",
    output: "touch: cannot touch '.git/hooks/pre-commit': Read-only file system",
    blocked: true,
  },
];

const access = [
  ["Your project folder", "Read and write. Git data and editor settings are read-only."],
  ["Installed system software", "Read-only."],
  ["Home folder", "An empty, temporary one, deleted when the program ends."],
  ["Your other files, credentials and environment variables", "Not there."],
  ["Network", "None."],
  ["Memory, CPU and processes", "Capped, and checked before the program starts."],
];

const status = [
  ["Works now", "Offline cells on Linux and WSL2 (x86_64), session history and an audit log."],
  ["Next", "Network access limited to domains you approve."],
  [
    "Then",
    "Encrypted storage and saved logins, so agents such as Claude Code and Codex can do real work in a cell.",
  ],
];

const link = "underline decoration-line underline-offset-4 hover:decoration-cell";

export default function Home() {
  return (
    <div className="mx-auto w-full max-w-4xl px-5 sm:px-8">
      <header className="flex items-center justify-between py-6">
        <span className="font-mono text-lg font-semibold">microd</span>
        <a className={link} href={repo}>
          GitHub
        </a>
      </header>

      <main>
        <section className="pt-12 pb-14 sm:pt-20">
          <h1 className="max-w-2xl text-4xl font-semibold tracking-tight text-balance sm:text-6xl">
            Run code you don’t trust in its own cell
          </h1>
          <p className="mt-6 max-w-xl text-lg leading-8 text-muted">
            microd gives a program one project folder and hides your other files, your credentials and the network. It is
            being built for AI coding agents.
          </p>
          <p className="mt-6 max-w-xl border-l-4 border-blocked pl-4 leading-7">
            Early development: AI agents can’t do real work in a cell yet, because cells are offline.
          </p>
        </section>

        <section aria-label="Example session" className="rounded-lg border-4 border-cell bg-surface">
          <p className="border-b border-line px-5 py-3 text-sm text-muted">Inside my-project. Each command gets a new cell.</p>
          <div className="space-y-5 p-5 font-mono text-sm leading-6">
            {session.map(({ command, output, blocked }) => (
              <div key={command} className="wrap-anywhere">
                <p>
                  <span className="text-muted select-none">$ </span>
                  {command}
                </p>
                <p className={blocked ? "text-blocked" : "text-muted"}>{output}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="pt-20">
          <h2 className="text-2xl font-semibold tracking-tight">What a program gets</h2>
          <dl className="mt-6 border-t border-line">
            {access.map(([what, how]) => (
              <div key={what} className="grid gap-1 border-b border-line py-4 sm:grid-cols-2 sm:gap-8">
                <dt className="font-medium">{what}</dt>
                <dd className="text-muted">{how}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-6 max-w-2xl leading-7">If microd can’t enforce one of these, it doesn’t run the program.</p>
        </section>

        <section className="pt-20">
          <h2 className="text-2xl font-semibold tracking-tight">Try it</h2>
          <p className="mt-4 max-w-2xl leading-7 text-muted">
            You need Rust 1.89 or later, bubblewrap and a systemd user session.
          </p>
          <pre className="mt-5 overflow-x-auto rounded-lg border border-line bg-surface p-5 font-mono text-sm leading-7">
            {`git clone ${repo}
cd microd
cargo install --path crates/microd
microd doctor`}
          </pre>
          <p className="mt-4 max-w-2xl leading-7 text-muted">
            <code className="font-mono text-foreground">microd doctor</code> tells you whether your machine can run cells.
          </p>
        </section>

        <section className="pt-20">
          <h2 className="text-2xl font-semibold tracking-tight">Where it stands</h2>
          <dl className="mt-6 space-y-5">
            {status.map(([when, what]) => (
              <div key={when} className="grid gap-1 sm:grid-cols-[8rem_1fr]">
                <dt className="font-medium">{when}</dt>
                <dd className="max-w-xl leading-7 text-muted">{what}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-8 max-w-2xl leading-7">
            Cells share your machine’s kernel, so a kernel exploit could still escape. microd has been tested on one WSL2
            machine and has had no outside security review.
          </p>
          <ul className="mt-6 flex flex-wrap gap-x-6 gap-y-3">
            <li>
              <a className={link} href={doc("docs/security/AGENT_ISOLATION.md#known-limits")}>
                Known limits
              </a>
            </li>
            <li>
              <a className={link} href={doc("docs/security/THREAT_MODEL.md")}>
                Threat model
              </a>
            </li>
            <li>
              <a className={link} href={doc("docs/ROADMAP.md")}>
                Roadmap
              </a>
            </li>
          </ul>
        </section>
      </main>

      <footer className="mt-20 border-t border-line py-8 text-sm leading-6 text-muted">
        Based on the security-by-compartmentalization idea from Qubes OS. Not affiliated with or endorsed by the Qubes OS
        Project.
      </footer>
    </div>
  );
}
