# Get started with Ukai

Ukai runs your coding agent or command in a sandbox. You choose the files
it can read or change, the hosts it can reach and how long it can run.
API keys stay in a vault on
the host. When the run ends, a receipt records what was enforced and what
couldn't be observed.

This guide starts with a five-minute evaluation, then covers your agent, CI
and the details. Already installed? Skip to
[your first command](#run-your-first-command). Writing an integration? Start
with [agents and scripts](#for-agents-and-scripts).

**Where it runs today:**

- **Ubuntu 26.04 LTS on x86_64 or ARM64:** stable 0.2.0, qualified with
  bubblewrap 0.11.1.
- **Ubuntu 24.04:** works after a one-time sudo setup that
  `ukai doctor --fix` prints.
- **Other Linux:** not tested. `ukai doctor` tells you what your host
  supports.
- **GitHub Actions:** hosted Ubuntu 24.04 runners, through the
  [action](#ci-github-actions).
- **Apple Silicon Macs** can run Claude Code and OpenCode without a VM using
  the [signed local preview](#native-macos-preview) on macOS 27+.
  [Codex is unavailable](#codex-on-macos). The public installer delivers
  the separate [offline VM preview](#macos-vm-preview).

<span id="install-the-developer-preview"></span>
<span id="install-ukai-jail"></span>

## Install

On Ubuntu 26.04:

```sh
sudo apt install bubblewrap
curl --proto '=https' --tlsv1.2 -fsSL https://ukai.sh/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
ukai doctor --profile tool
```

The last line of `doctor` should read `ready true`. The installer needs Bash,
curl, tar, and sha256sum or shasum. It installs
[Ukai 0.2.0](https://github.com/monocursive/ukai/releases/tag/ukai-jail-v0.2.0)
in `~/.local/bin` as `ukai`, with `ukai-jail` as an alias. The binary needs
glibc 2.39 or newer. Ukai itself needs no sudo, no compiler and no daemon.

**Ubuntu 24.04** ships bubblewrap 0.9.0, and Ukai needs 0.10.0 or newer. 24.04
also limits unprivileged user namespaces. Run `ukai doctor --fix` to print the
one-time setup. It builds bubblewrap 0.11.1 into `/usr/local/bin`, then loads
one AppArmor profile that lets only that binary create user namespaces. It
never turns the system-wide restriction off. The GitHub Action makes the same
change on hosted runners.

**Other distributions:** install bubblewrap 0.10 or newer from your package
manager, then read `ukai doctor --fix`. Explicit memory, process and CPU limits
need a delegated cgroup v2 scope. The
[host setup reference](https://github.com/monocursive/ukai/blob/dev/docs/specs/jail-v1/operating.md#lingering-and-the-scope-step)
explains it.

### Installer options

The installer embeds a SHA-256 hash for each release archive and checks the
download before it extracts or runs anything. A downloaded checksum file
can't override the hash.

- To upgrade, run the installer again. To downgrade, add `--allow-downgrade`.
- To pick a release, use `bash -s -- --version VERSION`. A version that isn't
  pinned in the script is refused before anything downloads.
- `--bin-dir /absolute/path` installs somewhere else.
- `--base-url https://mirror.example/release` installs from an HTTPS mirror.
  The mirror must serve exactly the pinned archive.
- If an earlier preview installed `ouro-jail`, the installer leaves it in
  place. You can delete `~/.local/bin/ouro-jail` and its `.release` and
  `.LICENSES.txt` files.

<span id="verify-a-supplied-package"></span>

To install offline, save the [installer](https://ukai.sh/install.sh) and the
archive for your architecture from the
[release](https://github.com/monocursive/ukai/releases/tag/ukai-jail-v0.2.0),
then run:

```sh
bash /path/to/install.sh --from-dir /path/to/artifacts
```

The installer checks the same embedded hash. If the check fails, the binary
already installed stays as it was.

## Run your first command

Make a scratch project and try to read your SSH directory, reach the
internet, and write a file:

```sh
mkdir ukai-demo && cd ukai-demo
ukai run --profile tool -- sh -c "ls $HOME/.ssh; curl -sS https://example.com; echo ok > proof.txt"
cat proof.txt
```

```text
ukai-jail: terminal: attached (/dev/pts/1) · wall 8h · ^C and ^Z go to sh, not the jail; to end the attempt, exit sh or run `kill -INT 1722`
ls: cannot access '/home/you/.ssh': No such file or directory
curl: (6) Could not resolve host: example.com
ukai-jail: settled · exited 0 · 30ms exec→settled · survivors: none (verified)
ukai-jail: workspace: not observed (pass --trace)
ukai-jail: network: none
ukai-jail: evidence: chokepoint mode: proxy and limits enforced; pass --trace for exec, file and connect classes · proxy.net not observed
ukai-jail: receipt /home/you/.local/share/ukai/attempts/att_…/jail.json
ok
```

Your home directory isn't mounted and the `tool` profile has no network, so
only the write succeeds. The workspace is the directory you ran from, and its
changes persist after the run. The first `ukai-jail:` line appears when you run
on a terminal: the command gets the terminal, and `^C` goes to the command.
The other `ukai-jail:` lines are the run's summary.
`survivors: none (verified)` means every process the command started was
confirmed gone. Add `--trace` to also record which files were opened for
writing.

The workspace is never your home directory, `/`, or a directory above your
home. Ukai refuses those, because your home holds your shell startup files,
SSH keys and agent credentials. Run from a project directory or pass
`--workspace PATH`.

Everything after `--` is the program and its literal arguments. This example
uses `sh -c` because it needs a redirect. For an ordinary program, pass the
executable and its arguments directly.

<span id="run-an-existing-agent"></span>

## Run your agent

Built-in launch profiles set each agent's files, provider hosts and
credential. On a Mac, start with the [native agent instructions](#using-agent-credentials-on-the-mac).
See the separate Codex limitations for [macOS](#codex-on-macos) and
[Linux 0.2.0](#opencode-and-codex).

| Agent | Command | Credential (`ukai auth set …`) | Hosts allowed by default |
| --- | --- | --- | --- |
| Claude Code | `ukai claude` | `claude-oauth` (from `claude setup-token`) or `anthropic` (Console API key) | `api.anthropic.com`, `platform.claude.com` |
| OpenCode | `ukai opencode` | `anthropic` or `openai` | `api.anthropic.com`, `api.openai.com`, `opencode.ai`, `models.opencode.ai` |

On Linux, `ukai NAME …` is short for `ukai run --launch NAME --from-path -- …`. Ukai finds
`NAME` on your `PATH`, mounts its install directory read-only, and uses the git
repository you're in as the workspace. Install the agent first, and run it from
inside a git repository. The development build handles a leading `--isolate`
and `--vault-*` limits before the agent arguments. Use `ukai NAME -- ARG...`
to pass a reserved flag directly to the agent.

The vault keeps the real key on the host. The agent gets a placeholder.
Ukai's proxy swaps in the real key on permitted provider requests. Linux can
bind it to an executable. On macOS, the Claude Code and OpenCode shortcuts
use the [strict proxy](#strict-proxy-for-stock-mac-agents), a private checkout
and disposable client state. An agent's usual settings, memory and MCP servers
are outside its private home. On Linux, persistent profiles keep settings per
repository. Use `ukai state ls` to list them and `ukai state rm NAME` to forget one.

<span id="claude-code-in-one-word"></span>

### Claude Code

```sh
claude setup-token                 # with a subscription: browser flow, prints a token
ukai auth set claude-oauth         # paste it, press Enter, then Ctrl-D
# or, with a Console API key:  ukai auth set anthropic

cd ~/code/your-repo
ukai claude                        # interactive
ukai claude -p "fix the failing test in parser.rs" --dangerously-skip-permissions
```

Interactive mode works as usual. Ukai prints where `^C` and `^Z` go (to
Claude Code) and the `kill -INT` command that ends the run from outside.
`--resume` finds the history of earlier sessions in the same repository. If a
second session opens in a repository while the first is still running, it
starts with throwaway state and tells you so.

For headless `-p` runs, Claude Code's default permission mode refuses the
writes and commands it can't ask you about, so the run does nothing useful.
`--dangerously-skip-permissions` turns that mode off. Under Ukai, the sandbox
is the boundary: Claude Code can write only the repository, reach only
`api.anthropic.com` and `platform.claude.com`, and use the key only through the
vault. Outside Ukai, the same flag removes Claude Code's only check, so use it
only in sandboxed runs.

`ukai explain --launch claude --from-path` shows the program, its read-only
directory and the full policy without running anything.

**Tested:** Claude Code 2.1.302 from the native installer, with a setup token,
on the Ubuntu 26.04 x86_64 reference host, interactive and headless
([records](https://github.com/monocursive/ukai/blob/dev/docs/specs/jail-v1/agent-compatibility.md)).
Every other combination, including the API-key credential, is experimental.

<span id="opencode-codex-and-gemini-cli"></span>

### OpenCode and Codex

```sh
ukai auth set anthropic      # or openai
ukai opencode run "Create greeting.txt containing hello."
```

OpenCode searches files with `rg`, so install your distribution's `ripgrep`
first. Without it, OpenCode tries to download `rg` from GitHub, and the profile
refuses that host. OpenCode 1.18.32 has recorded runs with an Anthropic key,
made through the `opencode-vault` operator profile in the
[onboarding harness](benchmarks/jail/onboarding_guest.py). The bundled profile
behind `ukai opencode` has no record. A check on 9 December 2026 with OpenCode
1.19.6 confirmed that the proxy adds the vaulted key.

**Codex doesn't work in Linux 0.2.0.** npm installs Codex as a `#!` node launcher,
so Ukai refuses the launch with `@program binds a credential to the
executable…`. With Codex's native binary, the launch starts, but Codex 0.175.0
reads its key from `CODEX_API_KEY`, which the 0.2.0 profile doesn't set, so
its requests carry no key.

Please [report](https://github.com/monocursive/ukai/issues) what you find.

### Any other agent or tool

Use `ukai run --profile agent` with the grants the tool needs:

```sh
ukai run --profile agent --allow-host api.example.com \
  --ro "$HOME/.mytool/bin" -- "$HOME/.mytool/bin/mytool" run "task"
```

A provider that needs a key also needs a credential entry in a launch
profile. The
[launch profile reference](https://github.com/monocursive/ukai/blob/dev/docs/specs/jail-v1/operating.md#launch-profiles-and-credentials)
describes the format. A file at `~/.config/ukai/launch/NAME.toml`, with mode
0600, adds a profile or replaces the bundled profile with the same name.

<span id="isolate-edits-pin-toolchains-and-configure-a-project"></span>

## Review changes before they land

With `--isolate`, the agent writes to a private overlay on Linux or a
private copy on native macOS. You can inspect the resulting patch and
choose which files to apply.

```sh
ukai run --launch claude --from-path --isolate -- \
  -p "fix the failing test" --dangerously-skip-permissions
ukai diff --stat       # list the changed files
ukai diff              # the full patch
ukai apply             # copy the changes into your checkout
# or: ukai discard
```

The long form above also works with older CLI builds. The development
build accepts `ukai claude --isolate` as a shortcut.

`ukai apply` never applies changes under `.git/**` or `.ukai/**`. Changes to
sensitive build and CI files, such as `.github/workflows/**`, `Cargo.toml`,
`package.json` and `Makefile`, are flagged and need `--allow-sensitive`.

Without `--isolate`, the agent edits your checkout directly. Your root `.git`
hooks and config, and `.ukai`, are mounted read-only. See
[Git metadata under `agent`](#git-metadata-under-agent) for what an agent
run can still change.

<span id="choose-a-profile"></span>
<span id="add-access-as-the-task-needs-it"></span>

## Give it more access

A profile is the starting policy. Grants add access on top of it:

| Profile | Use it for | Default access |
| --- | --- | --- |
| `tool` | Tests and local commands | Writable workspace and scratch. No network. `.git` and `.ukai` are protected from writes. |
| `agent` | Coding agents that call a provider | Writable workspace, scratch and agent state. Network only through the proxy, to hosts you grant. |
| `build` | Builds from read-only inputs | Writable scratch. Add read-only inputs and writable outputs. No network. Needs an explicit memory limit. |

The uncontained `none` profile was removed in 0.2.0. To run a command without
a sandbox, run it directly.

- `--ro PATH` makes a path readable. `--rw PATH` makes it writable.
  `--deny-read PATH` blocks reads of a path that would otherwise be
  visible.
- `--allow-host HOST` allows TLS to that host on port 443 through the proxy
  (`agent` profile). Plaintext HTTP needs an explicit port, such as
  `HOST:80`.
- `--limit wall=10m`, `--limit mem=4GiB`, `--limit swap=0`, `--limit pids=256`
  and `--limit cpu=200` (two cores) set ceilings. Every limit you request is
  required: if the host can't enforce one, the run is refused.
- `--toolchain rust|python|node|go` mounts that host toolchain read-only and
  gives its caches a scratch directory.
- `--registry crates|pypi|npm|go` allows that package registry over TLS
  (`agent` profile only).

```sh
ukai run --profile tool --toolchain rust --limit wall=60s -- cargo test
ukai run --launch claude --from-path --toolchain node --registry npm -- -p "update deps"
```

Check a policy before running it. `explain` resolves it without probing the
host or running anything:

```sh
ukai explain --profile tool --limit wall=30s --json
```

### Save grants for a project

`ukai init` drafts a commented `ukai.toml` for the repository. A repository's
`ukai.toml` can only narrow your permissions. Its `[requests]` entries are
ignored until you approve their exact SHA-256 digest:

```sh
ukai init
ukai allow project              # approve this repository's [requests]
ukai allow host api.example.com # save a host grant
```

<span id="learn-missing-permissions"></span>

### Let a run propose missing grants

If a command fails on a permission, `learn` runs it once with tracing and
writes a proposal of the read-only paths and hosts it was denied:

```sh
ukai learn --launch opencode --workspace "$PWD" --ro "$HOME/.opencode/bin" \
  --out "$HOME/ukai-proposal.toml" -- \
  "$HOME/.opencode/bin/opencode" run "Run this project's tests."
```

`learn` doesn't accept `--from-path`, so name the program and grant its
directory yourself.

A refused tunnel to port 443 is proposed as a bare host, which grants TLS
only. Denied writes are reported but never proposed as write grants. Review
the proposal before you use it: it reflects one run, and `learn` does real
work that can change writable files. `--adopt` shows the change and asks for
confirmation on a terminal. Nothing is adopted automatically.

<span id="inspect-a-run"></span>

## Read the receipt

Each run saves a `jail.json` receipt, its resolved policy and an event journal
under `~/.local/share/ukai/attempts/` (or `UKAI_DATA_DIR`).

```sh
ukai log                  # journal of the latest run
ukai log --follow         # follow a run live
ukai log --summary        # the end-of-run summary again, e.g. for a CI log
ukai log --attempt ID --json
```

On a terminal, every run ends with a summary that covers:

- the outcome, and whether every process was verified gone;
- the workspace paths opened for writing (with `--trace`);
- the hosts allowed and denied;
- how often each vaulted credential was used;
- what wasn't observed.

`not observed` is never shown as zero. A count marked `at least` comes from
incomplete evidence. `--quiet` turns the summary off.

The key fields of `jail.json`:

| Field | What to check |
| --- | --- |
| `phase` | `settled` means the process tree was verified dead. `refused` means the run was refused or couldn't start. Any other phase needs investigation. |
| `outcome` | The command's result, and why the run stopped. |
| `containment`, `applied` | The mounts, network mode and limits actually in force. |
| `lifetime` | Whether the process tree is empty and its integrity verified. |
| `coverage`, `errors` | Which operation classes were observed, and where evidence is missing. |

By default, Ukai runs in chokepoint mode. It enforces every boundary and
records the proxy's network and credential events, the limits, and process-tree
death, but it doesn't trace each system call. `--trace` attaches a ptrace
observer that also records `exec`, file writes, denied file operations and
direct connects. Evidence is strict: if required evidence is lost, the run
stops.

## CI: GitHub Actions

`monocursive/ukai/action` runs an agent or a script in the sandbox on a
GitHub-hosted runner. The job page shows the run's summary, and the receipt is
uploaded as an artifact:

```yaml
permissions:
  contents: read
jobs:
  agent:
    runs-on: ubuntu-24.04          # or ubuntu-24.04-arm
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - run: curl -fsSL https://claude.ai/install.sh | bash
      - uses: monocursive/ukai/action@a1089a07d5f80a67c6708dad46de4aeec5105a9d  # ukai-jail-action-v0.2.0
        with:
          launch: claude
          args: |
            -p
            fix the failing test in parser.rs
            --dangerously-skip-permissions
          credentials: anthropic=ANTHROPIC_API_KEY
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

For a script, use `profile: agent` (or `tool`, or `build`), put the script in
`run: |`, and list the hosts it needs under `allow-hosts:`. Each `args` line is
one argument, passed without a shell.

- **Credentials:** `credentials: ID=ENVVAR` stores the variable in the vault,
  and the agent gets a placeholder. Before anything is uploaded, the action
  searches every artifact file and the summary for the value. A match fails
  the step and nothing is uploaded.
- **`persist-credentials: false` is required.** Otherwise
  `actions/checkout` leaves the job's token in `.git/config`, where the agent
  could read it.
- **`isolate: true`:** the runner's checkout stays untouched. The agent's
  changes are exported as `overlay.patch`, after the secret scan. The action's
  self-test doesn't cover this input yet.
- **Forks:** a fork's pull request gets no secrets, so a step that needs one
  fails and says so. `pull_request_target` is refused.
- **Runner setup:** hosted 24.04 runners need a newer bubblewrap and one
  AppArmor profile. The action does this on that runner only, and the last line
  of the summary says exactly what it changed. On a self-hosted runner, the
  action changes nothing and runs only if `ukai doctor` is ready.
- **Afterwards:** without `isolate`, anything the agent wrote stays in the
  workspace for later steps. Treat it as untrusted.

The action's own self-test runs on every push. No agent has a compatibility
record on hosted runners yet. The
[action README](https://github.com/monocursive/ukai/blob/dev/action/README.md)
lists every input and output.

## When something doesn't work

**`doctor` says `ready false`.** Read the missing capabilities and run
`ukai doctor --fix` for setup commands. On Ubuntu 24.04, the usual cause is
bubblewrap 0.9.0 or the AppArmor user-namespace restriction. On Ubuntu 26.04
with no bubblewrap installed, 0.2.0's `--fix` suggests building it from source,
but `sudo apt install bubblewrap` is enough.

**`workspace unusable` or `is not inside a git repository`.** Ukai never uses
your home directory, `/` or a directory above your home as the workspace. Run
from a project directory or pass `--workspace PATH`. `ukai claude` and the
other agent shortcuts need a git repository.

**`credential_unavailable`.** Store the credential the profile names, for
example `ukai auth set anthropic`. `ukai auth ls` lists what's stored.
`--allow-host` grants a destination. It doesn't supply a key.

**The command can't find a file, executable or library.** Check
`ukai explain` and the receipt. The program, its interpreter and its libraries
must all be visible. Add the specific `--ro` path, or a `--toolchain`. Tools
installed in your home directory need an explicit grant, because the sandbox
replaces your `PATH`.

**`visible roots cannot be inspected: grant absent from mountinfo` in an
OrbStack machine.** OrbStack points `/etc/resolv.conf` at a mount that Ukai
can't match, so vaulted agent launches refuse. In that machine, replace the
symlink with a copy:
`sudo cp --remove-destination "$(readlink -f /etc/resolv.conf)" /etc/resolv.conf`.

**A nonzero exit status.** It can come from the command, from a refusal
(`125` before the command ran), or from a cleanup or evidence failure. Read the
receipt's `phase`, `outcome` and `errors` along with the exit code.

**A policy or workspace is too large to record.** A receipt holds at most
1024 grants, credentials, hosts or environment names, and 4 MiB in total. A
policy that can't fit refuses with `invalid_config` before anything runs.
Narrow the grants or the workspace.

## Understand the boundary

An agent can change any file you make writable. It can send anything it can
read to the hosts you allow, including its own model provider. Keep grants
small and review changes, or use `--isolate`. Containment relies on the host
kernel.

The proxy handles HTTP, HTTPS and SOCKS5 over TCP. UDP isn't supported.
Vaulted credentials are swapped in at the proxy, but a server you allow could
still send a secret back in a response. Command deny rules catch mistakes, but
another program can do the same thing under a different name.

### Git metadata under `agent`

Don't treat git metadata as safe to use after an `agent` run. The
protection below raises the cost of accidental damage and of naive planting,
such as a package's install script adding a hook. It doesn't stop a run
that sets out to make your next `git` command run its code. `--isolate`
avoids the problem, because `.git/**` is never applied.

`agent` keeps `.git` writable, so commits, fetches, checkouts,
`git submodule update`, moving and removing linked worktrees and `git rm` of
a submodule work inside the run. Where they exist at launch, it binds
read-only:

- `.git/hooks` and `.git/config` of the workspace's repository and of nested
  repositories at any depth, and of a git directory granted with
  `--rw <repo>/.git`;
- the hooks directory of each submodule's git directory under
  `.git/modules/`.

What stays open:

- **Submodule configs.** `.git/modules/<name>/config` stays writable, because
  `git submodule update` rewrites it on every run. One `core.fsmonitor` line
  there runs a command on your plain `git status` in the superproject, and
  `core.hooksPath` there makes the read-only hooks directory beside it
  irrelevant.
- **A git directory reached through a gitlink.** A linked worktree or
  `git init --separate-git-dir` keeps its git directory elsewhere, behind a
  file-form `.git`. When that directory lies in a writable path under
  another name, its hooks and config are writable. A gitlink itself isn't
  protected: binding it read-only broke `git worktree remove` and `git rm`
  of a submodule, and left half-removed worktrees behind.
- **`commondir` and `config.worktree`.** A run can plant a `commondir` file
  in a writable git directory, or rewrite the one in a linked worktree's
  administrative directory, so that it names a copy with its own config and
  hooks. Git then reads the copy. Where `extensions.worktreeConfig` is
  enabled, a run can write `config.worktree`.
- **Included files.** A protected config that includes another file
  (`include.path`, `includeIf`) is only as protected as that file.
- **`core.hooksPath` into the worktree.** When your config points hooks at
  a directory in the checkout, as husky does with `.husky/_`, the run can
  write the hooks there.
- **A repository without a hooks directory at launch.** Nothing existed to
  bind, so the run can create `.git/hooks` and fill it.
- **Replacement.** A run can move a `.git`, or a nested repository's whole
  directory, aside and create another in its place. Repositories created
  during the run, such as a fresh `git clone`, and bare repositories aren't
  protected.

When the workspace is a linked worktree of a repository outside it, the run
can commit only with a grant of that repository (`--rw <repo>`) or of its
git directory (`--rw <repo>/.git`). Either way, that repository's hooks and
config stay read-only.

The protection has costs inside the run. Commands that write a protected
config fail, including `git config`, `git remote add` and `git submodule init`.
`git submodule deinit` empties the submodule but can't unregister it, and
reports the error yet exits 0. Deleting a repository that existed at launch
fails partway and leaves its hooks and config behind. Each nested repository
takes two rows of the receipt's mount table. The table holds at most 1024 rows,
so a workspace with more than about 500 nested repositories is refused (the
largest real tree measured held 122). The table is also limited to 1 MiB of the
receipt. Repositories nested under very long paths, or under paths with control
characters or bytes that aren't UTF-8 (which a receipt must escape or encode),
are refused sooner. A symlinked `.git`, hooks directory or config refuses the
run and names the path, because no protection can be claimed through it.

After an `agent` run, and before you run `git` in the workspace, check:

- hooks you didn't install, in `.git/hooks`, in nested repositories, in
  `.git/modules/*/hooks`, and in the directory `core.hooksPath` names;
- `.git/modules/*/config` and every file a config includes;
- a `commondir` or `config.worktree` file in any git directory, including
  `.git/worktrees/*/`;
- whether `.git` (or a nested repository) is still the directory it was, and
  whether a file-form `.git` still names the git directory it did.

The [operator reference](https://github.com/monocursive/ukai/blob/dev/docs/specs/jail-v1/operating.md)
covers configuration, host setup, receipt fields and exit codes in full.

## For agents and scripts

The website serves `/guide.md` and `/roadmap.md` from these same source files,
plus `/llms.txt` as a short index. Give an agent the Markdown URL directly,
because automatic discovery depends on the client. Roadmap entries describe
future work, not commands the CLI has.

Use this sequence when integrating Ukai:

1. Read `ukai version --json` to identify the build and its schemas.
2. Run `ukai doctor --profile NAME --json` or `ukai doctor --launch NAME --json`
   from the workspace, or pass `--workspace`. `doctor` doesn't accept run
   overrides such as `--limit`. `run` checks the final policy. A `workspace`
   field in the output means no contained run will use that workspace.
3. Run `ukai explain --json` with the same policy flags you'll pass to `run`.
   Keep the requested access within the user's authorized task.
4. Run the command with an explicit `--receipt PATH`. Use a unique path
   outside every writable grant, so concurrent runs can't overwrite it.
5. Read that receipt even when the process exits nonzero. Pass its
   `attempt_id` to `ukai log --attempt ID --json` for the matching journal.

```sh
records="$(mktemp -d "$HOME/ukai-records.XXXXXX")"
ukai version --json > "$records/version.json"
ukai doctor --profile tool --json > "$records/doctor.json"
ukai explain --profile tool --limit wall=30s --json > "$records/policy.json"
ukai run --profile tool --limit wall=30s \
  --receipt "$records/receipt.json" -- /usr/bin/true
```

`run` has no `--json` flag. The child's output passes through, and Ukai's
diagnostics can also appear on stderr. `log --json` prints one JSON event per
line (NDJSON), not an array. A setup error can happen before a receipt
exists, so handle a missing file and keep stderr. Don't infer success from
the exit code alone.

On failure, report the requested policy, the missing capability or evidence,
and the receipt path. Don't silently widen grants, turn off observation, or
weaken evidence requirements to make a run pass. A proposed permission needs
the same review as any other access change. Containment doesn't show that the
agent did its task correctly, so review outputs and test results separately.

The [receipt schema](https://github.com/monocursive/ukai/blob/dev/docs/specs/jail-v1/jail-receipt.schema.json)
and the [exit code reference](https://github.com/monocursive/ukai/blob/dev/docs/specs/jail-v1/operating.md#exit-codes)
document the machine interfaces.

## Performance

Containment adds startup time. Tracing adds work while the command runs,
especially when the command creates, renames or deletes many files.

0.2.0 has no published benchmark of its own yet. The most recent figures come
from the fixed benchmark of the published rc.8 build on the x86_64 reference
host, with 540 measured launches. rc.8 traced by default. Its "observation off"
mode corresponds to the default since then, and "observation on" corresponds
to `--trace`:

| rc.8 mode | Measure | Added cost |
| --- | --- | --- |
| Observation off | Worst p95 added startup | 94.2 ms |
| Observation off | File-operation fixture after startup | +37% to +40% vs. direct |
| Observation on | File-operation fixture after startup | about +450% vs. direct |

The fixture is synthetic, so it doesn't predict your agent's speed. Most of an
agent's time is spent waiting on the model. The
[rc.8 record](https://github.com/monocursive/ukai/blob/dev/docs/benchmarks/jail/production-readiness-rc8.md)
has the method, raw data and limitations.

## Advanced

### Bound RAM, swap and writable storage

RAM and swap have separate ceilings. Combine `--limit mem=512MiB` with
`--limit swap=0` to cap charged RAM and disable swap, or use a positive swap
budget such as `--limit swap=128MiB`. A memory limit doesn't imply a swap
limit.

`--limit storage=64MiB --limit inodes=4096` requires operator-provisioned
bounded tmpfs volumes, or ext4/XFS filesystems with enforced **user hard
quotas**. Their combined capacity must fit those ceilings. The workspace,
any `--scratch PATH`, extra writable grants and agent state all count. Aliases
of the same filesystem count once. Existing files and other users of the same
budget consume capacity too. Ukai doesn't provision volumes or copy the
workspace.

For disk storage, use a dedicated non-root worker account and a filesystem
with user quota accounting and enforcement already enabled. For example, on a
prepared quota filesystem, an operator with `quota-tools` can set a 64 MiB
block hard limit and a 4096-inode hard limit with
`sudo setquota -u WORKER 0 65536 0 4096 /WORKER_VOLUME` (block limits are in
KiB). Put both the workspace and scratch there, owned by `WORKER`. Ukai queries
the kernel as that user before it starts the command. Ukai refuses soft limits
alone, disabled enforcement, writable files owned by another user, idmapped
writable mounts and XFS realtime volumes. The budget covers that uid across the
whole filesystem, including files outside the granted directories. It isn't a
per-run reservation.

For storage-bounded runs, `/dev/shm` is read-only and new hard links return
`EPERM`. The hard-link restriction stops a run from importing another user's
inode into the writable tree. These seccomp denials have no observer event.
Existing hard links that meet the ownership rules still work. The storage
ceiling covers allocated file data, so use `mem` to bound charged RAM as well.
A storage receipt's `hit=null` means saturation wasn't established, not that
the limit was never reached. The
[limit specification](https://github.com/monocursive/ukai/blob/dev/docs/specs/jail-v1.md#64-limits-and-errors)
defines the scope and remaining backend limitations. Project quotas and
automatic volume provisioning aren't implemented.

<span id="build-and-check-your-host"></span>

### Build from source

You need Git, Rust 1.98.1 and bubblewrap. Run as your normal user. Ukai
doesn't install a backend or change host security settings.

```sh
git clone --branch dev https://github.com/monocursive/ukai.git
cd ukai
cargo +1.98.1 build --release --locked -p ukai
mkdir -p "$HOME/.local/bin"
install -m 0755 target/release/ukai "$HOME/.local/bin/ukai"
ukai doctor --profile tool
```

Install the binary outside any workspace you'll make writable. Ukai refuses a
grant that would let a child modify its executable.

## Native macOS preview

Ukai runs Mac programs directly on Apple Silicon with macOS 27 or later.
An unsigned build refuses to launch a workload. Ukai never switches to a VM
automatically. **The native candidate is unpublished.**
The public download still installs the separate offline VM preview. If you have
the reviewed native ZIP and its matching source checkout, use Xcode developer
tools and run these commands from that checkout.

```sh
bash install.sh --native --from-dir "$HOME/Downloads"
export PATH="$HOME/.local/bin:$PATH"
ukai="$HOME/Applications/Ukai.app/Contents/MacOS/ukai"
```

The installer verifies the ZIP checksum, Apple's signature and ticket, then
runs a Mac command through the installed launcher. A failed launch rolls back.
Use the same command with `recover` after an interrupted upgrade or `remove`
to remove the managed app and launcher. Your projects, receipts and vault stay
in place. A conflicting launcher is preserved. Keep the ZIP for these actions.

For a source build, follow the [local signing instructions](https://github.com/monocursive/ukai/blob/dev/crates/ukai-jail/dist/macos/README.md#local-development-build)
with an Endpoint Security profile, then set
`ukai="$HOME/Library/Developer/Ukai/Ukai.app/Contents/MacOS/ukai"`.
Use a launcher that executes the absolute bundle path. A symlink can pass
`doctor` and fail when the sandbox starts.

**Claude Code and OpenCode** get a private working copy, strict provider
access and an [offline shell](#offline-shell-for-claude-code-and-opencode)
by default. The shell can run arbitrary commands there without asking again.
Use `--strict-proxy` explicitly to omit the shell. [Codex is unavailable](#codex-on-macos).
From a small project directory, check the installed build first.

```sh
"$ukai" doctor --profile agent
"$ukai" run -- /usr/bin/uname -s
"$ukai" run --profile build --ro "$PWD" -- sh -c 'ls > "$TMPDIR/files"'
"$ukai" run --toolchain xcode -- git --version
"$ukai" run --profile agent -- sh
```

The last command opens an interactive shell. Type `exit` to finish.
**Plain `run` edits the original workspace.** For unfamiliar work, add
`--isolate`. Native isolation makes two private copies using filesystem
cloning where possible. One is a baseline for review. The command can
access only the working copy. Host edits after a file was copied are
checked at apply. This is a per-file copy, so avoid changing the source
while the copy is being prepared. Preparation is limited to 100,000
entries and the attempt's preparation deadline. Extra host write grants,
unmanaged scratch, special files and unsupported filenames refuse.

Ordinary native runs get a temporary home and directory in managed scratch.
Native workspace protections cover existing nested `.env` variants except
sample, template and example files, common package credentials, key files
and cloud credential directories. This is a filename check at launch. It
cannot recognize secrets in arbitrary files, Git history or newly created
paths. Add `--deny-read` for other sensitive inputs. Aliased protected
paths may cause a refusal.

### Daily development on macOS

Use the signed CLI from the directory containing the project manifest. The
guided commands show the exact program, arguments and grants before running.
They start in a private checkout by default.

```sh
"$ukai" test --plan                  # inspect without running project code
"$ukai" install --cache              # dependency download in a private copy
"$ukai" review                       # find the install attempt ID
"$ukai" test --from "$install_id"    # use its pending files without applying
"$ukai" build
"$ukai" try -- sh -ec 'ls -la'       # a custom command
```

Set `install_id` to the ID from the install step. If a custom command needs
additional tools, use `run --isolate --toolchain … -- PROGRAM`. Each new
attempt starts from the host checkout. Use `--from ID` to include a prior
attempt's pending changes, or apply the changes you want to keep. Replay
uses a new attempt without a launch profile or provider credentials. It
requires the same workspace and checks the original files for drift. Any
executed code can use the new attempt's grants, including opted-in services.

| Project | Guided selection |
| --- | --- |
| Node | npm, pnpm or Yarn from lockfiles. Install skips lifecycle scripts. Test uses the test script or `node --test`. Build uses the build script. |
| Rust | Fetch with Cargo. Test and build run offline with private executable build output. Use `--cache` on both fetch and build to reuse Cargo downloads. |
| Go | Download modules, build or test `./...`. Use `--cache` on each command for reuse. |
| Python | pip into `.packages` for requirements files, or frozen uv sync. Tests use unittest or pytest, depending on the project. Build runs compileall. |
| SwiftPM | Build and test using the native engine described below. Dependency hosts require explicit approval through `run`. |

For a public HTTPS Git project, use
`"$ukai" try https://github.com/octocat/Hello-World.git -- test -f README`.
Ukai prints the temporary checkout location, uses a separate shallow Git
clone with redirects, hooks and submodules disabled, then offers to run the
command in a private copy. Without a command it detects tests. A remote
`--plan` stops before cloning. The temporary source directory remains
available for review. Remove it yourself after finishing with the attempts.

**Permissions and caches.** Choose once, save or cancel at the prompt.
`--yes` approves one invocation, and `--save` approves that workflow for the
current project. Saving binds the action, arguments, detected manifests,
lockfiles and resolved policy. Ordinary source edits can still change
what that code does. Use `permissions` to inspect and `permissions --forget`
to revoke these approvals. Project requests through `allow project` are
separate. `--cache` shares a writable package cache by canonical workspace.
Code in other opted-in attempts can modify it. Use it with trusted projects.
Inspect with `cache` and clear it between runs with `cache --clear`.

**Previews and local services.** Start a Node server on the selected port.
Vite, Next and Astro scripts get the appropriate port and host arguments.
Custom Node servers should read `PORT`. The supervisor listens on
`127.0.0.1` and forwards streams to Node over a private Unix socket, including
WebSocket upgrades. The server receives no TCP bind grant. Other local
processes can access the preview. Avoid serving sensitive data.

```sh
"$ukai" dev --port 5173             # private snapshot
"$ukai" dev --port 5173 --in-place  # let the watcher see editor saves
"$ukai" test --connect 5432         # direct loopback TCP to a local service
"$ukai" sessions                    # in another terminal
"$ukai" stop "$attempt_id"
```

`--in-place` also gives the project write access to your original files.
`--connect` is repeatable and permits the **whole attempt** to reach the
selected loopback ports directly, outside proxy inspection. Use disposable
databases. The application protocol, queries and server identity are outside
Ukai's checks. A preview, service grant, shared cache or replay cannot be
combined with a credential-bearing launch.

**Parallel work and review.** Start isolated runs from two terminals.
`sessions --all` includes completed runs. `review ID` shows results, cleanup,
file changes, recorded operations, destinations and denials. Missing or
truncated local traces limit what the summary can show. `compare A B`
reports common paths and whether the recorded patches match. Use
`diff ID` to inspect contents, then `apply ID --interactive` or
`apply ID --only path/to/file`. Unselected files stay pending. `diff --stat`
shows the remaining files while the original patch stays available.
Discarding the remainder leaves previously applied edits alone.

**Agent credentials.** A leading `--isolate` and vault limits also work
on agent shortcuts. For example, with a configured Claude profile, run

```sh
"$ukai" claude --isolate --vault-ttl 900 --vault-uses 20 \
  --vault-origin https://api.anthropic.com --vault-path /v1/messages
"$ukai" test --from "$agent_attempt_id"
```

Limits narrow the profile. Repeat an origin or path option to permit several
values. A trailing slash denotes a path prefix. Time starts when the vault
is prepared. The use budget counts credential placements across all
descendants, including reservations for requests that later fail. It isn't
a monetary limit. Expiry and `auth rm ID` stop future use, without recalling
requests or closing already established streams. For strong separation,
review the edits and run builds and tests in a separate attempt as above.

**Editor and menu integrations.** The optional [Mac companion and editor
extension](https://github.com/monocursive/ukai/blob/dev/crates/ukai-jail/dist/macos/README.md#local-development-integrations)
use the same CLI. The menu shows live sessions and previews, requests stops,
reviews recent runs, manages stored credential names and can notify you of
denials after a run. The VS Code and Cursor command palette includes review,
compare, preview, replay and interactive apply.

### Building and testing on the Mac

`--toolchain xcode` selects the SDK, Git and compilers in the system
installation at `/Applications/Xcode.app/Contents`. It also reads the
system Xcode license plist so `xcrun` can locate XCTest. Node and Swift
can query the machine hostname through `uname`.

`--build-exec` lets every process in the attempt run programs in one
private build directory. Use it when you trust the build scripts enough
to run them inside Ukai. It redirects `CARGO_TARGET_DIR`,
`SWIFTPM_BUILD_DIR` and `TMPDIR` there and deletes that output on cleanup.
The workspace keeps its normal execution restrictions. The option requires
managed scratch. The receipt names the directory under
`lifetime.native.details.profile_parameters.build_exec`.

From the relevant project directory, with dependencies already available, run

```sh
"$ukai" run --toolchain rust --toolchain xcode --build-exec -- cargo test --offline --lib
"$ukai" run --toolchain xcode --build-exec -- swift test --disable-sandbox --build-system native
"$ukai" run --toolchain node -- node --test
```

On the test Mac, SwiftPM could not start a second sandbox inside Ukai.
`--disable-sandbox` applies to SwiftPM only. Its manifests, plugins and tests
share the Ukai boundary and can edit writable files. Swift 6.4 deprecates
the `native` build system. The default `swiftbuild` failed at link time.
For Node package scripts, grant the exact executables they need with
`--ro`. For example, from this repository's `website` directory on Apple
Silicon after installing dependencies, run

```sh
"$ukai" run --workspace "$(git rev-parse --show-toplevel)" --toolchain node \
  --ro "$(realpath node_modules/.bin/astro)" \
  --ro "$(realpath node_modules/@esbuild/darwin-arm64/bin/esbuild)" \
  --ro "$(realpath node_modules/esbuild/bin/esbuild)" \
  -- sh -c 'ASTRO_TELEMETRY_DISABLED=1 npm run build'
```

For a C program, build and run in separate attempts. A binary in a writable
workspace cannot be launched directly by default. After reviewing the output,
grant just that file read-only for the next run. For example, in a disposable
project with `hello.c` and no existing `hello` file, run

```sh
"$ukai" run --toolchain xcode -- clang hello.c -o hello
"$ukai" run --ro "$PWD/hello" -- ./hello
```

This grants a path for one attempt. It doesn't verify the binary's contents.
Interpreters can still read scripts from the workspace.

### Using agent credentials on the Mac

Install `claude` or `opencode` on your `PATH` and open a Git working tree.
Set `ukai` to the [signed executable](#native-macos-preview) in this shell.
If you need to store an Anthropic API key, run `"$ukai" auth set anthropic`,
paste it at the hidden prompt, press Enter, then Ctrl-D. Check the client
before starting a task.

```sh
"$ukai" doctor --launch claude --from-path
"$ukai" claude --version
```

Replace `claude` with `opencode` for OpenCode. The version check requires
the configured credential. It checks startup without testing provider billing.

For OpenCode, use `"$ukai" auth set openai` for an OpenAI API key. Claude
selects `claude-oauth` before `anthropic`. OpenCode selects `anthropic`
before `openai`. Only one is selected. Choosing a model does not change
this order. Check the profile before spending API credits.

The shortcuts keep vendor state for one attempt, so onboarding may repeat.
Use `"$ukai" sessions` in another terminal and `"$ukai" stop ID` to end an
interactive session, including at a setup screen.

**The long form `run --launch` has different defaults.** Without
`--strict-proxy` or `--strict-vault`, it shares provider authority with
descendants that have the proxy login and placeholder. Its receipt records
`binding: attempt`. Use `--isolate` explicitly for a private checkout.
An operator profile
requiring executable binding, `bind_ro`, `copy_rw` or vendor state without a
vault credential refuses before staging. Vault profiles require managed scratch.
Use `--state attempt` for disposable vendor state. Persistent profiles keep
state across runs and scan for credential values on release.

The supervisor and an independent guardian track descendants with Endpoint
Security. Check the receipt for `lifetime.boundary = native_tree`,
`tree_empty`, and `integrity`. If both monitors disappear, processes can
survive. Native runs refuse `--lifetime kernel-bound`. For work requiring
that guarantee, use a qualified Linux host.

### Strict proxy for stock Mac agents

Use **`--strict-proxy`** with an unmodified CLI that supports an HTTP
proxy and can work without starting child processes. This mode is automatic
for both supported Mac shortcuts. Asking for it explicitly without
`--agent-shell` disables the offline command tool. Put Ukai flags before the separator and client arguments after it.

```sh
"$ukai" claude --strict-proxy --isolate --vault-uses 5 -- -p --bare --tools '' "Review this function ..."
"$ukai" opencode --strict-proxy --isolate --vault-uses 5 -- run "Propose a patch ..."
```

These examples require a configured provider and vault credential. They can
incur API charges. Ukai uses the version on `PATH`. If it cannot enforce the
strict proxy, the run stops. It never falls back to shared credentials.

Before passing a connection to the HTTP proxy, Ukai checks that the first
agent executable still owns the live TCP socket. This differs from the
Unix peer-token check below. The CLI must be trusted, including plugins
loaded into its process. The agent cannot create subprocesses. For builds
and tests, use a separate credential-free attempt or the shell below.

File tools that run inside the agent can still work. In the offline tests,
Claude Code and OpenCode wrote JavaScript with their file tools.
Review the isolated changes before applying them.

OpenCode 2 normally starts a server from its CLI. For `ukai opencode` and `ukai opencode run`,
Ukai starts that server first, then runs the CLI in a second sandbox.
The CLI has a temporary server login and no provider credential. It
connects only to the selected local port. The server is instructed to
listen on 127.0.0.1. Only use a trusted OpenCode installation, as the
macOS port rule alone also permits binding all interfaces. The server
receipt can show an operator stop after a successful client exit.
The client has its own receipt under `tools/<id>/data/attempts/`.

<span id="offline-shell-for-claude-code-codex-and-opencode"></span>

### Offline shell for Claude Code and OpenCode

**The default Mac shortcuts authorize the agent to run arbitrary shell commands
without asking again inside the isolated working copy.** The explicit form
is `--strict-proxy --isolate --agent-shell` with disposable vendor state. Each invocation
gets a fresh offline tool sandbox. The client receives output and can
send it to its approved provider. Keep sensitive data out of the project,
command arguments and tool output.

With the signed app, a configured Anthropic API key and Node on PATH, try
one of the following from a Git working tree. This sends project context
to the provider and can incur charges.

```sh
task="Use the Ukai shell to fix the failing test, run node --test and summarize the result."
"$ukai" claude --shell-toolchain node -- -p "$task"
"$ukai" opencode --shell-toolchain node -- run -m anthropic/claude-haiku-4-5-20251001 "$task"
"$ukai" review
```

When OpenCode selects an OpenAI key, substitute `-m openai/gpt-5.4-mini`.
Check `diff ID`, verify the change with `test --from ID` when the project
supports it, then use `apply ID --interactive` or `discard ID`.

Ukai configures a temporary MCP server through each client's normal launch
options. No global settings change. Claude's `--bare` skips MCP and is
refused here. Ukai sets Claude’s restricted mode and loads its temporary
MCP configuration. OpenCode accepts a bare interactive launch or `run`.
The client cannot start a shell
directly and can still decline a tool call.
Check the receipt directory under `shells/<id>/data/attempts/` for proof.

Each command starts at the private project root under `/bin/sh -c`. Files
persist across calls. Working directory and shell variables reset. Each
attempt allows up to 32 shell calls, 60 seconds per call, 8,192 command
bytes and 32 KiB of output per stream. The agent's wall limit also applies.
Omit `--shell-toolchain` for system utilities or choose `node`, `python`,
`go`, `rust` or `xcode`. The usual tool profile restrictions still apply.

Claude Code 2.1.345 and OpenCode 2.5.1 each completed two Node repairs
using Anthropic's Claude Haiku 4.5 on the signed preview. OpenCode also
completed both repairs with OpenAI's GPT-5.4 mini. The
[hosted checks](https://github.com/monocursive/ukai/blob/dev/docs/benchmarks/jail/native-candidate-2026-12-16.md)
used temporary profiles restricted to Anthropic Messages or OpenAI Responses.
OpenAI access through OpenCode works independently of the
[Codex launch profile](#codex-on-macos). Each shell ran
offline without vault credentials. The inventory test also verified that
a shell command could not connect to a listening local port.

Strict OpenCode 2 runs use the baseline JavaScriptCore compiler on both
the server and the frontend. Ukai disables optimizing compilation there
after an intermittent Bun crash in a file-edit task. Shell tools keep
their own runtime settings.

<span id="codex-managed-preferences"></span>

### Codex on macOS

**The native preview ships without Codex support.** On the Mac we tested,
stock Codex 0.178.0 could not refresh administrator settings during startup.
It needed access to a macOS service connection called the bootstrap port.
Keeping that connection open also allows access to other system services.
Ukai removes it for every native workload, including the agent itself.
See [openai/codex#66961](https://github.com/openai/codex/issues/66961).

Ukai stops `ukai codex` and `--launch codex` before reading a launch profile
or looking up credentials. Changing API keys won't help. If you used an
earlier development build, remove `--codex-preferences` and `--codex-policy`
from your scripts and switch to the [Claude Code or OpenCode examples](#offline-shell-for-claude-code-and-opencode).
The preview includes neither the experimental Codex fork nor its enrollment
tools. Your standalone Codex installation is unaffected.

### Strict vault and credential-free tools

Choose **`--strict-vault`** for an agent that speaks Ukai's Unix socket
protocol. The sandbox blocks fork and spawn. A replacement exec is denied
and can terminate the client. A normal HTTP proxy client cannot use this
transport. Ukai has no automatic fallback to shared credentials.

The credential scope is the first agent executable after release. The
broker compares the kernel's peer audit token at every connection with the
one observed by Endpoint Security. The agent gets a placeholder, a local
proxy login and a private socket. Code running inside the agent, including
an imported plugin, can spend the agent's budget. Use a trusted client and
keep project code in separate tools. A client that intentionally hands
another party its own output is outside this guarantee.

The [Python adapter](https://github.com/monocursive/ukai/blob/dev/crates/ukai-jail/dist/macos/ukai_vault.py)
uses only the standard library. Given a trusted agent script that can import
the adapter and an operator profile named `my-agent`, a typical invocation is

```sh
"$ukai" run --launch my-agent --isolate --strict-vault \
  --toolchain python --state attempt --vault-ttl 600 --vault-uses 10 \
  --tool '{"name":"test","toolchain":"node","argv":["node","--test"]}' \
  -- "$python" agent.py
```

Use the interpreter admitted by the Python toolchain for `$python`.
The agent can call `ukai_vault.request(method, url, headers=..., body=...)`
with the placeholder in the header required by its profile, and
`ukai_vault.tool('test')` to get an exit code, bounded output and a tool ID.
The adapter never follows redirects. The local HTTPS tunnel test uses a
temporary test certificate. Hosted providers still need live qualification.
The [offline agent example](https://github.com/monocursive/ukai/blob/dev/crates/ukai-jail/dist/macos/local_agent.py)
runs a local model and tests its edit without any provider account.

Each repeated `--tool` supplies a fixed command. Only the name crosses
from the agent. Grant up to 16 names and 32 invocations per run. Keep secrets
out of command arguments, which are recorded in policy. A tool gets its own
supervisor, guardian, empty operator configuration and a private copy of
the agent's edits. It can start children. By default it runs offline.
Use `"allow_host":["example.org:443"]` to grant specific proxied destinations.
Use `"write":true` only for a trusted command that may edit the agent's
private workspace. Toolchain access is read-only. Each tool has a 60-second
wall limit and returns up to 32 KiB per output stream. Tool receipts live
under the parent attempt's `tools/<id>/data/attempts/`. Tools can read files
in their approved workspace. Never write secrets there.

### Recovering an interrupted Mac session

`ukai run`, `sessions`, `review`, `compare` and `recover` check for
interrupted attempts. `doctor` remains diagnostic. Once both custodians
are gone, automatic recovery requires a matching, intact guardian drain and
a proven end for each tool. It releases managed scratch, reconstructs the
isolated diff from the private baseline and preserves changes for review.
It never applies edits, signals processes or abandons a run. Check
`ukai review ID --json` for the separate `recovery` field. A recovered
process tree can have an unknown exit status. The supervisor receipt stays
as written. For incomplete attempts, start with `ukai gc --dry-run`.

The [optional per-login recovery job](https://github.com/monocursive/ukai/blob/dev/crates/ukai-jail/dist/macos/watchdog.py)
runs the same reconciliation every 30 seconds. The menu flags incomplete
cleanup. Neither can prove all descendants are gone if both custodians died
without leaving sufficient evidence.

## macOS VM preview

**This preview doesn't run coding agents.**
[Ukai VM preview 0.1.0-preview.1](https://github.com/monocursive/ukai/releases/tag/ouro-vm-v0.1.0-preview.1)
runs offline Linux ARM64 commands in a disposable VM on Apple Silicon with
macOS 27 or later. It's signed and notarized, and it was published before the
rename, so its command is `ouro-vm`. The same installer detects a Mac:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://ukai.sh/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
ouro-vm doctor

vm_demo="$(mktemp -d "$HOME/ukai-vm-demo.XXXXXX")"
mkdir "$vm_demo/input"
printf 'hello\n' > "$vm_demo/input/input.txt"
ouro-vm run --workspace "$vm_demo/input" --out "$vm_demo/result" \
  --profile build --wall 30 -- \
  /bin/sh -c 'cat input.txt; printf "created in Linux\n" > output.txt'
cat "$vm_demo/result/workspace/output.txt"
```

Each attempt copies the inputs into a fresh VM, boots it (about 22 seconds),
and returns the files and a Linux receipt under `<out>/workspace/` and
`<out>/evidence/`. Use a new output directory for each attempt. Allow 8 GiB of
free APFS storage, and two virtual CPUs and 2 GiB of RAM per running attempt.
Intel Macs aren't supported.

The preview has no network, credentials, host directory sharing,
interactive input or agent integration. It runs Linux ARM64 programs, not
macOS binaries, Xcode or Apple SDKs. Inputs and outputs are limited to 5,000
regular files, 512 KiB per file and 32 MiB in total. Symlinks, devices and
FIFOs are refused. `.git`, `target`, `node_modules`, `.venv`, `__pycache__` and
`.DS_Store` are excluded. Commands get 512 MiB of memory, no swap, 64 processes
and a wall limit of 1 to 300 seconds. The
[package qualification](https://github.com/monocursive/ukai/blob/dev/docs/benchmarks/jail/macos-vm-preview-package-2026-10-11.md)
passed all 14 measured teardown cases.

Install options: `bash -s -- --vm-prefix /absolute/path` changes the install
root. A version that's already installed isn't replaced. For an offline
install, use `bash install.sh --from-dir DIR` with the DMG from the release. To
uninstall, remove `~/.local/bin/ouro-vm` and
`~/.local/share/ouro-vm/0.1.0-preview.1`.

<span id="the-warm-microvm-backend-phase-3-on-dev-not-yet-published"></span>
<span id="macos-the-native-tier-and---vm-work-in-progress"></span>

**Optional Linux guest in source builds.** No macOS `ukai-jail` client ships
in the public VM preview. With a client built from source and a separately
prepared warm Linux ARM64 image, use `ukai doctor --vm`, `ukai explain --vm`
or `ukai run --vm` (also available as `ukai-jail run --vm`). Installing an
image leaves native execution as the default.
The [roadmap](roadmap.md#macos-warm-linux-microvm) describes the guest and its
remaining release checks.
