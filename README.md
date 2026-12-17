![Ukai](assets/logo/ukai-readme-banner.png)

# Ukai

**Let your coding agent run on its own without handing it your machine.**

Ukai runs Claude Code, OpenCode or any other command in a Linux
sandbox that the agent can't see or change. The agent gets your repository.
Your home directory, SSH keys and other projects don't exist inside the
sandbox. Your API key stays on the host, and Ukai adds it to the agent's
requests on the way out. The agent can reach only its provider and the hosts you
allow. Every run ends with a receipt: what was enforced, how the run ended, and
what Ukai couldn't observe.

[Website](https://ukai.sh) · [Guide](docs/guide.md) ·
[GitHub Action](action/README.md) · [Roadmap](docs/roadmap.md)

**On a Mac?** The [notarized preview](docs/guide.md#native-macos-preview)
runs Claude Code and OpenCode directly on Apple Silicon without a VM.
The shortcuts start in a private copy and allow offline commands without
further confirmation. Inspect edits with `ukai review`. The candidate is
[still in local testing](docs/benchmarks/jail/native-candidate-2026-12-16.md).
[Codex is deferred](docs/guide.md#codex-on-macos).

## Try it in a minute

You need Linux (Ubuntu 26.04 is the tested host). On Ubuntu 24.04, another
distribution or a Mac, check [where it runs](#where-it-runs) first.

```sh
sudo apt install bubblewrap
curl --proto '=https' --tlsv1.2 -fsSL https://ukai.sh/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
```

The installer checks a pinned SHA-256 and puts one binary, `ukai`, in
`~/.local/bin`. It doesn't need sudo or a compiler.

Next, see the boundary. No account or API key is needed. Run this from a
project directory, not from your home directory:

```sh
mkdir ukai-demo && cd ukai-demo
ukai run --profile tool -- sh -c "ls $HOME/.ssh; curl -sS https://example.com; echo ok > proof.txt"
```

```text
ukai-jail: terminal: attached (/dev/pts/1) · wall 8h · …
ls: cannot access '/home/you/.ssh': No such file or directory
curl: (6) Could not resolve host: example.com
ukai-jail: settled · exited 0 · 30ms exec→settled · survivors: none (verified)
…
```

The command can't see your SSH keys and has no network, but it can still write
to its workspace (`cat proof.txt` prints `ok`).

Now run your agent. Store the key once, then launch from inside a git
repository:

```sh
ukai auth set anthropic     # paste a Claude Console API key, press Enter, then Ctrl-D
cd ~/code/your-repo
ukai claude                 # Claude Code, sandboxed, in this repository
```

With a Claude subscription, run `claude setup-token` and store the token with
`ukai auth set claude-oauth` instead. To review an autonomous run before any
file on disk changes, run it in a copy-on-write overlay:

```sh
ukai run --launch claude --from-path --isolate -- \
  -p "fix the failing test" --dangerously-skip-permissions
ukai diff         # review what changed
ukai apply        # or: ukai discard
```

`--dangerously-skip-permissions` removes Claude Code's own prompts. Under
Ukai, the sandbox is the boundary. Never use that flag outside it.

### Working on a Mac

The [native development build](docs/guide.md#daily-development-on-macos)
can detect your stack with `ukai test --plan`. Run isolated tasks with
`ukai install`, `ukai build` and `ukai test`. Use `ukai dev` for a loopback
Node preview, then `ukai review` and `ukai apply --interactive` to choose
what lands in the checkout. The [local integrations](crates/ukai-jail/dist/macos/README.md#local-development-integrations)
include a Mac menu and a VS Code/Cursor extension.

## What Ukai enforces

| | |
| --- | --- |
| **Files** | The agent sees system programs, the workspace and a scratch directory. Your home directory isn't mounted. `--ro` and `--rw` grant more. |
| **Network** | `tool` and `build` have no network. Agent profiles reach the provider's API and any host you add with `--allow-host`, through a proxy on the host. |
| **Secrets** | API keys stay in Ukai's vault on the host. The agent holds a placeholder, and the proxy adds the real key only to requests to the provider, sent by the agent's own binary. |
| **Edits** | `--isolate` writes to an overlay. `ukai diff` shows the changes, and `ukai apply` copies them back. `.git` and `.ukai` are never applied. Workflow and build files need `--allow-sensitive`. |
| **Time and resources** | Deadlines and memory, process and CPU limits cover the whole process tree. A run settles only after every process is verified gone. |
| **Receipt** | Each run writes `jail.json` and prints a short summary of the limits applied, the hosts allowed and denied, how often each credential was used, and what wasn't observed. |

The Linux kernel enforces all of this: user, mount, PID and network
namespaces through bubblewrap, plus seccomp, cgroups v2 and a proxy on the
host. Nothing runs inside the agent's process, so the agent can't turn the
sandbox off. Ukai needs no container image and no daemon.

## Where it runs

| Platform | Status |
| --- | --- |
| Ubuntu 26.04 LTS, x86_64 and ARM64 | **Stable 0.2.0.** Qualified on the reference hosts. Install bubblewrap with apt. |
| Ubuntu 24.04 LTS | Needs a one-time sudo setup: build bubblewrap 0.11.1 and load one AppArmor profile for that binary. `ukai doctor --fix` prints the commands. Not qualified. |
| Other Linux (glibc 2.39+, bubblewrap 0.10+) | Not tested. Run `ukai doctor` to see whether your host can enforce each profile. |
| GitHub Actions (`ubuntu-24.04`, `ubuntu-24.04-arm`) | [`monocursive/ukai/action`](action/README.md) does the 24.04 setup on the runner. |
| macOS on Apple Silicon | The [signed local preview](docs/guide.md#native-macos-preview) runs Claude Code and OpenCode directly on macOS 27+. The shortcuts use the [strict proxy and offline shell](docs/guide.md#offline-shell-for-claude-code-and-opencode) by default. [Codex is unavailable](docs/guide.md#codex-on-macos). The public installer still delivers the [offline Linux VM preview](docs/guide.md#macos-vm-preview). |

## Agents

| Agent | Command | Credential (`ukai auth set …`) | Tested |
| --- | --- | --- | --- |
| Claude Code | `ukai claude` | `anthropic` (API key) or `claude-oauth` (`claude setup-token`) | Recorded: 2.1.302, interactive and headless, setup token, Ubuntu 26.04 x86_64. Mac preview 2.1.345 with Anthropic. |
| OpenCode | `ukai opencode` | `anthropic` or `openai` | Recorded: 1.18.32 with an Anthropic key through an operator profile. Mac preview 2.5.1 with Anthropic and OpenAI. |

The agent must already be installed and on your `PATH`. Each recorded
combination is listed in the
[compatibility records](docs/specs/jail-v1/agent-compatibility.md). Every other
version or host is experimental. The Linux 0.2.0 Codex profile has a
[separate compatibility issue](docs/guide.md#opencode-and-codex).

## In CI

The action runs an agent or a script in the sandbox on a GitHub-hosted runner.
It vaults the secret, puts the run's summary on the job page, and uploads the
receipt after scanning every file for that secret:

```yaml
permissions:
  contents: read
jobs:
  agent:
    runs-on: ubuntu-24.04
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
            fix the failing test
            --dangerously-skip-permissions
          credentials: anthropic=ANTHROPIC_API_KEY
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

See [`action/README.md`](action/README.md) for every input, including
`isolate: true`, which exports the agent's changes as a patch (not yet covered
by the action's self-test).

## What Ukai doesn't protect

- The agent can change any file you make writable. It can also send anything
  it can read to the hosts you allow, including the model provider.
- By default, Ukai enforces every boundary but doesn't trace each file write
  or process. Pass `--trace` to record them. It's slower on file-heavy work.
- Containment depends on the host kernel. A kernel exploit can escape.
- An allowed server could send a vaulted key back in a response.

The [guide](docs/guide.md#understand-the-boundary) covers these limits in
more detail, including what an `agent` run can still do to `.git`.

## Commands

| Command | What it does |
| --- | --- |
| `ukai claude` · `opencode` | Run that agent from your `PATH` in the current git repository |
| `ukai run [FLAGS] -- CMD` | Run any command under a profile (`tool`, `agent`, `build`) |
| `ukai auth set\|ls\|rm` | Manage vaulted credentials. It reads from stdin and never prints a secret. |
| `ukai diff` · `apply` · `discard` | Review, apply or drop the changes from an `--isolate` run |
| `ukai log [--summary]` | Show the latest run's journal or summary |
| `ukai explain` | Print the resolved policy without running anything |
| `ukai doctor [--fix]` | Check that this host can enforce a profile and print setup commands |
| `ukai learn -- CMD` | Run once with tracing and propose the read paths and hosts it needed |
| `ukai init` · `ukai allow` | Draft a project `ukai.toml` and approve its requests |

Useful `run` flags: `--isolate`, `--allow-host HOST`, `--ro PATH`, `--rw PATH`,
`--limit wall=10m`, `--limit mem=4GiB`, `--toolchain rust|python|node|go`,
`--registry crates|pypi|npm|go`, `--trace`.

## Evidence

- [Linux runtime security audit](docs/security-audit-2026-11-18-linux.md) and
  [earlier audits](docs/)
- [Agent compatibility records](docs/specs/jail-v1/agent-compatibility.md)
- [Install verification](docs/benchmarks/jail/release-0.1.1-linux.md) and
  [ARM64 qualification](docs/benchmarks/jail/arm64-stable-qualification-2026-11-23.md)
- [Ukai Arena](https://ukai.sh/arena/): measured agent runs with and without
  the sandbox, corrections included
- [Operator reference](docs/specs/jail-v1/operating.md): configuration,
  receipt fields and exit codes

## Build from source

```sh
git clone --branch dev https://github.com/monocursive/ukai.git
cd ukai
cargo +1.98.1 build --release --locked -p ukai
mkdir -p "$HOME/.local/bin"
install -m 0755 target/release/ukai "$HOME/.local/bin/ukai"
```

This needs Rust 1.98.1 (see `rust-toolchain.toml`). Install the binary outside
any directory you'll make writable, because Ukai refuses a writable grant that
exposes its own executable. [ARCHITECTURE.md](docs/ARCHITECTURE.md) and the
[jail specification](docs/specs/jail-v1.md) describe the design. Before you
send a change, run these checks:

```sh
uv run docs/specs/jail-v1/validate_contract.py
uv run docs/specs/ledger-v1/validate_contract.py
uv run docs/specs/managed-teams-v1/validate_policy.py
uv run docs/specs/validate_links.py
python3 crates/ukai-jail/dist/notices.py check
cargo +1.98.1 fmt --all -- --check
cargo +1.98.1 clippy --workspace --all-targets -- -D warnings
cargo +1.98.1 run -p xtask -- i02-scan
cargo +1.98.1 test --workspace -- --test-threads=1
```

Ukai was called Ouroboros until 15 October 2026. Releases before then
installed `ouro-jail`, and current releases also install `ukai-jail` as an
alias of `ukai`. The ledger (`crates/ukai-ledger`) is frozen, and the earlier
agent runtime is on the `legacy` branch.

## Contributing

AI-assisted pull requests are welcome and held to the same bar: a focused
scope, correct code, tests or a reproducible check, and an explanation of
the problem, the change and how you verified it. Security and compatibility
claims need evidence for the build and platform they're about.

**I reserve the right to close any pull request that does not meet the project's
quality standards, without explanation.**

Bug reports are most useful with the command, `ukai version`, your OS and
kernel, and the relevant receipt fields. Remove private paths and secrets
before you post them.

## Licence

[MIT](LICENSE). Copyright © 2026 Monocursive.
