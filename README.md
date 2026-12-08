![Ukai](assets/logo/ukai-readme-banner.png)

# Ukai

**Zero-secret-exposure sandbox for coding agents and command-line tools.**

Ukai runs coding agents (`claude`, `codex`, `opencode`, `gemini`) and arbitrary
commands under explicit filesystem, network-proxy, and resource boundaries —
locally (`ukai claude`) and in CI (`monocursive/ukai/action`). Real API keys
stay in a host-side credential vault and are injected only in flight to
authorized endpoints; the sandboxed process only ever sees a placeholder. Every
attempt ends with a fast, honest receipt of what was enforced and what remains
unobserved.

[Website](https://ukai.sh/) · [Architecture](docs/ARCHITECTURE.md) ·
[User guide](docs/guide.md) · [Roadmap](docs/roadmap.md) ·
[Operator reference](docs/specs/jail-v1/operating.md)

## Two doors

### 1. Local (`ukai`)

Store a provider token once in the vault, then wrap your existing agent or run
an untrusted command in one line (`ukai-jail` remains installed as a 100%
compatible alias):

```sh
# Store an API key once (stdin only, never echoed, never enters the sandbox)
ukai auth set anthropic

# Run an agent in the current repository with vaulted credentials & chokepoint telemetry
ukai claude

# Autonomous run: keep the host checkout untouched in a CoW overlay, then review
ukai run --launch claude --from-path --isolate -- -p "fix the failing test"
ukai diff --stat
ukai apply          # or: ukai discard

# Run tests or build scripts completely offline with a pinned toolchain
ukai run --profile tool --toolchain rust --limit wall=60s -- cargo test
```

### 2. CI (`monocursive/ukai/action`)

Run coding agents or untrusted scripts on GitHub-hosted Ubuntu runners with
vaulted secrets, Copy-on-Write isolation (`isolate: true`), and a reviewed
`overlay.patch` + receipt artifact (see [`action/README.md`](action/README.md)):

```yaml
- uses: actions/checkout@v4
  with:
    persist-credentials: false
- uses: monocursive/ukai/action@<commit>   # ukai-jail-action-v0.1.1
  with:
    launch: claude
    isolate: true
    toolchains: rust
    args: |
      -p
      fix the failing test
      --dangerously-skip-permissions
    credentials: anthropic=ANTHROPIC_API_KEY
  env:
    ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

## Release status and platform support

- **Linux x86_64 and ARM64 (native):** [Stable 0.1.1](https://github.com/monocursive/ukai/releases/tag/ukai-jail-v0.1.1)
  is qualified on Ubuntu 26.04.1 LTS with bubblewrap 0.11.1, reference cgroup
  delegation, and ptrace observation (`x86_64` kernel 7.0.0-31-generic and
  `ARM64` kernel 7.0.0-43-generic). Check any Linux host — and print targeted
  Ubuntu 24.04 AppArmor / bubblewrap remediation — with `ukai doctor --fix`.
  [Public install verification](docs/benchmarks/jail/release-0.1.1-linux.md) ·
  [ARM64 qualification](docs/benchmarks/jail/arm64-stable-qualification-2026-11-23.md) ·
  [Linux runtime audit](docs/security-audit-2026-11-18-linux.md).
- **Apple Silicon macOS (warm Linux ARM64 microVM):** The published preview
  [0.1.0-preview.1](https://github.com/monocursive/ukai/releases/tag/ouro-vm-v0.1.0-preview.1)
  runs offline Linux ARM64 commands on macOS 27+. On source builds, macOS
  execution is unified on the warm Linux ARM64 microVM (`ukai` + `ukai-vm`):
  selected automatically whenever a prepared VM image is installed, with the
  credential vault and egress proxy running directly on the macOS host over
  vsock port `1025` (zero guest NIC), interactive PTY relay, full policy carry,
  `--isolate` diff/apply, and `ukai vm status|stop|reset`. Workloads inside the
  microVM execute **Linux ARM64** binaries, not macOS Mach-O binaries or Xcode
  SDKs. Native macOS Endpoint Security custody (J16/J17) is retired. See
  [ARCHITECTURE.md](docs/ARCHITECTURE.md) and the
  [Mac quickstart](docs/guide.md#macos-vm-preview).

Ukai was called Ouroboros until 15 October 2026. Earlier releases used
`ouro-jail` / `ouro-vm`; current releases install `ukai` alongside the
`ukai-jail` compatibility name.

## Install

### Prebuilt installer (Linux x86_64/ARM64 & Apple Silicon macOS)

The Bash installer embeds pinned SHA-256 checksums and requires no Rust
compiler or sudo:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://ukai.sh/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
ukai version --json
ukai doctor --profile tool
```

On Linux, install `bubblewrap` (>= 0.11.1) first or run `ukai doctor --fix` for
copy-pasteable Ubuntu 24.04/26.04 setup commands.

### Build from source

Requires Rust 1.98.1 (`rust-toolchain.toml`) and (on Linux) `bubblewrap`:

```sh
git clone --branch dev https://github.com/monocursive/ukai.git
cd ukai
cargo +1.98.1 build --release --locked -p ukai
mkdir -p "$HOME/.local/bin"
install -m 0755 target/release/ukai "$HOME/.local/bin/ukai"
ln -sf ukai "$HOME/.local/bin/ukai-jail"
export PATH="$HOME/.local/bin:$PATH"

ukai version
ukai doctor --profile tool --fix
```

Install the binary outside any workspace you intend to make writable: Ukai
refuses a writable grant that exposes its own executable.

### Local packaging templates (Homebrew & Debian `.deb`)

Ready-to-publish distribution templates live in
[`crates/ukai-jail/dist/`](crates/ukai-jail/dist/README.md):

- **Homebrew formula template:**
  [`crates/ukai-jail/dist/homebrew/ukai.rb`](crates/ukai-jail/dist/homebrew/ukai.rb)
  (installs `ukai` + `ukai-jail` symlink).
- **Debian / Ubuntu `.deb` builder:**
  [`crates/ukai-jail/dist/deb/build_deb.sh`](crates/ukai-jail/dist/deb/build_deb.sh)
  (packages `/usr/bin/ukai`, `/usr/bin/ukai-jail -> ukai`, optional bundled
  `/usr/libexec/ukai/bwrap`, and the scoped `/etc/apparmor.d/ukai-bwrap` profile
  for Ubuntu 24.04/26.04 LTS).

## CLI overview

| Command | Purpose |
| --- | --- |
| `ukai claude [ARGS...]` | Launch a bundled vault-backed agent (`claude`, `codex`, `opencode`, `gemini`) from `PATH` in the current repo |
| `ukai run [FLAGS] -- CMD` | Run any command under an explicit policy (`--profile`, `--isolate`, `--toolchain`, `--registry`, `--allow-host`, `--limit`, `--trace`) |
| `ukai auth ls\|set\|rm` | Manage vaulted credentials (`credential` alias; reads stdin only, never prints secrets) |
| `ukai diff` / `apply` / `discard` | Review, merge (with sensitive-path guards), or drop `--isolate` overlay changes |
| `ukai init` | Detect project toolchains and draft a commented `ukai.toml` |
| `ukai allow host\|path\|project` | Save repo/global grants or SHA-256-pinned `ukai.toml` `[requests]` approvals |
| `ukai log [--follow\|--summary]` | Replay or follow an attempt journal (`tail` alias) |
| `ukai explain [--json]` | Render the exact resolved policy and provenance without probing or running |
| `ukai doctor [--fix\|--json]` | Probe host enforcement readiness and print copy-pasteable setup fixes |
| `ukai learn [--adopt] -- CMD` | Run contained with tracing and propose exact read-only paths and hosts |
| `ukai state ls\|show\|rm` | Inspect or remove per-repo persistent agent state |
| `ukai gc [--dry-run]` | Reconcile stopped attempts and reclaim leftover state |
| `ukai vm status\|stop\|reset` | Inspect, stop, or reset the macOS Apple Silicon warm Linux microVM |

## How enforcement works

The Rust supervisor enforces permissions outside the child process:

- **Filesystem:** On Linux, bubblewrap creates user, mount, PID, network, IPC,
  and UTS namespaces from declared roots. Your home directory and environment
  are not inherited wholesale. Use `--ro`, `--rw`, and `--deny-read` for
  explicit overrides. In-place runs protect root `.git` / `.git/hooks` +
  `.git/config` and `.ukai` in O(1) time (`protected_coverage = "root_only"`
  default).
- **Copy-on-Write isolation (`--isolate`):** Mounts the host workspace read-only
  beneath a private `overlayfs` upper layer (on both Linux and the macOS warm
  microVM), then exposes changes through `ukai diff`, `ukai apply`, and
  `ukai discard`. Protected `.git/**` and `.ukai/**` paths are never
  auto-applied; sensitive build/workflow files require `--allow-sensitive`.
- **Kernel boundary:** Contained profiles apply seccomp, `no_new_privs`, and
  drop capabilities. Project-local `ukai.toml` files can narrow policy or
  declare `[requests]`, which are ignored unless the operator approves their
  exact SHA-256 digest via `ukai allow project`.
- **Network & credential vault:** `tool` and `build` have no network. `agent`
  routes TCP HTTP/CONNECT/SOCKS5 traffic through a host-side proxy with
  explicit host allowlists (`--allow-host HOST[:PORT]`, default `:443`).
  Vaulted secrets stay outside the sandbox and are substituted in flight (on
  Linux, bound to the pinned executable via `seccomp_unotify` + `SO_PEERCRED` +
  `sock_diag`; on macOS, bridged from the zero-NIC microVM over vsock port
  `1025`).
- **Lifetime and resources:** Wall deadlines are enforced by the supervisor;
  delegated cgroup v2 controls enforce PID, memory, swap, storage, inode, and
  CPU ceilings. A receipt becomes `settled` only after the process tree is
  verified dead.
- **Observation:** Default runs use boundary-native chokepoint observation
  (proxy network/vault telemetry, cgroup limits, verified process-tree death,
  and race-free exec confirmation) with near-zero overhead. Pass `--trace` (or
  `--observe on`, `learn`, or `[jail.commands]`) for `ptrace` closed-set
  syscall tracing (`exec`, `fs.write`, `fs.deny`, direct `net.connect`). Loss
  of required evidence stops the run; unobserved classes stay explicit.

An agent can still modify files you make writable and send readable data to
hosts you allow, and an authorized upstream could echo a vaulted secret in a
response. Inspect grants and review diffs before applying them.

### Profiles and bundled agents

| Profile | Starting policy |
| --- | --- |
| `tool` | Writable workspace and scratch, no network; `.git` and `.ukai` protected from writes. |
| `agent` | Writable workspace, scratch, and temporary agent state; proxied network destinations require explicit grants. |
| `build` | Read-only inputs and writable scratch; grant output paths explicitly. No network. Requires an explicit memory ceiling. |
| `none` *(deprecated)* | Uncontained host access. Deprecated and scheduled for removal in `0.2.0`; run commands directly when no sandbox is needed. |

Four Tier-1 vault-backed starter launch profiles are embedded: `claude`,
`codex`, `opencode`, and `gemini`. Use `--toolchain` (`rust`, `python`, `node`,
`go`) for read-only pinned host toolchains with scratch caches, and opt-in
TLS-only `--registry` (`crates`, `pypi`, `npm`, `go`) for package registries.
See the [agent guide](docs/guide.md#run-an-existing-agent) and
[compatibility register](docs/specs/jail-v1/agent-compatibility.md) for tested
agent/version combinations.

## Receipts, journals, and scripts

Each attempt saves a canonical `jail.json` receipt, resolved policy, and
`trace.ndjson` journal under `~/.local/share/ukai/attempts/` (`UKAI_DATA_DIR`
overrides). Read the receipt alongside the exit code: `125` can mean refusal
before exec, `1` can mean an evidence or supervision failure after execution,
and a child's own exit code can overlap either value. See the
[integration guide](docs/guide.md#for-agents-and-scripts) and
[receipt schema](docs/specs/jail-v1/jail-receipt.schema.json).

## Repository layout and archived components

- `crates/ukai` + `crates/ukai-jail` + `crates/ukai-records`: primary `ukai`
  binary (and `ukai-jail` compatibility alias) plus macOS `ukai-vm` host daemon.
- `action/`: GitHub Action (`monocursive/ukai/action`).
- `crates/ukai-ledger`: **frozen at Milestone 2**
  ([`FROZEN.md`](crates/ukai-ledger/FROZEN.md)). Excluded from default Cargo
  builds (`default-members`) and release packages; kept in workspace contract
  tests (`cargo test --workspace`) and documented in
  [`docs/specs/ledger-v1.md`](docs/specs/ledger-v1.md).
- `fleet/` (Elixir coordinator): **archived** at git tag `archive/fleet-v1`;
  its historical specification and two-node evidence remain under
  [`docs/specs/fleet-v1/README.md`](docs/specs/fleet-v1/README.md).

## Development

[Jail v1](docs/specs/jail-v1.md) defines the frozen contracts;
[ARCHITECTURE.md](docs/ARCHITECTURE.md) documents the end-form architecture.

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

The [Astro website](website/README.md) renders the user guide and roadmap from
the same Markdown files and exposes plain-text versions for agents. The previous
agent runtime remains on `legacy` (tag `thesis-4-preserved`).

## Contributing

I accept AI-generated and AI-assisted pull requests. All contributions must
meet the same quality standards: focused scope, correct and maintainable code,
alignment with the project contracts, and relevant tests or reproducible
validation. Explain the problem, the change, and how you verified it. Security
and compatibility claims need evidence for the affected build and platform.

**I reserve the right to close any pull request that does not meet the project's
quality standards, without explanation.**

## Licence

Ukai is licensed under the [MIT licence](LICENSE).
Copyright © 2026 Monocursive.
