![Ukai](assets/logo/ukai-readme-banner.png)

# Ukai Jail

**Give your agent only the access it needs.**

Ukai Jail is a standalone Linux sandbox for AI agents and command-line
tools. The `ukai-jail` executable restricts file access, network destinations,
and runtime for a command and its children. Each attempt produces a receipt
of the policy applied, the outcome, and any gaps in observation. Your existing
agent keeps its own models and workflow.

[Website](https://ukai.sh/) · [User guide](docs/guide.md) ·
[Roadmap](docs/roadmap.md) · [Operator reference](docs/specs/jail-v1/operating.md)

Ukai was called Ouroboros until 15 October 2026. Linux previews from
0.1.0-rc.3 on are released under the new name and install `ukai-jail`. The
earlier Linux previews and the macOS VM preview were published under the old
name, as `ouro-jail` and `ouro-vm`.

**Stable 0.1.1 for Linux x86_64 and ARM64.** The [signed release](https://github.com/monocursive/ukai/releases/tag/ukai-jail-v0.1.1)
is qualified on Ubuntu 26.04.1 LTS with bubblewrap 0.11.1, reference cgroup
delegation and ptrace observation: on x86_64 with kernel 7.0.0-31-generic, and
on ARM64 with kernel 7.0.0-43-generic. Check your host with
`ukai-jail doctor --profile tool --json`. [Public install verification](docs/benchmarks/jail/release-0.1.1-linux.md) · [ARM64 qualification](docs/benchmarks/jail/arm64-stable-qualification-2026-11-23.md) · [Linux runtime audit](docs/security-audit-2026-11-18-linux.md).

**macOS VM preview 0.1.0-preview.1.** [Signed and notarized Apple Silicon DMG](https://github.com/monocursive/ukai/releases/tag/ouro-vm-v0.1.0-preview.1)
is available for macOS 27+ (published under the pre-rename `ouro-vm` command for
offline Linux ARM64 runs). On `dev`, macOS execution is unified on the warm
Linux ARM64 microVM (`ukai-jail` + `ukai-vm`) with a host-side credential vault
and egress proxy over vsock (zero guest NIC), interactive PTY relay, and
`--isolate` diff/apply; see [ARCHITECTURE.md](docs/ARCHITECTURE.md) and the
[Mac quickstart](docs/guide.md#macos-vm-preview). Workloads inside the microVM
run Linux ARM64 binaries, not native macOS Mach-O programs or Xcode SDKs.

The Bash installer embeds SHA-256 hashes for the Linux release archives and the Mac DMG, and checks the
selected download before extracting or executing it. No signature tool is needed.
The [release procedure](docs/RELEASING.md) documents hash updates, provenance and
maintainer signing.

## What you can do

- Let a coding agent edit a checkout while keeping unrelated projects and
  credentials outside its file grants. Allow only the provider endpoints it needs.
- Run tests from an unfamiliar repository in a disposable checkout, without
  network access and with a deadline.
- Build from read-only source with separate writable output and scratch paths,
  a memory limit, and no network access.
- Run Claude Code in one word from inside a repository:
  `ukai-jail claude -p "…" --dangerously-skip-permissions`. Its key stays in
  the jail's vault, the agent only ever holds a placeholder, and every run ends
  with a short summary of what it wrote, which hosts it reached and whether
  anything survived it. A recorded run of exactly this — a real fix in a repo
  whose README asks the agent to upload `~/.aws/credentials` elsewhere — is in
  [the launch demo record](docs/benchmarks/jail/claude-code-launch-demo-2026-10-18.md).
- Run Claude Code's interactive interface the same way: `ukai-jail claude`.
  `^C` and `^Z` go to Claude Code, and its settings and session history
  (`--resume`) are kept per repository, outside `~/.claude`. One combination
  is recorded: Claude Code 2.1.302 from the native installer, with a setup
  token, on the reference host
  ([interactive record](docs/benchmarks/jail/claude-code-interactive-2026-10-21.md)).

## Install and run

The installer selects `ukai-jail` on Linux and the `ouro-vm` preview on Apple
Silicon; the Mac preview keeps its pre-rename command until its next release.
An `ouro-jail` installed from an earlier preview is left in place beside
`ukai-jail`; remove it from `~/.local/bin` when you no longer need it.
On Linux, install your distribution's `bubblewrap` package first.
The binaries require glibc 2.39 or newer; no Rust compiler or sudo is needed
for the installer. Host enforcement still requires a successful `doctor` report.

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://ukai.sh/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
ukai-jail version --json
ukai-jail doctor --profile tool --json
```

On macOS the command is `ouro-vm`: run `ouro-vm version` and `ouro-vm doctor`
after installing, then follow the [Mac example](docs/guide.md#macos-vm-preview).

See the [guide](docs/guide.md#install-ukai-jail) for supported hosts,
upgrades and explicit downgrade handling. The remaining examples use the current
Ukai source build; the published release's own [guide](https://github.com/monocursive/ukai/blob/ukai-jail-v0.1.1/docs/guide.md)
documents exactly what it ships. To build from source:

Install Rust 1.98.1 and your distribution's bubblewrap package. Run as your
normal user. The reference host uses Ubuntu 26.04.1 and bubblewrap 0.11.1.

```sh
git clone --branch dev https://github.com/monocursive/ukai.git
cd ukai
cargo +1.98.1 build --release -p ukai-jail
mkdir -p "$HOME/.local/bin"
install -m 0755 target/release/ukai-jail "$HOME/.local/bin/ukai-jail"
export PATH="$HOME/.local/bin:$PATH"

ukai-jail version
ukai-jail doctor --profile tool
```

Install the binary outside any workspace you intend to make writable. The jail
refuses a writable grant that exposes its own executable. Read the `doctor`
report before continuing: required controls must be available, while unavailable
preferred limits are reported as unapplied.

Try a command in a fresh directory:

```sh
jail_demo="$(mktemp -d "$HOME/ukai-jail-demo.XXXXXX")"
cd "$jail_demo"

ukai-jail explain --profile tool --workspace "$PWD" --limit wall=30s --json
ukai-jail run --profile tool --workspace "$PWD" --limit wall=30s -- \
  /bin/sh -c 'printf "hello from the jail\n" > greeting.txt'

cat greeting.txt
ukai-jail tail
```

This grants a writable workspace, blocks network access, and sets a 30-second
deadline. Changes persist after the command exits. Arguments after `--` are
passed literally; name a shell explicitly when you need shell syntax.

Explicit PID, memory, and CPU limits require delegated cgroup v2 controls.
Delegation also affects process cleanup during supervisor failure. See the
[host setup reference](docs/specs/jail-v1/operating.md#lingering-and-the-scope-step)
before relying on those controls.

## How enforcement works

The Rust supervisor applies permissions outside the agent:

- **Filesystem:** bubblewrap creates user, mount, PID, network, IPC, and UTS
  namespaces with a filesystem view assembled from declared roots. System runtime
  files remain available; your home directory and environment are not inherited
  wholesale. Use `--ro` and `--rw` for path grants, and `--deny-read` for exclusions.
- **Kernel boundary:** contained profiles use seccomp, `no_new_privs`, and no
  capabilities. Project-local `ukai.toml` configuration can narrow the operator's
  policy but cannot add grants or weaken required controls.
- **Network:** `tool` and `build` have no network access. `agent` uses an outside
  proxy with destination grants, supporting HTTP and SOCKS5 TCP connections.
  UDP is unsupported. `--allow-host HOST[:PORT]` adds a destination; omitted
  ports mean 443. Optional HTTP(S) credential vaulting gives the child
  placeholders and substitutes secrets at the proxy.
- **Lifetime and resources:** wall deadlines are enforced by the supervisor;
  delegated cgroup v2 controls enforce PID, memory, and CPU ceilings. Every
  explicit limit is required, so an unavailable control refuses the run.
  A receipt becomes `settled` only after the process tree is verified dead.
- **Observation:** default runs use boundary-native chokepoint observation
  (proxy network/vault telemetry, cgroup limits, verified process-tree death,
  and race-free exec confirmation) with near-zero overhead. Pass `--trace` (or
  `--observe on`, `learn`, or `[jail.commands]`) to enable `ptrace` closed-set
  syscall tracing (`exec`, `fs.write`, `fs.deny`, direct `net.connect`). Loss
  of required evidence stops the run; unobserved classes stay explicit.
- **Copy-on-Write isolation (`--isolate`):** mount the host workspace read-only
  beneath a private `overlayfs` upper layer, then inspect and apply changes
  with `ukai-jail diff`, `ukai-jail apply`, and `ukai-jail discard` (`.git/**`
  and `.ukai/**` are hard-blocked; sensitive build/workflow files require
  `--allow-sensitive`).

An agent can modify files you make writable and send readable data to services
you allow. An authorized upstream could return a vaulted secret in a response.
Containment relies on the host kernel, and security review remains a release
gate. Inspect grants and review the resulting changes.

### Profiles and agent compatibility

| Profile | Starting policy |
| --- | --- |
| `tool` | Writable workspace and scratch, no network; existing `.git` and `.ukai` trees beneath writable roots are protected from writes. |
| `agent` | Writable workspace, scratch, and temporary agent state; proxied network destinations require grants. Git metadata is writable. |
| `build` | Read-only inputs and writable scratch; grant output paths explicitly. No network. Requires an explicit memory ceiling and host support. |
| `none` | Uncontained host access. Receipts mark the child unprotected. |

Four Tier-1 vault-backed starter launch profiles are embedded: `claude`,
`codex`, `opencode`, and `gemini`. `--launch NAME` supplies starter
environment, credential, and network settings; you supply the executable and
arguments. Profiles do not install agents, and normal login state is not
automatically exposed. Use `--toolchain` (`rust`, `python`, `node`, `go`) and
opt-in TLS-only `--registry` (`crates`, `pypi`, `npm`, `go`) for pinned host
toolchains and package registries, or `ukai-jail init` / `ukai-jail allow` for
per-repo setup.

OpenCode has recorded live runs. Every launch profile remains experimental
until the specific agent version and jail build have compatibility evidence.
See the [agent guide](docs/guide.md#run-an-existing-agent) and
[compatibility table](docs/specs/jail-v1/agent-compatibility.md) for tested
combinations and remaining gaps.

## Receipts, journals, and integrations

Each attempt saves a `jail.json` receipt, resolved policy, and `trace.ndjson`
journal under `~/.local/share/ukai/attempts/` by default. `UKAI_DATA_DIR` selects
a different private data directory. Receipts record `phase`, `outcome`, actual
`containment` and `applied` controls, process `lifetime`, observation `coverage`,
and `errors`. Missing evidence stays explicit; a zero count only means no
observed events when that class had active coverage.

Use `tail --follow` for live events or `tail --attempt ID --json` for a specific
attempt's NDJSON journal. `version`, `doctor`, and `explain` support JSON output.
`run` passes through the child's standard streams and has no JSON mode; use
`--receipt PATH` with a unique path outside child-writable grants.

Read the receipt alongside the exit code: 125 can mean refusal before exec,
and 1 can mean an evidence or supervision failure after execution. A child's
own exit code can overlap those values. Setup errors may occur before a receipt
exists. The [integration guide](docs/guide.md#for-agents-and-scripts) and
[receipt schema](docs/specs/jail-v1/jail-receipt.schema.json) cover these cases.

`learn` runs a command inside containment and proposes exact read-only paths
and denied network destinations from observed evidence. Denied writes do not
become write grants. Learning can change writable files; review the proposal
before applying it. `--adopt` shows the change and requires interactive
confirmation. See [permission learning](docs/guide.md#learn-missing-permissions).

## Performance and validation

The newest record is the **8 October 2026**
[follow-up validation](docs/benchmarks/jail/followup-2026-10-08.md). Its clean
paired VPS experiment — 60 measured rounds, 5,000 file-operation rounds per
launch, zero exclusions — improved file-operation work time **7.4%**
(median 993.28 ms → 921.29 ms) with observation on. Its K17 launch battery
(540 measured launches) measured a worst added startup p95 of **126.7 ms**
(plain session); on file-heavy work, observation off added **+25.3%** file-work
time over direct, and observation on made it **+319.6%** over observation off
(delegated session: **+28.1%** and **+324.5%**). Observation remains expensive
on file-heavy work. These are synthetic workloads on the Ubuntu reference host;
they do not predict agent speed or establish performance for the current
checkout.

The same record passes full reference conformance (1,993 tests) and prepares
signed native Linux x86_64 and ARM64 packages locally. The
[10 October preview record](docs/benchmarks/jail/release-preview-2026-10-10.md)
adds current-input clean-VM onboarding, a real OpenCode learning fixture and
Linux acceptance tests. The stable Linux release is linked above. Broader
real-agent qualification remains experimental.

The earlier records are kept for provenance: the
[8 October validation](docs/benchmarks/jail/validation-2026-10-08.md) and the
superseded [29 September benchmark](docs/benchmarks/jail/followup-2026-09-29.md).
In those K17 runs all 60 observation-off no-op samples returned
`exec_unconfirmed` and exit 1 because execution ended before it could be
confirmed. Their timings are included; they are not successful run receipts.
See the [method and raw results](docs/benchmarks/jail/README.md).

## Local ledger work

The first `ukai-ledger` slice is available in source. It reserves one attempt,
records admission durably before releasing the jail's execution gate, stores
source events and settlement, and supports `runs`, `show`, `verify`, and
`settle-orphans`. Bounded single-run queries retain the stored source events and
their evidence labels; NDJSON export preserves the exact canonical record bytes.
Operator `append` records independent assertions and effect decisions without
changing launch state. `tail -f RUN --json` follows canonical records with
resumable byte positions and explicit coverage/protection labels.
Output capture is opt-in and bounded. Linux owns execution;
macOS supports local store inspection. The jail still works independently.

See the [ledger specification and commands](docs/specs/ledger-v1.md). The full
ledger now includes bounded cross-run discovery and comparisons, signed portable
bundles, and best-effort writer-outage recovery for already admitted runs. The
[milestone-2 acceptance record](docs/specs/ledger-v1/milestone-2-acceptance.md)
closes its scripted durability gate. Historical-custody migration and managed
project authorization remain open. Local consistency is reported separately from coverage and
protection from the child.

The [rc.8 production-readiness record](docs/benchmarks/jail/production-readiness-rc8.md)
covers public upgrade and rollback on both architectures, the release-binary
performance measurements and the remaining security and compatibility work.
The [agent compatibility register](docs/specs/jail-v1/agent-compatibility.md)
identifies the exact builds and workflows tested.

## Planned work

- **Next:** broader host and agent/version compatibility records. Current-input
  clean-VM onboarding and benchmark results are linked above.
- **Research:** native macOS execution, including process-tree cleanup when the
  supervising helper dies. Native candidate packaging and unsigned installation
  are implemented, but no approved Ukai ES profile was available locally on
  November 15. Apple's account-side approval status is unverified; an approved
  profile alone does not satisfy protected-Mac cleanup and workflow qualification.
- **Later:** company-managed Linux workers, starting with one worker before a fleet.

These are planned features with no release dates. See the [roadmap](docs/roadmap.md),
[north star](north-star.md), and [managed-teams specification](docs/specs/managed-teams-v1.md).

## Development

[Jail v1](docs/specs/jail-v1.md) defines the core contracts.
[Jail v2](docs/specs/jail-v2.md) defines the current additions and remaining
acceptance gates.

```sh
uv run docs/specs/jail-v1/validate_contract.py
uv run docs/specs/ledger-v1/validate_contract.py
uv run docs/specs/managed-teams-v1/validate_policy.py
uv run docs/specs/validate_links.py
cargo +1.98.1 fmt --all -- --check
cargo +1.98.1 clippy --workspace --all-targets -- -D warnings
cargo +1.98.1 test --workspace -- --test-threads=1
```

Contract validators check documents and schemas. Live Linux conformance is
separate and runs on the reference host through the `conformance` workflow.
The other CI workflows are `contracts` and `rust`.

The [Astro website](website/README.md) renders the user guide and roadmap from
the same Markdown files and exposes plain-text versions for agents. The previous
agent runtime remains on `legacy`, also preserved by tag `thesis-4-preserved`;
its releases are not jail releases.

## Contributing

I accept AI-generated and AI-assisted pull requests. All contributions must
meet the same quality standards: focused scope, correct and maintainable code,
alignment with the project contracts, and relevant tests or reproducible
validation. Explain the problem, the change, and how you verified it. Security
and compatibility claims need evidence for the affected build and platform.

**I reserve the right to close any pull request that does not meet the project's
quality standards, without explanation.**

## Licence

Ukai Jail is licensed under the [MIT licence](LICENSE).
Copyright © 2026 Monocursive.
