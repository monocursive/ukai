# Where we're taking Ukai

The aim is to let developers give capable agents real autonomy while keeping
control of what those agents can reach. Ukai wraps the agents you already use.
It won't become an agent, a chat UI or a model service.

This page lists priorities, not a delivery schedule, and we haven't set release
dates. **Next** is work in progress. **Later** is a planned direction with
nothing shipped yet.

<span id="available-in-the-source-today"></span>

## Available now: 0.2.0

[Stable 0.2.0](https://github.com/monocursive/ukai/releases/tag/ukai-jail-v0.2.0)
for Linux x86_64 and ARM64, qualified on Ubuntu 26.04.1 LTS:

- `ukai claude` and `ukai opencode`, with API keys kept in a
  vault on the host and added to requests by a proxy on the host;
- `ukai run` with the `tool`, `agent` and `build` profiles, file and host
  grants, and limits on time, memory, processes, CPU and storage;
- `--isolate` copy-on-write runs, reviewed with `diff`, `apply` and
  `discard`;
- `--toolchain` and `--registry` presets, and project `ukai.toml` files with
  `init` and digest-pinned `allow project` approvals;
- a receipt and an end-of-run summary for every run, chokepoint evidence by
  default and ptrace tracing with `--trace`;
- the [GitHub Action](https://github.com/monocursive/ukai/blob/dev/action/README.md)
  (`ukai-jail-action-v0.2.0`) for hosted Ubuntu 24.04 runners.

The uncontained `--profile none` was removed in 0.2.0.

<span id="next-make-the-first-run-easier"></span>

## Next: easier installation on more hosts

- **More Linux hosts.** Ubuntu 26.04 is the only qualified host. Ubuntu 24.04
  works after the one-time setup that `ukai doctor --fix` prints, but it has no
  qualification record. Debian, Fedora and other distributions are untested.
- **Packages.** The repository has a Homebrew formula and a Debian package
  builder (with bubblewrap and the AppArmor profile) in
  [`crates/ukai-jail/dist/`](https://github.com/monocursive/ukai/tree/dev/crates/ukai-jail/dist),
  but neither is published yet. Static musl builds are packaged but not
  released.
- **Fewer surprises on first run.** `doctor` should say less when the host is
  ready, and more when it isn't.

## Next: evidence for the agents people use

Each compatibility record names the agent, its version, the Ukai build, the
host and the policy, what worked, and what's still unknown. A launch profile
stays experimental until its combination has a record.

| Combination | Status |
| --- | --- |
| Claude Code, setup token, Ubuntu 26.04 x86_64 | Recorded (interactive and headless, 2.1.302) |
| OpenCode, Anthropic key, Ubuntu 26.04 x86_64 | Recorded (1.18.32) through the `opencode-vault` operator profile. The bundled profile behind `ukai opencode` isn't recorded. |
| Claude Code with a Console API key | Not recorded |
| Codex on Linux | Unavailable in 0.2.0. The profile refuses npm installs and lacks the credential variable the native binary expects. |
| Antigravity CLI (`agy`) | Profile in progress, API-key mode only, not in 0.2.0 |
| Any agent on GitHub-hosted runners | Not recorded. The action's self-test runs on every push. |
| Any agent on Linux ARM64 | Not recorded |

Startup cost is small (the rc.8 benchmark measured a worst p95 of 94.2 ms with
tracing off), but `--trace` is expensive on file-heavy work. Real-agent latency
needs its own measurements. See the
[benchmark records](https://github.com/monocursive/ukai/blob/dev/docs/benchmarks/jail/README.md).

<span id="macos-unified-warm-linux-arm64-microvm"></span>

<span id="macos-warm-linux-microvm"></span>

## Native macOS and an optional Linux guest

The default for local development on Mac is native execution. A development
build signed for Endpoint Security has run an interactive shell, Git, Clang,
SwiftPM, Cargo tests and the Astro site build directly on Apple Silicon.
The [development workflows](https://github.com/monocursive/ukai/blob/dev/docs/guide.md#daily-development-on-macos)
add private checkouts, selective apply, dependency caches, Node previews,
local TCP services, vault budgets and separate test attempts. The optional
Mac menu and VS Code/Cursor extension use the same CLI. The vault tests used
synthetic credentials. See the [local test record](https://github.com/monocursive/ukai/blob/dev/docs/benchmarks/jail/native-macos-2026-12-16.md).
The [notarized preview](https://github.com/monocursive/ukai/blob/dev/docs/benchmarks/jail/native-candidate-2026-12-16.md)
uses private copies and a credential-free shell for Claude Code and OpenCode.
We tested Claude Code with Anthropic and OpenCode with Anthropic and OpenAI. [Codex is deferred](https://ukai.sh/guide/#codex-on-macos)
until it can load managed preferences under the same isolation rules.
The public installer still provides the [offline VM preview](https://ukai.sh/guide/#macos-vm-preview).

Before recommending the native preview for daily agent work, we need to
qualify cleanup, close the remaining gaps in protection of the two monitors,
and verify onboarding, resume, sleep and wake during full agent sessions. Loss of both
monitors can leave a workload running. [Apple's answer](https://github.com/monocursive/ukai/blob/dev/docs/benchmarks/jail/apple-lifetime-question.md)
explains the limit. A clean Mac still needs to install and verify the downloaded archive.

For Linux ARM64 tools, `--vm` explicitly selects the warm guest on `dev`.
Its vault and proxy run on the Mac and use vsock to reach the guest, which
has no network device. It supports a terminal and `--isolate` with `diff`
and `apply` on macOS. Manage it with `ukai vm status`, `ukai vm stop` and
`ukai vm reset`. A rebuilt guest still needs signing and qualification.

<span id="frozen-at-milestone-2-ukai-ledger"></span>
<span id="archived-elixir-fleet-coordinator"></span>

## Frozen and archived

- **`ukai-ledger`** is frozen at milestone 2
  ([FROZEN.md](../crates/ukai-ledger/FROZEN.md)). It's a durable local record
  of runs, with queries, retention, signed export bundles and detached batch
  runs. It isn't in release packages, but its contracts and tests stay in the
  workspace. See the [ledger specification](specs/ledger-v1.md).
- **The Elixir `fleet/` coordinator** is archived at git tag
  `archive/fleet-v1`. Its [specification](specs/fleet-v1/README.md) and
  two-node validation remain as a historical record.

<span id="later-submit-work-to-a-team-worker"></span>

## Later: hand work to a team worker

A managed worker would let a developer submit a task to a company-controlled
Linux machine under project policy, and get back artifacts and test results to
review. Developers on Macs could use it too. The first target is a single worker
with a submission client. Placement across several workers would follow. The
[managed-teams specification](https://github.com/monocursive/ukai/blob/dev/docs/specs/managed-teams-v1.md)
and the [pilot plan](benchmarks/managed/pilot-plan-2026-09-30.md) list the
decisions still open.

## Help us make the next run better

The most useful report is small and specific:

- the command you ran;
- `ukai version` and the agent's version;
- your OS and kernel;
- the profile;
- the error, with the relevant receipt fields.

Remove private paths, prompts and credentials before you post it. Compatibility
reports for agents or hosts that aren't recorded yet are especially welcome,
whether they worked or not. Open an issue on
[GitHub](https://github.com/monocursive/ukai/issues).

The [jail specification](https://github.com/monocursive/ukai/blob/dev/docs/specs/jail-v2.md)
and the [north star](https://github.com/monocursive/ukai/blob/dev/north-star.md)
have the full acceptance criteria and the longer-term plan.
