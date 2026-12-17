# Ukai Architecture (End-Form Plan)

The 2026-12-07 plan superseded the multi-tool split in [north-star.md](../north-star.md).
The 2026-12-16 update restores [native macOS](specs/jail-macos.md) as the
default for development builds and makes the Linux guest an explicit choice.
The [local tests](benchmarks/jail/native-macos-2026-12-16.md) cover a subset of
the intended behavior. Linux release guarantees do not extend to this preview.

## Core Thesis

Ukai is a zero-secret-exposure sandbox for coding agents—locally (`ukai claude`) and in CI (`monocursive/ukai/action`)—where **credentials never enter the sandbox**, **workspaces can run isolated and be reviewed as a diff**, and **every run ends with a fast, honest receipt**.

## Design Invariants

1. **Enforcement lives outside the agent.** Filesystem, network, resource limits, and process-tree death are enforced by the host kernel (Linux namespaces, seccomp, cgroups v2, and the host-side proxy), never inside the agent's prompt or process.
2. **Credentials stay in the vault.** Real API keys and OAuth tokens stay outside the sandbox; the proxy substitutes them in flight only for authorized origins and (on Linux) binary-pinned executables (`binaries = ["@program"]`) via the `unix-peer` `seccomp_unotify` mediator + `SO_PEERCRED` + `sock_diag`.
3. **Nothing widens silently.** Derived grants (resolved agent binary, pinned toolchains, opt-in registry groups) appear in `explain`, the policy snapshot, and the receipt with explicit provenance. Project `ukai.toml` files never widen operator permissions without explicit approval.
4. **Honest receipts over theater.** Unobserved classes stay explicitly labeled `unobserved` / `unsupported`; zeros never stand in for missing telemetry.
5. **No Ukai agent loop or vendor protocol.** Ukai wraps existing agents (`claude`, `codex`, `opencode`, `gemini`) and arbitrary CLIs as opaque processes.

## Five Pillars

1. **Single binary surface (`ukai`, with `ukai-jail` compatibility alias):** Consolidates everyday agent launches, offline `run`, `auth`/`credential`, `diff`/`apply`, `learn`, `explain`, `doctor`, `state`, and `gc`.
2. **Chokepoint-first evidence by default; `ptrace` opt-in (`--trace`):**
   - Default runs enforce all kernel and proxy boundaries with near-zero overhead: proxy network allow/deny, binary-bound vault accounting, cgroup limits, verified process-tree death, and race-free exec confirmation (`O_CLOEXEC` pre-exec sentinel).
   - `--trace` (and `learn`, or any configured `[jail.commands]` rule) enables `ptrace` closed-set syscall observation (`exec`, `fs.write`, `fs.deny`, direct `net.connect`).
3. **O(1) root protection + Copy-on-Write isolation (`--isolate`):**
   - In-place runs default to `protected_coverage = "root_only"`, protecting root `.git` / `.git/hooks` + `.git/config` and `.ukai` in O(1) time without refusing >100,000-entry repositories. `existing_and_root` remains opt-in.
   - Autonomous and CI runs move to `--isolate` (`overlayfs` CoW) with `diff`/`apply`, sensitive-path warnings, and receipt-bound patch digests.
4. **Four Tier-1 vault-backed agents + capability-level toolchains:**
   - Embedded profiles focus exclusively on maintained, vault-backed profiles: `claude`, `codex`, `opencode`, and `gemini` (removing the 12 stub/obsolete profile files).
   - Host toolchains (`rust`, `python`, `node`, `go`) and opt-in registry groups resolve read-only via `O_PATH` pinning.
5. **Explicit execution boundaries**
   - **Linux:** Native bubblewrap + namespaces + seccomp + cgroups v2, with static `musl` release builds and Ubuntu 24.04 support (`doctor --fix` / `.deb` with pinned `bwrap` + narrow one-binary AppArmor profile).
   - **macOS** defaults to a signed native preview. Seatbelt restricts the workload. Two Endpoint Security clients track descendants for cleanup, with a separate observer for evidence. A run can verify an empty tree, but losing both monitors can leave processes running. The proxy vault authenticates the whole attempt, including descendants. Managed and persistent vendor state are available with vault profiles. Native isolated copies and file credentials remain unavailable.
   - **macOS with `--vm`** selects the warm Apple Virtualization Linux ARM64 guest (`ukai-vm`) with PTY forwarding and host-side credential vaulting over vsock.

## Phased Delivery

The entries below describe earlier commits. The native retirement in phase 1
and automatic guest selection in phase 3 were superseded on 2026-12-16.

- **Phase 1 (Committed — `feat/end-form-phase-1`):** Retired J16/J17 native macOS ES custody; fixed non-traced `exec_unconfirmed`; switched default observation to chokepoint mode with `--trace`; added O(1) `root_only` default protection; upgraded `codex`, `opencode`, and `gemini` to vault parity & removed 12 stub/obsolete profile files; added Ubuntu 24.04 `doctor --fix` guidance and static `musl` packaging support.
- **Phase 2 (Committed — `feat/end-form-phase-2`):** `--isolate` CoW `overlayfs` workspace mode (`unprivileged_overlayfs` probe), `diff`/`apply`/`discard` with sensitive-path guard and hard `.git/**`/`.ukai/**` blocking, overlay summary & actionable hints, capability-level `--toolchain` (`rust`, `python`, `node`, `go`) & opt-in TLS-only `--registry` (`crates`, `pypi`, `npm`, `go`) presets, `init`/`allow` (`host`, `path`, `project`) with digest-pinned `[requests]` approvals, and GitHub Action `isolate`/`toolchains`/`registries` + patch artifact support.
- **Phase 3 (Committed — `feat/end-form-phase-3`):** Unified macOS warm microVM (`ukai-vm`): host-side credential vault and egress proxy on macOS bridged from the Linux ARM64 guest over dedicated vsock port `1025` (zero guest NIC / zero `VZNATNetworkDeviceAttachment`, raw secrets and ephemeral CA private keys never leave macOS host memory, host-side revocation and OAuth refresh), contract-gated full policy carry (`PolicyCarry`: walls up to 24h, limits, `LANG`/`TERM`/`TZ`, workspace-relative `--deny-read`/`--ro`, `cwd`, `--trace`/`--observe`, `[jail.commands]`, `root_only`/`existing_and_root`), interactive PTY relay over vsock (`SIGWINCH` + raw-mode guard), `--isolate` over read-only virtio-fs share + guest overlayfs exported back to host for native macOS `diff`/`apply`/`discard`, transparent idle workspace/mode recycle, `ukai vm status`, and automatic warm microVM selection on macOS whenever a prepared VM image is installed (honest Linux ARM64 guest boundary — no macOS Mach-O binaries or Xcode SDKs).
- **Phase 4 (Complete — merged to `dev`):** Promoted `ukai` to the single primary binary sharing `ukai_jail::app::main()` with the `ukai-jail` compatibility alias; added ergonomic CLI aliases (`auth ls|set|rm`, `log`, `state ls`, and macOS `vm reset`); archived the Elixir `fleet/` coordinator at local git tag `archive/fleet-v1` and removed `.github/workflows/fleet.yml`; froze `crates/ukai-ledger` at Milestone 2 (`FROZEN.md`, excluded from `default-members` while preserving `--workspace` tests and `ledger-v1` contracts); deprecated `--profile none` on `0.1.x`; updated installers to create `ukai -> ukai-jail` and added ready-to-publish Homebrew (`crates/ukai-jail/dist/homebrew/ukai.rb`) and Debian `.deb` (`crates/ukai-jail/dist/deb/build_deb.sh` + scoped `/etc/apparmor.d/ukai-bwrap`) packaging templates; overhauled top-level docs around the two doors (Local `ukai` + CI `monocursive/ukai/action`).
- **`0.2.0` Follow-up (`feat/0.2-remove-profile-none`):** Hard-removed `--profile none`, `ProfileName::None`, `platform/linux/uncontained.rs`, `state/uncontained.rs`, the `uncontained.epoch` marker subsystem, and `none`-only test suites (~7,200+ net LOC deleted). Passing `--profile none`, `jail.profile = "none"`, `extends = "none"`, or `launch.jail = "none"` now refuses cleanly with a `0.2.0` removal diagnostic while `summary.rs` retains read compatibility for historical `containment: "none"` receipts.
