# Ukai Architecture (End-Form Plan)

**Status:** Approved architectural direction (2026-12-07). Supersedes the multi-tool split in [north-star.md](../north-star.md) and retires the blocked macOS native Endpoint Security custody track (J16/J17) from [jail-macos.md](specs/jail-macos.md).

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
5. **One clean runtime per OS:**
   - **Linux:** Native bubblewrap + namespaces + seccomp + cgroups v2, with static `musl` release builds and Ubuntu 24.04 support (`doctor --fix` / `.deb` with pinned `bwrap` + narrow one-binary AppArmor profile).
   - **macOS:** Unified warm Apple Virtualization Linux ARM64 microVM (`ukai-vm`) with PTY forwarding and host-side credential vaulting over vsock. Native ES custody (J16/J17) is retired.

## Phased Delivery

- **Phase 1 (Current — `feat/end-form-phase-1`):** Retire J16/J17 native macOS ES custody; fix non-traced `exec_unconfirmed`; switch default observation to chokepoint mode with `--trace`; add O(1) `root_only` default protection; upgrade `codex`, `opencode`, and `gemini` to vault parity & remove 12 stub/obsolete profile files; add Ubuntu 24.04 `doctor --fix` guidance and static `musl` packaging support.
- **Phase 2:** `--isolate` CoW `overlayfs` workspace mode, `diff`/`apply`/sensitive-path guard, capability-level toolchain presets, `init`/`allow`, and CI Action upgrade.
- **Phase 3:** Host-side vault proxy over vsock, full policy/PTY forwarding on the warm macOS microVM, and signed/notarized Apple Silicon `ukai` installer.
- **Phase 4:** Promote `ukai` to the single binary, archive `fleet/`, freeze `ukai-ledger`, deprecate `--profile none`, and ship Homebrew + `.deb` distribution.
