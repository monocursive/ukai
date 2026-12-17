# Native Ukai on a protected Mac, 2026-12-16

> **Earlier development build.** The [installed native preview](native-preview-2026-12-16.md)
> runs Claude Code and OpenCode. Codex results here are historical.
> See [Codex on macOS](../../guide.md#codex-on-macos) for current behavior.

Apple granted the [Endpoint Security request](endpoint-security-request.md).
Xcode produced a Mac development profile for `com.monocursive.ouroboros.jail`.
The local debug build used Apple Development signing, hardened runtime and
the embedded profile. The profile and code signature both carry
`com.apple.developer.endpoint-security.client`. The app ran as the logged-in
user on Apple Silicon, macOS 27.2.1 (26B131), with SIP enabled. No VM was
started for these tests.

This was a modified checkout based on `9a46f8948`, built with Rust 1.98.1.
Follow the [development signing and smoke test instructions](../../../crates/ukai-jail/dist/macos/README.md#local-development-build).
The signed bundle, provisioning profile and operator-specific output stay local.

The [follow-up security checks](native-hardening-2026-12-16.md) cover
supervisor interruption, recovery, strict credentials and a local model.

## What ran

The [smoke suite](../../../crates/ukai-jail/dist/macos/smoke.py) ran with
`--xcode`. All eleven cases passed. The tool, build and agent profiles also
reported ready. All eight commands that started had native receipts with
verified empty trees, no reported gaps in `macos-closed-v1` and no retained
managed scratch.

| Case | Observed result |
| --- | --- |
| Filesystem | A workspace write succeeded, access to a private sibling failed and the environment sentinel was absent. |
| Read-only build | Scratch output succeeded and the workspace write failed. |
| Agent | A background sleeper was gone after the foreground shell exited. |
| Interactive agent | The shell read and echoed a line through a controlling terminal. Closing the slave allowed settlement. |
| Proxy | The proxy refused `blocked.invalid` with `host_not_allowed`. |
| Deadline | A 15-second sleep ended on a one-second wall limit, with exit 143 and cause `wall_expiry`. |
| Kernel-bound lifetime | Refused at probing with exit 125, before the marker command ran. |
| Isolated workspace | Refused at probing with exit 125, before the marker command ran. |
| Xcode | Git reported the untracked source, Clang linked a binary and Swift type-checked a Foundation source using `-target arm64-apple-macosx27.0`. Automatic Swift target selection failed. |
| Writable executable | Direct execution from the writable checkout failed with `EPERM` and exit 125. The receipt recorded no successful exec. |
| Read-only executable | A second attempt with `--ro` on that binary ran it and printed `hello`. |

The basic filesystem case took 9.18 seconds before excluding process launches
under `/System/Library` and 0.62 seconds afterward. The exclusion removes
that tree from the per-launch setuid scan while allowing system library
loads. These are individual debug runs on one machine. The current Seatbelt
template SHA-256 is `e1935bc5ef447e45b562fdd2d05efffc14673b460b50086a0cf30c49fac9b1a9`.
Earlier matrix results do not qualify a changed template.

## Additional local checks

Two independent fault trials each started a 15-second sleeper in a private
workspace. In the first, the supervisor was stopped with SIGKILL. The child
was gone after about 0.29 seconds, the guardian recorded `drained=true` and
`gc --dry-run` proposed custody verification. In the second, the test
terminated only that attempt's guardian. The child was gone after about
0.03 seconds. The supervisor returned 1 and recorded `custodian_lost` with
a verified empty tree. These observations establish no universal time bound.

Claude Code 2.1.345, Codex CLI 0.177.1 and OpenCode 2.5.1 each returned
`--version` under the plain agent profile with a read-only grant for its
executable. No provider credentials or real agent tasks were used. A separate
signed test fixture observed two transient writes to a Swift project's
settings even though the final contents matched the original. Its
authorization experiments were separate from Ukai's notification observer.

## Scope

The [November development VM spike](results/macos-custody-spike-2026-11-01/README.md)
used a different environment. The December development build requires its
own evidence. Loss of both monitors can leave processes running. Native
receipts state `owner_loss_termination=false`. The full fault matrix,
authenticated vendor sessions, isolated workspaces, Developer ID signing,
notarization and release qualification are outstanding. None of these
checks promote NC01, NC02, K90, K104, K105–K107 or the K108–K113 guest gates.

## Follow-up after the developer workflow fixes

The second Apple Development build used the same Mac and a modified tree
based on `9a46f8948`. Its binary SHA-256 was
`9139973ee474b344d129e88cd3fe75ce30f1c103420724821a05b1ea56e6988a`.
The Seatbelt template changed to
`bd2121bec3dbb04508a4c668cdcbdf3e7aa234330a1d69a0a11d86dbb182764b`.
The earlier digest and trial results above describe the previous build.

The [signed smoke suite](../../../crates/ukai-jail/dist/macos/smoke.py)
passed 16 cases, including expected refusals. A separate local workload
run validated 34 receipts and 33,022 trace events. All 34 attempts settled
with verified empty trees, no reported observation gaps and scratch removed.
Thirty-three exited zero. One watcher deliberately reached the three-second
wall limit, exited 143 and was gone when checked.

| Workflow | Measured result |
| --- | --- |
| Local coding agent | Qwen3 4B ran offline on the CPU in three disposable checkouts. Each run edited only `slug.py`, with seven passing tests in an independent attempt and no proxy traffic. |
| Node and npm | Node 22.23.4, 24.22.2 and 26.15.0 loaded `node:os`. Node's test runner passed. Astro built 68 pages with read-only pins for Astro and esbuild. |
| Rust | Cargo built and ran four tests from Ukai's sequence tracking module in a standalone offline crate with `--build-exec`. |
| Swift | Automatic target selection and the optimized VZ helper build worked. SwiftPM ran two XCTest cases with `--disable-sandbox --build-system native`. Swift 6.4 deprecates this build system. The default engine still failed during linking. |
| Git, Python and data | Git reviewed and committed a patch inside a disposable checkout. A uv-managed Python 3.13.13 ran 52 packaging tests. The benchmark report from 737 launches matched byte for byte and its seven tests passed. |
| Credentials | Three installed clients passed readiness and version checks with synthetic keys. A loopback HTTP collector received the expected value on one approved path. The proxy denied a second path and recorded the denial. Persistent state retained an ordinary file and discarded a mock Codex `auth.json`. |
| Privacy | Both automatic workspace-root `.env` and explicit read denials produced `hidden` mounts. The launch did not inherit the test variable or read the mock host secret. |

See the [native guide](../../guide.md#native-macos-preview) for the commands.
These are local preview results. The attempt-wide binding permits descendants
to use a placeholder with the proxy login. No real provider tokens, hosted
sessions or vendor TLS flows were tested. The release gates above remain open.

## Private development workflows

A later local build on the same Mac passed the
[signed smoke suite](../../../crates/ukai-jail/dist/macos/smoke.py) and
[offline development checks](../../../crates/ukai-jail/dist/macos/workflows.py).
The latter recorded eight attempts with verified empty trees, no reported
coverage gaps and no remaining active sessions. They included two concurrent
edits to the same file, a refused stale apply, a service with one allowed
and one denied loopback port, and a supervised preview stop.

The synthetic provider collector verified a one-use budget, expiry and
a tighter path. A separate test replayed pending edits without the launch
credential or proxy login. Claude Code, Codex and OpenCode started with
`--isolate --vault-ttl 60 --vault-uses 1 --version` and synthetic credentials.
No credential placements were recorded by those three runs.

Separate fixtures exercised the guided commands. The following wall times
include command startup and cleanup. Each is one local observation, with
no attempt to separate compilation, cache state or concurrent machine load.

| Task | Seconds |
| --- | ---: |
| Python unittest | 0.84 |
| Rust Cargo test | 4.54 |
| Go test | 3.46 |
| SwiftPM XCTest | 14.93 |
| Node test | 0.95 |
| npm install of one dependency | 1.02 |
| Test with the pending install | 0.75 |
| Offline reinstall from the shared cache | 0.81 |
| Public HTTPS Git checkout and isolated README check | 2.57 |

All ten attempts in this group, including the two phases of the checkout,
recorded exit zero, verified tree cleanup and no reported coverage gaps.
A Vite preview in the original checkout emitted a full reload over its
WebSocket after an editor save. The private preview kept the starting page.
The menu companion decoded real sessions and credential-name responses.
VS Code and Cursor installed the extension in disposable profiles. These
checks did not exercise every menu action or editor command interactively.

Across 17 recorded attempts, 23,261 events, their receipts and the policy
snapshots passed schema checks. Event and receipt semantics and the final
trace links also passed. This includes a Node client reading a result from
a loopback service backed by an in-memory SQLite database and a terminal
session selecting one of two files for apply. The installed CLI repeated
the eight offline checks after replacing the development build.

One earlier service fixture timed out because the test client waited for a
peer to close. The harness terminated the supervisor. Garbage collection
could not verify the tree end for that attempt. The corrected fixture closes
its client after connecting and passed. That rerun does not establish a
guarantee under supervisor loss.
