# Native process cleanup and agent credentials on macOS, 2026-12-16

> **Earlier development build.** The [installed native preview](native-preview-2026-12-16.md)
> runs Claude Code and OpenCode. Codex results here are historical.
> See [Codex on macOS](../../guide.md#codex-on-macos) for current behavior.

The signed development build ran on Apple Silicon, macOS 27.2.1 (26B131),
as the login user with SIP enabled. No VM, hosted model or personal API
key was used. This was a modified checkout based on `9a46f8948`, built
with Rust 1.98.1. The installed CLI's SHA-256 was
`1e504a99d195eefbabdca494379364c020573dbc0b2593b5671fbd5da3f56668`.
Both the CLI and menu bundles passed strict signature verification.

## Loss of one process monitor

The [crash fixture](../../../crates/ukai-jail/dist/macos/hardening.py)
waited for every workload PID to be alive before sending SIGKILL to
that run's supervisor. It checked the PIDs independently with signal zero
and waited for the guardian's drain record. These are elapsed times sampled
at 20 ms intervals, including observation overhead. The children would
otherwise sleep for 15 seconds.

| Workload | Runs | PIDs per run | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: | ---: | ---: |
| Python with a child in a new session | 5 | 2 | 92 ms | 101 ms | 122 ms |
| Node with a detached child | 5 | 2 | 218 ms | 221 ms | 236 ms |
| Python with 12 children in new sessions | 5 | 13 | 120 ms | 257 ms | 302 ms |

All 85 PIDs were gone across 15 interruptions. Each recovery reported
a verified empty tree, removed managed scratch and left the original
pending receipt byte-for-byte unchanged. In each 13-process trial,
changing one word in the recorded guardian identity first produced
`incomplete`. Restoring the original record allowed verification.

- With the supervisor suspended by SIGSTOP, the guardian drained both
  processes in 5.129 seconds including the three-second wall limit and
  grace period. The fixture then resumed and stopped the supervisor.
- In a separate check, killing only the guardian via its verified audit
  token left the supervisor in control. The sleeping workload was gone
  after 22 ms. The supervisor recorded `custodian_lost` and an empty tree.
- Killing the outer tool broker while a command was running left the agent,
  shell and child gone after 279 ms. The agent receipt initially reported
  an unknown tree. Recovery checked both trees, reconstructed the private
  change to `running` and left the checkout untouched. A repeat also
  verified automatic removal of the tool socket directory.
- A temporary launchd job reconciled the first Python interruption in
  a private data directory. It was unloaded and removed. The optional
  [login job](../../../crates/ukai-jail/dist/macos/watchdog.py) only
  checks recorded evidence. It never signals a process or abandons a run.

The [Endpoint Security client](https://developer.apple.com/documentation/endpointsecurity/es_new_descendants_client%28_%3A_%3A%29)
tracks descendants. [Apple's reply on process lifetime](apple-lifetime-question.md#apples-answer-2026-10-22)
explains the remaining risk. If both monitors disappear, descendants
can survive. The timings above give no upper bound for other workloads.

## Agent and tool isolation

The [strict vault](../../guide.md#strict-vault-and-credential-free-tools)
bound access to the first agent executable. A separate process under the
same login copied the test agent's placeholder, proxy login and socket
paths. Both the vault and tool sockets rejected it. Fork, spawn and
replacement exec were denied. The guardian recorded the exec denial.

Two concurrent strict agents each used a distinct synthetic provider key.
The fixture copied the temporary socket details, placeholders and proxy
logins between their private workspaces. Both agents stayed live until
the other had finished testing. Each agent was denied access to the
other's two sockets. Each offline Python tool forked a child that tried
both sets of sockets and reached neither broker. The collector saw
exactly one correctly authenticated request per agent. All four process
trees had verified empty receipts.

The approved agent request reached a loopback collector with the synthetic
key exactly once. Another path and an unapproved tool were denied.
Neither the key nor the proxy login reached the public fetch endpoint.
All three tools recorded empty credential lists and verified cleanup.

| Approved tool | Observation |
| --- | --- |
| Offline Node test | A child process had no vault, tool socket or provider variables. Test output files stayed in the disposable copy. |
| Writable touch command | Only the private agent workspace gained the approved file. |
| curl with one allowed destination | The collector received an unauthenticated request to the public path. |

A tool can read its approved workspace. Keep secrets out of those files and
out of recorded command arguments. Code imported into the trusted agent
can exercise that agent's authority.

## Local coding run

The [coding fixture](../../../crates/ukai-jail/dist/macos/local_agent.py)
ran an existing Qwen3 4B Instruct GGUF on CPU with an offline loopback
`llama-server`. A request without a login returned HTTP 401. The strict
Python agent sent one authenticated request, changed only `slug.cjs` in
its private workspace and requested a separate Node test run. All seven
tests passed, including a child environment check. Both process trees
were verified empty. No provider credential reached the tool receipt,
and the original checkout was unchanged.

An earlier model response mishandled consecutive separators. The task
prompt was clarified and the same tests ran again. This exercise also
exposed stale vault accounting at proxy shutdown. After the fix, the
receipt and review both recorded one reservation in the strict fixture.
The model run also recorded one reservation.

## Compatibility and scope

The [strict HTTP proxy follow-up](native-stock-agents-2026-12-16.md)
tested two coding tasks per CLI on a later build. It also exposed a
Codex version constraint that the startup checks below missed.

The signed smoke suite passed 22 checks including Xcode, SwiftPM, expected
refusals and vault limits. The developer workflow suite verified eight
attempts with zero left live. The menu's diagnostic read a recovered session.
The Rust suites for Ukai, Jail and Records passed 1,831 tests with six
ignored. Packaging and macOS contract checks passed 54 and 42 tests
respectively. Both Linux GNU targets were compile-checked only.

Claude Code 2.1.345, Codex CLI 0.177.1 and OpenCode 2.5.1 each returned
their version under strict mode with synthetic credentials and zero uses.
This checks startup only. The ordinary proxy still grants attempt-wide
authority. Strict requests require a compatible client. The Python adapter's
HTTPS CONNECT check used a local test certificate.

The SDK type-checked a probe for `NEFilterFlow.sourceProcessAuditToken`
and `NEAppProxyFlow.metaData.sourceAppAuditToken`. The app and its profile
carry Endpoint Security and lack the Network Extension entitlement. A
[flow's process token](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceprocessaudittoken)
identifies its creator. That alone cannot authenticate each HTTP request
on a shared connection. No transparent extension was installed or qualified.

For reproduction, follow the [signed development instructions](../../../crates/ukai-jail/dist/macos/README.md#native-security-checks-and-recovery)
with Node on PATH, an admitted Python 3.13 interpreter and a trusted local
model. Run the crash fixture with `--repeat 5 --launchd`. The test job and
the provider login are disposable. Model output and timings can vary.
