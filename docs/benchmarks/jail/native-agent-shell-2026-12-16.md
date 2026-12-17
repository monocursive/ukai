# Native agent shell and Codex managed preferences, 2026-12-16

> **Earlier development build.** The [installed native preview](native-preview-2026-12-16.md)
> runs Claude Code and OpenCode. Codex results here are historical.
> See [Codex on macOS](../../guide.md#codex-on-macos) for current behavior.

A [later hosted run](native-hosted-agents-2026-12-16.md) added exact
Codex signature pins, checked an older client without the exception,
and exercised an OpenCode crash mitigation. The results below describe
the earlier local-model build.

The signed development build ran on an Apple M5 Pro, macOS 27.2.1
(26B131), as the login user with SIP enabled. All four client versions
ran locally without a VM. These tests used unmodified CLI binaries,
fresh Git projects, local inference and random credentials. The [guide](../../guide.md#offline-shell-for-claude-code-and-opencode)
covers usage and authorization.

## Shell tasks on the installed build

| Client | Pagination | Inventory | Shell receipts | Verified empty trees |
| --- | --- | --- | ---: | ---: |
| Claude Code 2.1.345 | Passed | Passed | 2 | 6 |
| Codex CLI 0.177.1, installed default | Passed | Passed | 2 | 6 |
| Codex CLI 0.178.0, temporary test copy | Passed | Passed | 2 | 6 |
| OpenCode 2.5.1 | Passed | Passed | 2 | 8 |

Each row covers two real shell calls with one JavaScript repair apiece.
The [fixture](../../../crates/ukai-jail/dist/macos/shell_agents.py)
included the faulty source and requested one command that writes the
correction and runs `node checks.cjs`. The client and model supplied
the command and corrected code. One fix had to count a partial last
page. The other had to clamp oversold inventory to zero. Each had six
functional cases. The tests checked the Node process and a child for
provider, proxy, vault, SSH agent and client environment variables. They
also required an explicit permission denial when connecting directly to
the running local model server. A refused, timed-out or successful TCP
connection would fail that check.

All eight shell receipts reported offline networking, zero credentials,
a stripped bootstrap port and no Mach service grants. Each original
checkout stayed unchanged. The private copy showed the corrected module
and a marker written by the test. The harness independently reran the
exact resulting bytes with the original tests in a fresh offline tool
sandbox. That gives 48 functional cases checked in the shell and again
independently. The 26 verified trees comprise eight agents, eight shells,
eight replay tools and two OpenCode frontends. Each agent recorded two
credential reservations. No raw synthetic provider key was found in the
captured client output or retained attempt files.

Early Codex runs sometimes printed commands without invoking a tool.
Those failed the receipt check. The final prompt explicitly requires the
first response to be a tool call. Two complete consecutive runs of the
installed build passed with these prompts. The table counts one such
run. Local model output can vary.

## How the clients reached the shell

The optional broker uses [MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
Ukai adds a process-local server configuration to [Claude Code](https://code.claude.com/docs/en/mcp),
[Codex](https://developers.openai.com/codex/mcp) or
[OpenCode](https://opencode.ai/docs/mcp-servers/). The broker admits an
established loopback socket only when the pinned agent owns the matching
client endpoint. The TCP admission limits in the [strict proxy report](native-stock-agents-2026-12-16.md)
apply here. The agent stays non-forking. Each command is started by the
operator in a separate Ukai attempt. It can write the same private
workspace. The agent can pass arbitrary text in commands and return
output to its approved provider. Files in the shared project are visible
to the tool.

The tests used Node 22.23.4, Qwen3 4B Instruct and offline
`llama-server` build 12977. The [earlier report](native-stock-agents-2026-12-16.md#reproduction)
records the model digest and generation settings. Claude Code and
OpenCode used the local Messages endpoint. Codex used the local Responses
endpoint. This server skipped Codex's namespaced MCP schema. A
**fixture-only loopback adapter** flattened the advertised shell function
and restored its namespace on return. It supplied no commands, arguments
or model answers. It is absent from the Ukai binary. Live provider accounts,
hosted TLS, billing and interactive terminal sessions were outside the test.

## Codex compatibility and trust

The [0.177.1](https://github.com/openai/codex/blob/rust-v0.177.1/codex-rs/config/src/loader/macos.rs)
and [0.178.0](https://github.com/openai/codex/blob/rust-v0.178.0/codex-rs/config/src/loader/macos.rs)
loaders synchronize managed preferences. A warm preference probe failed
after removing the launchd bootstrap port. Both unmodified clients
synchronized under the explicit `--codex-preferences` policy. This keeps
the port on the signed, non-forking Codex process. It admits the two
preferences service lookups and read access to the preferences index
and Codex domain. The test did not simulate an enrolled enterprise Mac.

**Retaining the port exposes launchd operations beyond those lookups.**
Use this mode only for a trusted signed client. It cannot satisfy the
default class-2 closure in [the native spec](../../specs/jail-macos.md).
Untrusted shell commands always use the stricter baseline.
The signature check rejected a copy of `/usr/bin/true` named `codex`.
Three combinations missing required flags also failed.

## Interruption and regression checks

The [security fixture](../../../crates/ukai-jail/dist/macos/shell_security.py)
used a synthetic script client. A different process under the same login
was given the shell address. It obtained no response and created no
command or file. The pinned client started a shell with a sleeping child.
After SIGKILL of the fixture's broker all three workload PIDs disappeared
within 268 ms in that run. The parent recorded an unknown tree until
recovery verified the sibling tool receipt. The timing is a sample.

The [additional hardening checks](../../../crates/ukai-jail/dist/macos/hardening.py)
passed, including a foreign proxy caller, concurrent Unix clients,
fork, spawn and replacement exec denials, supervisor loss and a stall.
An independent file-writing regression run had one **OpenCode Bun crash**
on webhook deduplication (SIGTRAP). The other five runs passed. Two
subsequent repeats of both OpenCode file tasks passed. The root cause
of the crash remains unknown. No retries were needed for the eight
installed shell cases in the table.

## Build and reproduction

Built from a modified checkout based on `9a46f8948` with Rust 1.98.1.
Apple Development signature verified. The installed Ukai binary's SHA-256
was `622908ff0aec47551ddcd466b122c987a1d14140f43d9ccdec67406c94aed38a`.
The temporary [Codex 0.178.0 package](https://www.npmjs.com/package/@openai/codex/v/0.178.0)
was checked against npm's published integrity digest and the OpenAI
signature. It was first on PATH only during its own tests.

The earlier shell fixture used a managed preferences option with both
versions of Codex. The current [native checks](../../../crates/ukai-jail/dist/macos/README.md#native-security-checks-and-recovery)
run Claude Code and OpenCode and check that native Codex launches refuse.
