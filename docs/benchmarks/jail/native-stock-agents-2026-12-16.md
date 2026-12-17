# Native coding tasks with the strict HTTP proxy, 2026-12-16

> **Earlier development build.** The [installed native preview](native-preview-2026-12-16.md)
> runs Claude Code and OpenCode. Codex results here are historical.
> See [Codex on macOS](../../guide.md#codex-on-macos) for current behavior.

The [later offline shell build](native-agent-shell-2026-12-16.md)
ran Codex 0.177.1 and 0.178.0 with an explicit managed preferences
exception. The version limits below describe the earlier build.

Claude Code, Codex and OpenCode completed two small JavaScript repairs each
on this Mac with the [strict proxy](../../guide.md#strict-proxy-for-stock-mac-agents).
**Codex required an older installed binary.** The default Codex CLI failed
on both tasks. All clients were unmodified. The runs used a local model,
a random provider key and fresh projects. No VM, personal login, external
provider, privileged helper or Network Extension was used.

| Client | Webhook deduplication | Meeting intervals | Reservations per task (reply / file) |
| --- | --- | --- | ---: |
| Claude Code 2.1.345 | 7/7 both modes | 7/7 both modes | 1 / 2 |
| Codex CLI 0.146.1 | 7/7 both modes | 7/7 both modes | 1 / 1 |
| OpenCode 2.5.1 | 7/7 both modes | 7/7 both modes | 2 / 2 |
| Codex CLI 0.177.1 (default) | Configuration error | Configuration error | — |

The installed build passed six runs per mode, 12 runs total. Each mode
recorded 36 functional checks, six tool and child environment checks
and 14 verified empty process trees. There were eight reservations for
replies and ten for files. The last row covers four additional failures
on the installed build, two tasks in each mode with the default Codex.
Reservations count authorizations to inject a key. They do not measure
completed model calls.

## What ran

The [fixture](../../../crates/ukai-jail/dist/macos/stock_agents.py) supplied the
buggy module in the prompt to each actual CLI in noninteractive mode. The
first task required keeping the first event for each ID in order, preserving
object identity and distinguishing numeric and string IDs. The second
required merging touching meetings while preserving frozen input pairs.

In **reply mode**, the fixture accepted plain code or extracted one
fenced block from the client's output. It checked the agent overlay for
zero edits. In **file mode** (`--write-files`), each CLI had to create
exactly one new regular file named `solution.cjs` in the private copy.
Claude Code and OpenCode used their built-in file tools with the Messages
API. Codex used the Responses API and `--output-last-message`. The local
server skipped custom Responses tools, so these results do not establish
support for Codex's `apply_patch`. In early trials clients described edits
without writing them, or included prose in the file. The final instructions
specify the tool or raw file output expected of each client.

The fixture copied the exact bytes of each CLI-written file to a fresh
directory. A separate offline Ukai tool ran Node tests there. Each tool
also started a child and checked both environments for provider, vault,
proxy and server login variables. Each original file stayed unchanged.
No client launched a shell or ran the tests itself.

Earlier model answers included a typo and an attempt to mutate frozen
pairs. The final prompt includes the full buggy source, explicit repair
steps and the nested freeze constraint. The checks still cover the same
cases. The results describe compatibility with these prompts and model,
not a general measure of coding quality.

All 12 successful agent receipts recorded `binding: first_agent_exec`
and `peer_authority: pinned_agent_tcp_socket`. Both provider endpoints
returned 401 without a key. The fixture searched captured output and files
under each agent attempt for the synthetic provider key and found none.
The Node receipts had empty credential lists. Each OpenCode run also
produced a separate successful client receipt with zero provider credentials.
Ukai requested a stop of the provider-facing server when the client finished.

The [hardening fixture](../../../crates/ukai-jail/dist/macos/hardening.py)
separately exercised the TCP broker. A different process was denied,
one authorized request reached the collector and fork, spawn and
replacement exec were blocked. The concurrent two-agent check used the
strict **Unix** transport. See the [earlier isolation report](native-hardening-2026-12-16.md)
for its scope.

## Compatibility limits

- Codex 0.177.1 failed during thread startup with
  `Failed to synchronize managed preferences (code -32600)`. The same
  failure occurred with 0.167.2 and 0.175.0. The [macOS configuration loader](https://github.com/openai/codex/blob/main/codex-rs/config/src/loader/macos.rs)
  synchronizes preferences before starting work. A standalone preference
  probe succeeded with selective service access outside the full launcher.
  That change alone did not get Codex through the isolated launch. Ukai
  continues to remove the inherited launchd bootstrap port. No preferences
  exemption or version fallback was added. The successful test put the
  existing 0.146.1 binary bundled with `@agentclientprotocol/codex-acp`
  first on PATH only for that test process.
- OpenCode 2 uses separate [server and client processes](https://opencode.ai/docs/cli/web/).
  Ukai gives the client a temporary login to the server. It can ask the
  server to act. It does not get the provider login. OpenCode [bypasses
  proxies for loopback](https://opencode.ai/docs/network), so the fixture
  uses the strict proxy's reserved local alias and explicitly admits
  both the alias and numeric destination. The server is instructed to
  bind to 127.0.0.1. The macOS port rule alone also permits a wildcard bind.
- The [socket check](../../../crates/ukai-jail/src/platform/macos/strict/peer.c)
  uses [Darwin socket information](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/proc_info.h)
  to verify ownership at connection admission. There is no per-request
  kernel identity check. The trusted CLI must retain its socket. Plugins
  inside the authorized process share its authority. Fork, spawn and
  replacement exec are unavailable. A feature requiring them can fail.
  Hosted TLS, provider login, billing and interactive workflows with
  these CLIs remain untested.

## Reproduction

The test host was an Apple M5 Pro on macOS 27.2.1 (26B131), running as the
login user with SIP enabled. The Apple Development signed CLI came from a
modified checkout based on `9a46f8948`, built with Rust 1.98.1. The installed
binary passed strict signature verification. Its SHA-256 was
`b05707cfa8f63da61a33661e6837e72db3e781a5dbdaf82a345dbe265030a498`.

Follow the [signed development instructions](../../../crates/ukai-jail/dist/macos/README.md#native-security-checks-and-recovery)
with the desired CLI versions on PATH. The test used Node 22.23.4 and a
local Qwen3 4B Instruct GGUF with SHA-256
`85e4a5b7b8ef0e48af0e8658f5aaab9c2324c76c1641493f4d1e25fce54b18b9`.
The offline loopback `llama-server` ran with context 24576, one slot,
reasoning disabled, temperature zero and seed 29. Model names in the
CLI arguments select compatible wire formats. All completions came from
the same local model. Output can vary.
