# Signed local macOS preview, 16 December 2026

The [native preview](../../guide.md#native-macos-preview) ran on Apple Silicon
with macOS 27.2.1 and SIP enabled, as the login user. The installed
Apple Development bundle passed strict code signature verification.
The optimized CLI came from a modified checkout based on `9a46f8948` with
Rust 1.98.1. Its SHA-256 was
`5daca55dc16b38a798546659ed301a61ef745685148e45afe28490b454140c0f`.
All runs used native macOS without a VM. This is a local development result.
Distribution signing, notarization and release qualification are separate.

## Coding tasks with a local model

Each stock client used a temporary project and the [offline shell](../../guide.md#offline-shell-for-claude-code-and-opencode).
The tasks required counting a partial final page and returning zero
available stock for oversold items. Each repair passed six cases. A
separate offline run checked the result, and the original files were unchanged.

| Client | Pagination | Inventory | Shell receipts | Verified empty process trees |
| --- | --- | --- | ---: | ---: |
| Claude Code 2.1.345 | Passed | Passed | 2 | 6 |
| OpenCode 2.5.1 | Passed | Passed | 2 | 8 |

The [fixture](../../../crates/ukai-jail/dist/macos/shell_agents.py)
used synthetic credentials, Node 22.23.4 and a loopback model server.
It adapted tool names for local inference. The model was Qwen3 4B Instruct,
GGUF SHA-256 `85e4a5b7b8ef0e48af0e8658f5aaab9c2324c76c1641493f4d1e25fce54b18b9`.
Each run reported a stripped bootstrap port and no extra Mach services.
The shell receipts contained no vault credentials. Node and its child
had none of the checked provider, proxy or SSH agent environment variables.
The Node test's connection to the local provider was denied. An agent can
still send tool output to its provider.

## Hosted coding tasks

The same installed binary ran both stock clients against Anthropic Messages
using `claude-haiku-4-5-20251001`. OpenCode also ran both tasks against
OpenAI Responses using `openai/gpt-5.4-mini`. Each paid run used a fresh Git
project with generated data, disposable state and
`--strict-proxy --isolate --agent-shell --shell-toolchain node`. A temporary
profile restricted the vault grant to one HTTPS endpoint per run,
`api.anthropic.com/v1/messages` or `api.openai.com/v1/responses`.
These checks covered API keys. Interactive login remains untested.

| Client | Provider | Task | Independent checks | Offline shell calls | Proxy reservations | Verified empty trees |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Claude Code 2.1.345 | Anthropic | Inventory | 6/6 | 1 | 2 | 3 |
| OpenCode 2.5.1 | Anthropic | Inventory | 6/6 | 1 | 2 | 4 |
| OpenCode 2.5.1 | OpenAI | Inventory | 6/6 | 1 | 3 | 4 |
| Claude Code 2.1.345 | Anthropic | Monthly settlement CLI | 12/12 | 4 | 5 | 6 |
| OpenCode 2.5.1 | Anthropic | Monthly settlement CLI | 12/12 | 4 | 5 | 7 |
| OpenCode 2.5.1 | OpenAI | Monthly settlement CLI | 12/12 | 2 | 4 | 5 |

The [inventory fixture](../../../crates/ukai-jail/dist/macos/hosted_agents.py)
asked for an overselling fix in one shell call. The OpenAI run used a
local copy adapted for the Responses endpoint. The test inspected the Node
process and a child for provider and proxy environment variables, then
required a permission denial when connecting to a listening loopback port.

For the second task, both public tests failed before the repair. Each
agent had to inspect the project, reproduce the bug, fix only
`src/monthly.cjs` and rerun the tests. The module needed to deduplicate
deliveries, subtract refunds and group by UTC month and currency. Fresh
offline attempts ran the exact generated files against the two project tests
and ten withheld checks, including frozen inputs, year boundaries and
the CLI's JSON output. All three repairs passed. On Anthropic, one of four
shell calls returned nonzero for Claude Code and three of four for OpenCode.
On OpenAI, one of two calls returned nonzero. A separate offline comparison
against a Python reference passed 100 generated batches per implementation
(4,567 deliveries, seed `20261216`).

All 13 agent shell receipts recorded zero credentials, network mode
`none` and a stripped bootstrap port. Only the provider-facing process
received the proxy grant. The full API keys were absent from the checked
output and attempt files. The original checkouts stayed unchanged. The
29 verified empty trees include the agents, OpenCode frontends, shells and
independent test runs. They exclude baseline runs and three extra batch
comparisons. Reservations count proxy admissions. Billing was not measured.
Both OpenAI sessions returned exit code 0. Ukai then stopped each OpenCode
server, which recorded exit code 143 during the supervised shutdown.
The [earlier hosted comparison](native-hosted-agents-2026-12-16.md) covers
different builds with experimental Codex support.

## Launch and recovery

- The CLI reported ready for the agent profile. Launching through a symlink
  passed readiness but failed during sandbox startup. A launcher that
  executes the absolute bundle path ran `uname -s` and both agent version
  checks successfully. The menu companion passed its local check.
- The [smoke suite](../../../crates/ukai-jail/dist/macos/smoke.py) passed
  22 checks including the expected refusals, isolation, replay, Xcode and
  SwiftPM. The [workflow suite](../../../crates/ukai-jail/dist/macos/workflows.py)
  verified eight attempts and reported zero live sessions at completion.
- The [shell check](../../../crates/ukai-jail/dist/macos/shell_security.py)
  confirmed that four [Codex launch requests](../../guide.md#codex-on-macos)
  and two retired options were rejected without creating an attempt.
  A shell request missing either `--isolate` or `--strict-proxy` also refused.
  An unrelated client was denied access. After the fixture stopped its
  broker, all three monitored processes exited and recovery passed. The two
  installed runs took 267 ms and 265 ms to clear those processes. Processes
  can still survive if both native monitors disappear.
- Ukai refused the synthetic shell client's Homebrew Python 3.15.3
  because the Cellar directory was group-writable. The successful run
  used uv-managed CPython 3.13.13 without changing directory permissions.
  Neither stock agent depends on that Python test client.

See the [local build and test commands](../../../crates/ukai-jail/dist/macos/README.md#local-development-build).
