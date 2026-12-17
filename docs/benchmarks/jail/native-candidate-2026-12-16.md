# Native Mac candidate, 16 December 2026

**Local preview only.** Ukai 0.2.0-native.2 is signed, notarized and installed
on the development Mac. Public distribution remains on hold. The
[measurement record](results/native-candidate-2026-12-16.json) includes raw
latency pairs, cleanup timings, agent results and an Apple submission receipt.
It excludes credentials, working copies and provider transcripts.

## Build and installation

- Apple Silicon, macOS 27.2.1 (26B131), normal SIP, unprivileged user.
  No VM or retained bootstrap port. Native Codex launches refuse.
- Rust 1.98.1, optimized build from clean local source revision
  `716808f942dde474e7ccf258cb099647c4c7b0ab`. The app uses the shared
  `ukai-jail` implementation, packaged as `Contents/MacOS/ukai`.
- Developer ID Application, hardened runtime, timestamp and a matching
  distribution profile for Endpoint Security. Apple accepted submission
  `57763c41-d364-4035-b1b0-22f8202b73b7`. Stapler, strict code signing and
  `syspolicy_check distribution` passed on the installed app.
- Executable SHA-256
  `343c593223a4db18d3c25fb5913f6d610f03702cfb2dc23dc7b71be711bf96ef`.
  User ZIP SHA-256
  `364037d3a7bfa77fa7c7f23b13da522cc352a4dd5653e3afee9dbe6e0281e1c2`.
  The Apple submission ZIP preceded stapling and has a different hash.

The [installer](../../../install.sh) verified the local ZIP and installed
the app and `~/.local/bin/ukai`. All installed bundle file hashes matched.
A separate directory with spaces exercised an upgrade from native.1,
interruption after launcher activation, refusal to proceed with a pending
journal, recovery of native.1, upgrade, reinstall and removal. Synthetic
user data survived. A modified ZIP was rejected. Overriding HOME for
Apple's tools hid the login Keychain and correctly prevented installation.
The isolated lifecycle test used the installer's `--home` option instead.

## Real provider tasks

The stock clients used API keys on generated, disposable Node 22.23.4
projects. The native shortcuts supplied isolation, strict proxy and offline
shell defaults. Temporary profiles limited provider calls to Anthropic
Messages or OpenAI Responses. The inventory fixture allowed five credential
placements in 120 seconds, the settlement fixture seven in 150 seconds.
All completed repairs left the original workspace unchanged.

| Client and provider | Inventory cases | Settlement tests | Random batches | Settlement duration |
| --- | ---: | ---: | ---: | ---: |
| Claude Code 2.1.345, Anthropic Haiku 4.5 | 6/6 | 12/12 | 100/100 | 56.01 s |
| OpenCode 2.5.1, Anthropic Haiku 4.5 | 6/6 | 12/12 | 100/100 | 21.27 s on retry |
| OpenCode 2.5.1, OpenAI GPT-5.4 mini | 6/6 | 12/12 | 100/100 | 10.53 s |

The inventory task required clamping oversold stock to zero. A test ran a
child process, checked both environments and required an OS denial when
connecting to a real local listener. Both clients also passed this test
using the bundled Anthropic profiles with explicit origin and path limits.

The [settlement task](../../../crates/ukai-jail/dist/macos/fixtures/settlements/project/README.md)
started with two failing tests. Each repair changed only `src/monthly.cjs`.
Independent offline runs added ten hidden tests and replayed 4,567 deliveries
per solution against a seeded reference covering UTC month boundaries,
retries, refunds, currency grouping and immutable inputs. The
[replay tool](../../../crates/ukai-jail/dist/macos/settlements.py) reproduced
the three passes and rejected the unmodified program.

Receipts recorded first-agent binding, stripped bootstrap, offline shells
with no credential grants and verified empty process trees for completed
runs. The OpenCode frontend had no provider credential. Its server normally
ends with a requested stop after frontend completion. Scans found no full
API key in the checked outputs or attempt files. The agent can still send
code and tool output to its allowed provider.

### Failures and limits

- An OpenCode Anthropic settlement run exited 1 after 115.08 seconds. Its
  frontend check failed. The cause was not established. The retry above
  used the same limits and six placements. This is a compatibility result,
  not a reliability guarantee.
- One earlier validation lost access to a temporary app during a concurrent
  uninstall test. It was excluded. The completed settlement runs used the
  stable per-user installation.
- In a controlling terminal OpenCode opened and exited with verified cleanup.
  A loopback-only Claude fixture refused access to onboarding hosts. The
  bundled profile reached Claude's welcome screen. Simulated Ctrl-C did not
  cleanly exit onboarding, and a forced end lacked a verified terminal
  receipt. A separate `ukai stop` run verified an empty tree. No interactive
  onboarding or resume acceptance is claimed.

## Native reliability and timing

- 22 smoke scenarios included Git, Clang, SwiftPM, terminal I/O, isolation,
  credential limits and expected refusals. Ten fresh developer workflows
  verified 80 attempts with no gaps or remaining live sessions. They covered
  build, test, approvals, cache reuse, replay, competing edits, selective
  apply, conflict refusal, local services, a preview, WebSocket and stop.
- Across 30 supervisor exits, the guardian cleaned up 170 tracked fixture
  processes in 92–216 ms per trial. The suspended supervisor case drained
  in 5.15 seconds including the three-second wall and grace period. Separate
  tool operator and shell broker loss cases drained three processes each.
  Concurrent synthetic agent checks passed. These are bounded observations.
- The first signed candidate missed the 200 ms startup target at 605.06 ms
  p95. The second overlapped sealed-system scans with setup, synchronized
  the guardian's pending events at the launcher handshake and avoided busy
  waits. All launch identity and guard checks remain required.
- The second candidate's [local marker](../../../crates/ukai-jail/dist/macos/latency.py)
  included custody, observation, private state and a synthetic strict vault.
  The first native launch took 211.65 ms. Twenty warm direct/native pairs
  added 135.35 ms p50 and 144.01 ms p95. Over 200 terminal pairs, added
  latency was 0.0195 ms p50 and 0.0335 ms p95. The marker makes no provider
  requests. These numbers do not estimate model latency or time to onboarding.
- 897 library tests and 357 integration tests passed. One library test was
  ignored. Packaging, bootstrap and Mac contract suites passed 63, 19 and 42
  checks respectively. The optional menu passed its CLI check in temporary
  state. The VSIX passed syntax and ZIP validation. Neither integration is
  included in the notarized ZIP.

## Before public release

Keep the [native acceptance plan](../../specs/jail-macos.md) open. A clean
Mac must verify a real quarantined download and install without relying on
development state. Complete first-run, cancellation, resume and four-hour
two-workspace sleep/wake journeys. Exercise both-monitor loss and recovery,
event loss, sustained load, memory pressure and process identity checks on
a dedicated protected host. The simultaneous loss of both monitors can
leave processes alive. This candidate offers no kernel-bound lifetime.
No acceptance-map row was promoted and no release was published.
