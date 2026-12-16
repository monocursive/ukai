# Native macOS candidate tooling

This is maintainer packaging and installation tooling, requiring Python 3.11+
and Apple Silicon macOS 27+. It is **not a supported native release**. An unsigned
stage proves layout and build provenance only. Native execution is the default
on macOS and requires a signed, entitled executable. The native proxy
vault defaults to attempt-wide credentials. Single-process clients can use
the strict Unix adapter or opt in to the strict HTTP proxy.
File credentials and operator-defined executable
bindings refuse. See the [native guide](../../../../docs/guide.md#native-macos-preview).
NC02, K104 and protected-host workflow acceptance are not satisfied by packaging.
The separate warm-VM product and its K108–K113 gates are unchanged.

## Local development build

Use a Mac with SIP enabled, an Apple Development signing identity and a
development provisioning profile for this Mac. The profile must authorize
`com.apple.developer.endpoint-security.client` for the explicit App ID
`com.monocursive.ouroboros.jail`. See Apple's [managed capabilities guide](https://developer.apple.com/help/account/reference/provisioning-with-managed-capabilities/).
Keep the profile and signed bundle outside the checkout.

From the repository root, set `PROFILE` to the profile path and `IDENTITY` to
the SHA-1 fingerprint of the matching Apple Development certificate. Use
`security find-identity -v -p codesigning` to see the available identities.
Choose a private parent directory and a new app path. The signing helper
refuses to overwrite a bundle.

```sh
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
cargo +1.98.1 build --locked -p ukai --bin ukai
mkdir -p -m 700 "$HOME/Library/Developer/Ukai"
app="$HOME/Library/Developer/Ukai/Ukai.app"
python3 -B crates/ukai-jail/dist/macos/local.py --identity "$IDENTITY" \
  --profile "$PROFILE" --out "$app"
python3 -B crates/ukai-jail/dist/macos/smoke.py --app "$app" --xcode
"$app/Contents/MacOS/ukai" doctor --profile agent
```

Omit `--xcode` to skip Git, Clang, Swift and SwiftPM if Xcode isn't in
`/Applications/Xcode.app`. The smoke checks use disposable files, a fresh
configuration, a random synthetic token and a loopback-only collector.
The commands above package the debug `ukai` binary.
It has no installer, distribution manifest or notarization. The candidate
workflow below uses a separate release build of `ukai-jail`.

For an optimized local preview, add `--release` to **both** the Cargo build
and the `local.py` command above. Verify the signed app before using it.

```sh
codesign --verify --strict "$app"
"$app/Contents/MacOS/ukai" version
```

This preview supports [Claude Code and OpenCode](../../../../docs/guide.md#offline-shell-for-claude-code-and-opencode).
It removes the bootstrap port for every workload. The
[Codex launch profile is unavailable](../../../../docs/guide.md#codex-on-macos)
on native macOS. Use the two clients as installed, without additional
signing, key enrollment or source changes.

## Native security checks and recovery

For the [strict vault](../../../../docs/guide.md#strict-vault-and-credential-free-tools),
run the signed integration fixture with a Python interpreter admitted by
the Python toolchain and Node on PATH. Two concurrent agents and their
tool children check access to both sets of sockets. The test uses a local
HTTP collector, synthetic credentials and private projects. It checks
workload PIDs independently of Ukai's receipts.
The optional `--launchd` flag loads one temporary per-user job with a unique
label and removes it after the check.

```sh
python3 -B crates/ukai-jail/dist/macos/hardening.py --app "$app" \
  --python "$python" --repeat 5 --launchd
```

The local coding example uses a trusted GGUF file and `llama-server`
on PATH. It starts a CPU-only loopback endpoint with a disposable login,
requests one change, then asks a separate Node tool to run seven tests.
It does not download weights or use an external provider. Results depend
on the model. The recorded run used Qwen3 4B Instruct.

```sh
python3 -B crates/ukai-jail/dist/macos/local_agent.py --app "$app" --python "$python" --model "$model"
```

To exercise the [strict HTTP proxy](../../../../docs/guide.md#strict-proxy-for-stock-mac-agents)
with the installed CLIs, put `claude`, `opencode`, Node and `llama-server`
on PATH. Use a trusted local GGUF for `$model`. The fixture runs two repairs
per CLI and stages each answer in a fresh offline tool sandbox. Add
`--agent claude` or `--agent opencode` to select one client.

```sh
python3 -B crates/ukai-jail/dist/macos/stock_agents.py --app "$app" --model "$model"
python3 -B crates/ukai-jail/dist/macos/stock_agents.py --app "$app" --model "$model" --write-files
```

The second invocation requires the client to create exactly one private
file with its own file tools. The tests run on the exact bytes of that file.

For the [native preview checks](../../../../docs/benchmarks/jail/native-preview-2026-12-16.md),
use the same local build, CLI binaries, Node, GGUF and admitted Python.
The first fixture translates tool namespaces for the local model. The
second verifies that native Codex launches and the retired options refuse,
then tests cleanup after stopping its own shell broker. Set `$python` to
the interpreter for the sandboxed client. The recorded run used a
uv-managed CPython 3.13.13.

```sh
python3 -B crates/ukai-jail/dist/macos/shell_agents.py --app "$app" --model "$model"
python3 -B crates/ukai-jail/dist/macos/shell_security.py --app "$app" --python "$python"
```

For the [hosted checks](../../../../docs/benchmarks/jail/native-hosted-agents-2026-12-16.md),
use the separate `hosted_agents.py` fixture. Each invocation can spend API
credits. It requires `--allow-paid` and uses only a generated inventory
project. No hosted calls are part of unit tests.

The optional login job is a **reconciler**. It verifies recorded drains and
reports unresolved attempts through the CLI. Its launch configuration has
no privileged helper, PID signals, automatic abandonment or VM. It targets
the default data directory for this user. To opt in, inspect or remove it,
run the corresponding command from the repo root.

```sh
python3 -B crates/ukai-jail/dist/macos/watchdog.py install --app "$app"
python3 -B crates/ukai-jail/dist/macos/watchdog.py status
python3 -B crates/ukai-jail/dist/macos/watchdog.py uninstall --app "$app"
```

See [native tests on macOS 27.2.1](../../../../docs/benchmarks/jail/native-hardening-2026-12-16.md)
for the scope of the checks.

## Local development integrations

Run the offline developer checks after signing. The checks require Node
and npm on `PATH`. They use a temporary project and private configuration.

```sh
python3 -B crates/ukai-jail/dist/macos/workflows.py --app "$app"
```

Build the companion next to the development app. It has no Endpoint
Security entitlement. It invokes only the neighboring CLI and never reads
credential values. Open it manually, and enable notifications from the menu
if desired. Notifications summarize completed runs and refusals. Permission
decisions happen in the foreground CLI.

```sh
UKAI_MENU_IDENTITY="$IDENTITY" crates/ukai-jail/dist/macos/menu/build.sh "$(dirname "$app")"
"$(dirname "$app")/Ukai Menu.app/Contents/MacOS/UkaiMenu" --check
open "$(dirname "$app")/Ukai Menu.app"
```

Build a local extension archive without downloading tooling. In VS Code or
Cursor, choose **Extensions → Install from VSIX** and select the new file.
Open a trusted local project and search the command palette for **Ukai**.
The extension launches a process task with an argument array. It defaults
to the development app path above. To choose another trusted CLI, set
`ukai.executable` to an absolute path in User Settings. Workspace settings
cannot override it. These packaging commands require fresh output paths.

```sh
python3 -B crates/ukai-jail/dist/editor/package.py "$(dirname "$app")/ukai-0.2.0.vsix"
```

## Stage without signing

Build `ukai-jail` in a clean source checkout with its pinned Rust toolchain,
`--release --locked -p ukai-jail --bin ukai-jail`, and the exact full
`UKAI_BUILD_REVISION` and `UKAI_BUILD_DIRTY=false`. Use an external target directory
to keep the source clean. Then, from this tooling directory:

```sh
python3 native.py stage --source /path/to/clean/source \
  --binary /path/to/target/release/ukai-jail --out /path/to/new/unsigned \
  --version 0.1.0-native.1 --build-number 1
python3 native.py validate --package /path/to/new/unsigned
```

Staging requires a clean full revision, independently recomputes the binary's
source-input digest from Git objects, and checks native Mach-O arm64, optimization,
debug mode and pinned compiler provenance. The linker may add an ad-hoc signature
to an arm64 binary; "unsigned" here means no Developer ID/ES distribution signing.
Staging also checks the source-bound shared third-party notice inventory and
embeds the same project/dependency/Unicode/Rust-library attribution as Linux.
Stale notice inputs refuse before an app output is created. Installed-package
validation remains standalone and needs neither Cargo nor a source checkout.
The package contains one executable:

```text
Ukai.app/Contents/Info.plist
Ukai.app/Contents/MacOS/ukai-jail
Ukai.app/Contents/Resources/LICENSES.txt
Ukai.app/Contents/Resources/provenance.json
```

The identifier is `com.monocursive.ouroboros.jail`; minimum OS is 27.0. The
supervisor and guardian use this same executable. There is no privileged helper,
launchd installation, system extension or native-gate override. `package.json`
binds every bundle file's bytes/mode and always says `qualified=false` and
`published=false`. It is a local integrity record, not authenticated distribution
metadata. Do not install an untrusted package or trust its bundled Python tools.

## Sign a distribution candidate

No signing identity or profile is inferred from local accounts. Supply a
Developer ID Application identity and a Developer ID provisioning profile for
the exact bundle/team with Endpoint Security approved:

```sh
python3 native.py sign --package /path/to/unsigned --out /path/to/new/signed \
  --profile /path/to/approved.provisionprofile \
  --identity 'Developer ID Application: Organization (TEAMID1234)'
python3 native.py validate --package /path/to/new/signed
```

The signing command embeds `Contents/embedded.provisionprofile`, signs the app
with hardened runtime and a secure timestamp, then checks the Apple-anchored
Developer ID certificate requirements and exact entitlements. Decoding a profile
is **only metadata preflight**: the signed binary must also execute `version
--json` under macOS's normal restricted-entitlement/profile validation.
Failure leaves diagnostic bytes but no valid
package manifest. A fabricated decoded plist cannot satisfy these Apple checks.
Signing and signature validation first require standard enabled SIP, refusing
disabled, custom or unrecognized status. This is a bounded prerequisite for the
OS launch check, not exhaustive host attestation or native workload acceptance.

Validation is read-only: it never signs, submits or staples. Distribution
validation additionally requires both `stapler validate` and `syspolicy_check
distribution`; failure is fatal. Apple's tools and normal host protection must
be present. Successful signing still does not qualify native jail behavior.

## Notarization is a separate explicit action

Only after reviewing the signed candidate, these commands submit to Apple and
then create a separate stapled output. They are not performed by staging,
validation or installation. Configure a notarytool keychain profile separately;
this tooling neither reads passwords nor creates credentials.

```sh
python3 notarize.py submit --package /path/to/signed --out /path/to/new/submission \
  --keychain-profile ukai-notary
python3 notarize.py staple --package /path/to/signed \
  --receipt /path/to/submission/receipt.json --out /path/to/new/stapled
python3 native.py validate --package /path/to/new/stapled --distribution
```

Apple's accepted receipt is bound to the submitted package. Stapling and final
Apple distribution checks operate on the actual copied bundle; the JSON receipt
does not confer trust. Local development signing does not verify the Developer
ID distribution path. A consumer download/archive and its quarantine
behavior still need release qualification on a normally protected clean Mac.

## Per-user installation and recovery

```sh
python3 install.py install --package /path/to/stapled
# Explicit local layout/provenance review only; never a release qualification:
python3 install.py --home /path/to/private/test-home install \
  --package /path/to/unsigned --allow-unsigned
python3 install.py remove
python3 install.py recover
```

The installer places the real app in `~/Applications/Ukai.app` and links
`~/.local/bin/ukai-jail` to its executable. Add `~/.local/bin` to PATH yourself;
shell startup files are not edited. Normal installation requires actual Developer
ID and stapled Apple distribution validation on the staged copy. The explicit
unsigned option accepts only an unsigned candidate, and implies no runtime
authorization.

A persistent per-user advisory lock serializes install, remove and recovery.
Directories, bundle contents and managed records are checked before changes;
unmanaged apps, symlinked installation directories and unrelated command paths
are not replaced. Upgrades retain the previous app until activation succeeds.
Ordinary failures roll back; a killed/interrupted operation leaves a journal and
refuses further changes until `recover` validates and restores its owned bytes
(or finalizes an already committed operation). Modified recovery paths fail
closed for manual inspection. This is process-interruption recovery, not a
claim of power-loss atomicity or protection from a malicious same-user process.

Removal deletes only the recorded app and its matching command symlink. An
unrelated replacement command is preserved. It does not touch credentials,
receipts, projects, operator configuration, `UKAI_DATA_DIR`, or parent directories.
The small lock remains to avoid lock-inode races. No sudo is required or accepted.

## Verification and remaining acceptance

```sh
python3 -m unittest discover -s crates/ukai-jail/dist/macos -p 'test_*.py' -v
```

Synthetic tests cover staging failures, signature/profile authority refusal,
concurrent installer contention, symlink conflicts, upgrades, rollback, interrupted
recovery and removal. They cannot replace an approved ES profile, Developer ID
signing/notarization, protected-host K104, J16 install/upgrade/removal acceptance,
or native credential/workflow implementation.

Apple references:
[provisioning-profile authority](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles),
[Endpoint Security entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client),
[notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow).
