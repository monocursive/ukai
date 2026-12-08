# Signed release tooling

New developer previews target `monocursive/ukai`, with
`ukai-jail-vVERSION` tags and Linux x86_64/ARM64 packages. The dedicated production
identity is [release.pub](release.pub).
[Linux preview 0.1.0-rc.1](https://github.com/monocursive/ukai/releases/tag/ouro-jail-v0.1.0-rc.1)
was the first public signed developer preview. The first two Linux previews used
`ouro-jail-vVERSION` tags before the rename. The [release coordinates](release.json)
identify the current public version and its exact tag in `jail.version` and
`jail.published_tag`.
See the [publication procedure](../../../docs/RELEASING.md) for the Bash entry
point, native `release-candidate` workflow, and draft/publish verification helper.
The standalone packager below remains useful for local inspection packages.

Build with explicit provenance, then package with an operator-selected key:

```sh
UKAI_BUILD_REVISION=$(git rev-parse HEAD) UKAI_BUILD_DIRTY=true \
  cargo +1.98.1 build --release -p ukai-jail
python3 crates/ukai-jail/dist/package.py \
  --binary target/release/ukai-jail --target x86_64-unknown-linux-gnu \
  --version 0.1.0-rc.1 --out /path/to/artifacts --signing-key /path/to/signing.key
```

Use the actual target triple of the supplied binary. Only the Linux targets in
[release.json](release.json) are packaged: native macOS execution refuses, and
this installer sends macOS hosts to the Ukai VM preview instead. Set `UKAI_BUILD_DIRTY=false`
only for a clean checkout. The release version is part of the archive name. One
invocation signs exactly its own outputs: the manifest covers the archive it
created and the `install.sh` copy it stages beside it, never archives an
earlier run left in the same directory.

Installation requires `minisign`, `tar`, `sha256sum` or `shasum`, and `curl` for HTTPS downloads.
It installs no backend or system packages. Obtain the public key through a trusted
channel; downloading a key beside an archive does not authenticate that archive.

```sh
sh crates/ukai-jail/dist/install.sh \
  --from-dir /path/to/artifacts --public-key 'TRUSTED_MINISIGN_PUBLIC_KEY' \
  --prefix /path/to/bin
```

Use `--base-url https://...` instead of `--from-dir` for published artifacts.
Use `--upgrade` to replace an existing installation without a TTY. The
installer selects the manifest's single archive for the host platform, checks
the signed archive release version against the installed release record, and
refuses a downgrade unless `--allow-downgrade` is given. The signed manifest
covers `install.sh` itself, and the installer refuses to run when it does not
match that signed copy. Failure to verify the signed manifest or archive
checksum preserves the installed binary. The distribution includes the project
license and the [generated third-party notice bundle](THIRD_PARTY_NOTICES.txt).
The [inventory](third-party-notices.json) binds the locked dependency closure,
upstream notice bytes, custom Unicode data attribution and pinned Rust library
notices to the reviewed source inputs. The CA-data license is
CDLA-Permissive-2.0. Linux and native macOS use the same notice bytes; the warm-VM
package includes current host-client notices separately from its guest notices.

Packaging refuses stale lockfile, manifest, target, toolchain, data-attribution,
or notice inputs. The static CI check needs only Python 3.11+:

```sh
python3 crates/ukai-jail/dist/notices.py check
```

After a dependency/toolchain/input change, fetch the locked crates using the
pinned Rust toolchain, regenerate, and review both generated files:

```sh
cargo +1.98.1 fetch --locked
python3 crates/ukai-jail/dist/notices.py generate
python3 crates/ukai-jail/dist/notices.py generate --check
```

Regeneration uses checksum-verified cached crate archives and the union of
normal `ukai-jail` dependency edges for x86_64/ARM64 Linux and ARM64 macOS.
Normal proc-macro dependencies are retained conservatively; dev/build-only
dependencies and ledger-only SQLite are outside this package. Nested notices,
ring's per-source legal headers and referenced authors are retained. The pinned
toolchain's `COPYRIGHT-library.html` is converted to readable body text while
preserving every preformatted upstream notice. Its cross-platform inventory is
retained as provided; named components are not all linked into the three targets,
and this does not claim full license-text coverage for unshipped components.
This tooling preserves available attribution; it is not a legal-compliance
certification. Regeneration uses local Cargo/rustup caches and never changes the
lockfile, Rust pin, runtime source or host security policy.

`ukai-jail.release` records the installed release coordinate and binary digest;
the installer refuses a record that no longer matches the binary. Reinstall
with `--upgrade --allow-downgrade` to recover from an interrupted replacement
or a manual binary change, using the authenticated release. The Cargo
package version alone cannot distinguish RC releases. Older installations
without this record use the binary's reported version. Prerelease comparison
follows SemVer identifier ordering, including numeric RC identifiers.

The [2026-09-30 fresh-VM onboarding report](../../../docs/benchmarks/jail/onboarding-2026-09-30.md)
records signed non-TTY installation, contained `true`, a real OpenCode run and
corruption/upgrade checks on a clean Ubuntu 26.04 VM without Rust. The tested
reference-built GNU artifact refuses on Ubuntu 22.04 (glibc mismatch), and
stock Ubuntu 24.04's bubblewrap namespace setup fails under its default policy;
the report retains those limits. Public releases and production signing remain
operator choices.

Run the installer regression with an ephemeral test key:

```sh
python3 crates/ukai-jail/dist/test_install.py target/release/ukai-jail
```

## Prepare the Linux release candidate

The selected destination is `monocursive/ukai`, initially Linux x86_64 and
ARM64. Preparation produces local files and never creates a GitHub release.
A Homebrew tap and native macOS execution are outside this first distribution.

Build the same clean commit on each native host with the pinned Rust toolchain.
Set `UKAI_BUILD_REVISION` to that commit and `UKAI_BUILD_DIRTY=false` only after
checking the checkout. Run the applicable native validation before staging.
The `stage` command executes the supplied binary's `version --json`, checks its
ELF architecture and requires the named clean, optimized build-input digest:

```sh
python3 crates/ukai-jail/dist/prepare_release.py stage \
  --binary target/release/ukai-jail --target x86_64-unknown-linux-gnu \
  --revision "$TESTED_REVISION" --inputs "$TESTED_INPUTS" \
  --version 0.1.0-rc.1 --out /private/stage-x86
# On the Pi, use --target aarch64-unknown-linux-gnu and a separate output directory.
```

The staged archive name carries that release version, and assembly refuses
artifacts staged for a different one.
Already pinned Linux archives and Mac disk images keep their original hashes.
Reusing a version with changed archive bytes refuses before assembly creates
the candidate or signs anything; choose a new release version.

Copy the two staged directories to the release operator's machine. Archive
bytes are deterministic across source-file timestamps and locations. Assembly
requires exactly one artifact per architecture, staged for the release version
being assembled, and verifies archive contents, native build records, source
inputs, binary hashes and exact reviewed notice bytes before preparing a draft.
The targets a version ships are `release_targets(version)`: every Linux target
for a preview, and for a stable release x86_64 plus ARM64 once
`arm64_stable_version` in [release.json](release.json) names the first stable
release with an ARM64 archive. That coordinate, `arm64_stable_host` and the
two-target `publication_scope` are set together, or none of them is. A stable
plan's `support` names the qualified configuration of each target it ships.
Stable 0.1.0 was published for x86_64 alone and keeps its original scope. The
release-candidate workflow and the publisher require a recorded tested freeze
for each native target.
Draft creation and publication also compare both installer scripts with the candidate checkout. The signed manifest covers
both archives, `install.sh`, the public `bootstrap.sh`, release notes and plan:

```sh
python3 crates/ukai-jail/dist/prepare_release.py assemble \
  --stage /private/stage-x86 --stage /private/stage-arm \
  --revision "$TESTED_REVISION" --inputs "$TESTED_INPUTS" \
  --version 0.1.0-rc.1 --out /private/release-candidate
```

`0.1.0-rc.1` is the first published preview coordinate. For a new candidate, the resulting
`release-plan.json` records the repository, proposed tag, commit, hashes and
remaining publication blockers. `RELEASE_NOTES.md` preserves the current host
and agent-compatibility limits. Native artifact records are builder attestations;
review the trusted build environment and its conformance evidence before signing.

For signed assembly, use a fresh output directory and add `--signing-key` with
the operator's private key path and `--public-key` with the independently trusted
public key. Assembly verifies its own signature before reporting success. It
never generates, uploads or stores a private key. The production key, custody,
backup and trusted public-key distribution must be chosen by the operator.

Before publication, review the exact candidate, its validation record and host
support notes. Then create a draft release in the selected repository using the
plan's exact commit and proposed tag with `publish_release.py draft`, and verify
installation from its checked assets. `publish_release.py publish` rechecks CI,
the tested freeze, tag and every remote asset before public publication, then
checks unauthenticated downloads. GitHub's [release procedure](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)
describes the distinction between saving a draft and publishing it.

```sh
python3 -m unittest discover -s crates/ukai-jail/dist -p test_release.py
```

These tests include real ephemeral signatures, wrong-key rejection, archive and
binary tampering, architecture/build mismatch, missing/duplicate targets and
archive reproducibility; the installer regression covers per-invocation
manifest coverage, installer tampering, downgrade refusal and corrupt
archive/signature rejection. They do not establish public release availability.

The Pi host used for ARM64 validation lacks memory cgroups. Its default `build`
profile requires a memory ceiling and refuses before execution; `tool` and
`agent` validation must not be presented as support for that profile.

## Additional local packaging templates

- **Installer alias:** Both the root `install.sh` and `crates/ukai-jail/dist/install.sh`
  maintain a `ukai -> ukai-jail` symlink beside the installed binary so `ukai`
  works immediately alongside the `ukai-jail` compatibility name.
- **Homebrew tap:** Ready-to-publish formula template in
  [homebrew/ukai.rb](homebrew/ukai.rb) ([homebrew/README.md](homebrew/README.md)).
- **Debian / Ubuntu `.deb`:** Local package builder in
  [deb/build_deb.sh](deb/build_deb.sh) ([deb/README.md](deb/README.md)) installing
  `/usr/bin/ukai`, `/usr/bin/ukai-jail -> ukai`, optional `/usr/libexec/ukai/bwrap`,
  and the scoped Ubuntu 24.04/26.04 AppArmor profile `/etc/apparmor.d/ukai-bwrap`.
