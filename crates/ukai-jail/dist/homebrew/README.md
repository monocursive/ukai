# Homebrew Tap Template

[ukai.rb](ukai.rb) is the ready-to-publish Homebrew formula template for
`monocursive/homebrew-tap` (`brew install monocursive/tap/ukai`).

## What it installs

- `ukai` (primary binary)
- `ukai-jail` (compatibility symlink to `ukai`)
- `ukai-vm` (on Apple Silicon macOS source builds)
- Third-party attribution notices in `doc`

## Publishing workflow (manual operator step)

1. Assemble and sign the release candidate with `prepare_release.py` and verify
   all archives and SHA-256 digests.
2. Copy `ukai.rb` into `monocursive/homebrew-tap` as `Formula/ukai.rb` and
   update `version` and `sha256` entries to the signed release coordinates.
3. Audit locally before pushing the tap:
   ```sh
   brew audit --strict --new Formula/ukai.rb
   brew install --build-from-source Formula/ukai.rb
   brew test ukai
   ```
