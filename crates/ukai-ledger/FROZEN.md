# `ukai-ledger` — Frozen (Milestone 2)

`ukai-ledger` is **frozen** at Milestone 2 as part of the Phase 4 single-binary
consolidation:

- Its Milestone 2 schemas (`docs/specs/ledger-v1/`) and unit/integration tests
  remain intact and pass under `cargo test --workspace` and
  `uv run docs/specs/ledger-v1/validate_contract.py`.
- It is excluded from root `Cargo.toml`'s `default-members` and from default
  release binaries (`ukai` / `ukai-jail` + macOS `ukai-vm`).
- Do not add new features or runtime dependencies to `ukai-ledger`; future
  changes are limited to security/build compatibility fixes if needed.
