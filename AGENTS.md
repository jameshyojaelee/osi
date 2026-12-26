# OpenScienceInfra Agent & Developer Fast-Tooling Guide

## Fast Code Search
- **NEVER run `grep -rn` across the repo root** (crawls `target/` and `node_modules/`).
- **ALWAYS use `git grep`**:
  ```bash
  git grep -n "pattern" -- crates/ conformance/ evals/ schemas/
  ```

## Fast Rust Builds & Tests
- `Cargo.toml` configures `[profile.dev] debug = "line-tables-only"` and `[profile.dev.package."*"] opt-level = 2, debug = 0` so cryptographic (`ed25519-dalek`, `sha2`) and schema validation (`jsonschema`) dependencies run optimized in `cargo test` while keeping `target/` compact.
- Target the edited crate first (`cargo test -p osi-core`, `cargo test -p osi-supervisor`) before running `cargo test --workspace`.
