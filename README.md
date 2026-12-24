# OpenScienceInfra

OpenScienceInfra connects studio apps through shared contracts, a local vault and an agent-facing broker. The default privacy tier returns numeric summaries and opaque handles. The attempt ledger records results and refusals.

## Workspace

| Part | Purpose |
|---|---|
| `schemas/` | Seven JSON Schemas (Draft 2020-12) |
| `crates/osi-core` | Contracts, vault, ledger, privacy, handoffs and recipes for desktop and iOS |
| `shims/`, `packs/` | Node and Python worker hosts and studio adapters |
| `crates/osi-platform-core` | Vault facade, ELN and Ollama proxy, AI client installer, permission diffs. No GUI dependencies |
| `crates/osi-supervisor` | Desktop child processes, durable jobs, approvals, app store and the three app lanes |
| `crates/osi-cli` | The `openscienceinfra` command and MCP server |
| `crates/tauri-plugin-osi` | Tauri v2 bridge to the vault |
| `crates/tauri-plugin-osi-store` | Tauri v2 bridge to the app store, the proxy and the AI client installer (desktop) |
| `conformance/`, `evals/` | Admission tests, workflows and routing benchmarks |

## Quickstart

Needs Rust 1.85 or newer. If `cargo` is not found, add `~/.cargo/bin` to your `PATH`.

```bash
cargo test -p osi-core
cargo test -p osi-core -- --ignored   # runs the separate pack schema check
```

```rust
use osi_core::{envelope::Calibration, ledger::{Attempt, AttemptStatus, Ledger}, vault::Vault};
use serde_json::json;

# let dir = tempfile::tempdir().unwrap();
# let vault_root = dir.path();
let project = Vault::new(vault_root)?.init_project("liver-study")?;

// A missing scale is refused. It never becomes 1.0.
let scale = Calibration::from_units(None, None)?;
assert!(scale.require_measured().is_err());

let ledger = Ledger::new(project.root());
ledger.append(&Attempt::new("pixelogy", "segment_cells", &json!({}), AttemptStatus::Refused)?)?;
assert_eq!(ledger.generate_methods_summary()?.executed_analyses, 0);
# Ok::<(), osi_core::OsiError>(())
```

## Defaults

| Rule | Value |
|---|---|
| Vault | `~/OSI-Vault`, or `OSI_VAULT_ROOT`. Never `~/Documents` on desktop. Tests must use a temporary folder |
| Privacy | `summary_only`: numbers and random handles, no pixels. A missing or invalid policy file means `strict_offline` |
| Thumbnails | At most 512 px, re-encoded, scanned, and approved for that exact image hash |
| Slides and clinical images | `.svs .scn .ndpi .mrxs .dcm .qptiff` are `strict_offline` until classified |
| Spatial scale | `um_per_px`. Conflicting or missing values are refused |
| Statistics | A user-confirmed `design.v1` is required before inference. Technical replicates do not add to *n* |
| Palette | `okabe-ito`, text at least 7 pt |
| Hashes | RFC 8785 canonical JSON, then SHA-256 |
| Repeated errors | The third identical failure in a row returns `STOP_AND_ASK` |

### Registry verification

`Registry::verify` checks the signed targets, expiry and the local checkpoint at the path supplied by the host (normally `~/.osi/registry.state.json`). The checkpoint stores the targets version and SHA-256 digest. A lower version, changed content at the same version, or a malformed checkpoint stops verification. Keep the checkpoint when updating the catalog.

Rust deserialization accepts `TUF_VERIFICATION_FAILED` as an alias. The closed `error.v1` schema and serialized errors use `SIGNATURE_VERIFICATION_FAILED`. This version verifies signed targets only. It does not implement full TUF key rotation.

## Vault

```text
~/OSI-Vault/<project>/
├── osi.yaml                    recipe
├── Raw/<batch>/osi-refs.json   copies up to 25 MiB, references above that
├── Plasmids/ Cytometry/ Imaging/ CellCounts/ Chemistry/ Stats/ Figures/
├── Reviews/<artifact>/<uuid>.json
├── Ledger/attempts.jsonl       hash-chained, one line per attempt
├── Handoff/<uuid>/             envelope.json, payload/, receipts/
└── .osi/                       disposable state, never readable through the vault
```

The flat iOS layout, with studio folders directly under the vault root, also resolves.

The ledger verifies each entry and checks the last synced hash against `Ledger/.attempts.head`. Keep that file when copying the ledger. A writer who can replace both files can rebuild the chain.

## Figures

`svg_firewall` rebuilds an SVG from an allowlist. Scripts, links, external files, metadata and entities never pass. Features it cannot keep, such as `<filter>` or `<mask>`, are listed in `droppedVisuals`, and a handoff refuses such a figure instead of changing how it looks. Figures with embedded pixels must use `osi.panel.svg-raster/1`.

## Recipes

```yaml
osi: 1
project: { id: "kras-knockdown", title: "KRAS knockdown" }
samples: "samples.csv"
engines: { imager: "0.2.0", stats: "0.3.2" }
inputs:
  images: { type: "osi.image/1", refs: "Raw/batch1/osi-refs.json" }
steps:
  - id: "nuclei"
    op: "imager.batch/1"
    foreach: "images"
    in: { image: "inputs.images" }
    with: { mode: "segment" }
    out: { per_image: "osi.records/1" }
    resources: { shards: 8, cpus: 8, mem_gb: 32, time_min: 30 }
  - id: "fit"
    op: "stats.nested/1"
    in: { table: "nuclei.per_image" }
    native: { path: "Stats/template.json", sha256: null }
    out: { plot: "osi.figure.panel/1" }
outputs: ["fit.plot"]
```

- **Quote IDs.** YAML versions disagree on `NO`, `007`, `1E5` and `12:30`, so those are errors unless quoted. Anchors, tags and duplicate keys are errors too.
- **References** are `inputs.<name>`, `samples` or `<step>.<port>`. `foreach` names one of the step's inputs.
- **`op`** is a pack capability ID plus `/1`. Unknown tools, version pins that do not match, and tools that write or send data are refused.
- **`native`** points to an app's own recipe. It is refused unless the tool declares `replaysNative: true`.
- **`sha256: null`** marks a draft. It parses, but fails `recipe check`, `--locked` and export.

`Recipe::compile` writes `compiled/run.sh`, `compiled/run.py`, or `compiled/submit.sh` with one `.sbatch` file per step. SLURM exports leave out `where: desktop` steps and list them. Scripts stop if `osi.yaml` changed after export, and use `OSI_BIN` when set.

### Runner contract

Compiled scripts call only these commands, so `osi-cli` must provide them:

```text
openscienceinfra recipe check osi.yaml --locked
openscienceinfra recipe run osi.yaml --offline --locked --step=<id> [--shard=<index>/<count>]
```

They run from the project folder, with `OSI_VAULT_ROOT` set to its real path. `--step` runs one step through the broker. For that step, a runner must honour each of these or refuse with an error. Skipping one silently gives a wrong result that looks fine:

- **`native`:** pass the locked file to the tool, never the tool's defaults.
- **Bindings:** resolve recipe inputs, `samples` and the outputs of earlier steps.
- **`foreach`:** make one call per item.
- **`--shard`:** process only this share of the items. It is zero-based, present for every `foreach` step, and overrides scheduler variables.
- **Design:** inferential tools still need a confirmed `design.v1`.

Exit 0 covers `ok` and `qc_flagged`, so one flagged image does not cancel a SLURM array.

## CLI and MCP

`openscienceinfra <command>`: `mcp`, `job-run`, `inspect`, `find`, `run`, `act`, `vault`, `recipe`, `store`, `connect`, `doctor`, `verify`, `new`.

The MCP server exposes eight tools. Only tools declared in `packs/<app>/schemas.json` can be called.

| Tool | Purpose |
|---|---|
| `osi_inspect` | Identify files and return an opaque input handle |
| `osi_find` | Find a tool, with its schema and an example |
| `osi_run` | Read or compute, and record the attempt |
| `osi_act` | Change or send data, after a plan and a single-use approval |
| `osi_job` | Follow or cancel long jobs |
| `osi_vault` | Read vault summaries, provenance and handoffs |
| `osi_open_gui` | Open a result in its app |
| `osi_install` | Install a signed, hash-checked app bundle. Upgrades that ask for more access are left to the user |

`recipe pull <folder>` copies cluster outputs into the vault and writes `contact-sheet.json` next to them. It lists each file with its SHA-256, its size and a neutral label. Everything starts blinded, images start without a scale, and every pull gets new IDs. Numbers in `<name>.osi.json`, or under a file's name in `metrics.json`, are shown with that file.

## Installing apps

```text
openscienceinfra store list
openscienceinfra store diff-permissions <app> [--version <v>]
openscienceinfra store install <app> [--version <v>] [--consent <diffSha256>]
openscienceinfra store rollback <app>
```

The signed registry, the pinned keys and the downloads are read from `~/.osi/` (`registry.v2.json`, `trusted_keys.json`, `cache/<app>/<version>/`). An upgrade that adds vault access, a network host, child processes or a weaker privacy floor is refused until `--consent` names exactly that change.

| Lane | Apps | How they run |
|---|---|---|
| 1 | Web and WASM | Static files over `osiapp://<app>/`, each in its own window and storage profile. Nothing per app is compiled into the host |
| 2 | Native sidecars | Own process on a Unix socket, with mutual HMAC, length-framed JSON-RPC, deadlines and bounded restarts |
| 3 | Python | An environment that `uv` builds from a hashed lock, without building any package from source |

An app without its own interface gets a form built from its `osi-app.json`.

## License

MIT. See [LICENSE](LICENSE).
