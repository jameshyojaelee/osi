# OpenScienceInfra

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

OpenScienceInfra (OSI) connects open-source lab apps so they can share files, record what was run, and take requests from an AI assistant such as Claude or Codex. Your files stay on your computer unless you approve sending them. By default, the assistant gets numeric summaries and random file handles, never image pixels.

This repository holds the `openscienceinfra` command, its MCP server, and the libraries behind them. To use the apps, start at [openscienceinfra.com](https://openscienceinfra.com).

| App | Use it for |
|---|---|
| [pStash](https://github.com/jameshyojaelee/pStash) | Plasmid design and cloning |
| [FlowCyto](https://github.com/jameshyojaelee/FlowCyto) | Flow cytometry |
| [Pixelogy](https://github.com/jameshyojaelee/Pixelogy) | Bio-image analysis |
| [CytoCount](https://github.com/jameshyojaelee/CytoCount) | Cell counting and viability |
| [BondSmith](https://github.com/jameshyojaelee/BondSmith) | Chemical drawing and 1D/2D NMR |
| [SigCurve](https://github.com/jameshyojaelee/SigCurve) | Statistics, curve fitting and graphs |
| [FigSmith](https://github.com/jameshyojaelee/FigSmith) | Scientific figures and animations |
| [lab-skills](https://github.com/jameshyojaelee/lab-skills) | Gel, qPCR, TapeStation and Countess scripts |

## Quick start

Build from source with Rust 1.85 or newer. If `cargo` is not found, add `~/.cargo/bin` to your `PATH`.

```bash
git clone https://github.com/jameshyojaelee/osi.git
cd osi
cargo build --release -p osi-cli

./target/release/openscienceinfra doctor             # check runtimes, vault and AI clients
./target/release/openscienceinfra vault init --project liver-study
./target/release/openscienceinfra connect --dry-run  # preview AI client changes
./target/release/openscienceinfra connect            # register the MCP server
```

The commands below assume `openscienceinfra` is on your `PATH`. Run them from the cloned folder, or set `OSI_REPO_ROOT` to it. Add `--help` to any command to see its options.

## Your data

Projects live in `~/OSI-Vault/<project>/`; set `OSI_VAULT_ROOT` to use another folder. Each project has folders for raw data, plasmids, cytometry, imaging, cell counts, chemistry, statistics and figures. Files up to 25 MiB are copied in, and larger ones are referenced.

`Ledger/attempts.jsonl` records every attempt, including refusals. Its entries are hash-chained, so keep `.attempts.head` with it when you copy a project. Someone who can replace both files can rebuild the chain.

## Safety rules

- A missing or invalid privacy policy switches the project to `strict_offline`. Slides and clinical images (`.svs`, `.scn`, `.ndpi`, `.mrxs`, `.dcm`, `.qptiff`) also stay `strict_offline` until classified.
- Sharing a thumbnail requires approval for that exact image. Thumbnails are at most 512 px.
- Measurements in physical units need a pixel size (`um_per_px`). OSI refuses missing or conflicting values.
- Statistical tests need a study design you have confirmed. Technical replicates do not add to *n*.
- Changing or sending data requires a plan and a single-use approval.

## Recipes

An `osi.yaml` recipe lists the inputs, app versions and steps of an analysis so you can rerun it. This [test recipe](evals/workflows/wf4_spatial_roundtrip/input/osi.yaml) shows the format. It will not run as is, because its `spatial` app is not included.

```bash
openscienceinfra recipe check osi.yaml --locked
openscienceinfra recipe export osi.yaml --target slurm   # or cli, python
openscienceinfra recipe run osi.yaml --offline --locked
openscienceinfra recipe pull <folder>                    # bring cluster outputs into the vault
```

Quote IDs such as `"NO"`, `"007"` and `"1E5"`, which YAML versions read differently. SLURM exports leave out desktop-only steps and list them. Pulled images start blinded and without a scale.

## Installing apps from the registry

```bash
openscienceinfra store list
openscienceinfra store diff-permissions <app>
openscienceinfra store install <app>
openscienceinfra store rollback <app>
```

The store reads a signed registry, publisher keys and downloads from `~/.osi/`. If an upgrade asks for more access, the install stops until you pass `--consent` with the hash printed by `diff-permissions`. OSI verifies signed targets, but does not implement full TUF key rotation.

## For developers

The contracts are JSON Schemas in [`schemas/`](schemas). App adapters are in [`packs/`](packs), and [`templates/`](templates) has starting points for web and Python apps. `openscienceinfra new <slug>` scaffolds an app.

Run the core tests with `cargo test -p osi-core`. You can also use the vault and ledger from Rust:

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

## License

MIT. See [LICENSE](LICENSE). Report security problems as described in [SECURITY.md](SECURITY.md).
