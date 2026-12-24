# MCP Apps widgets

Interactive views that an MCP Apps host shows next to an `osi_open_gui` result. `osi-cli` embeds the
pages in `widgets/` and serves them through `resources/list` and `resources/read`.

A host picks the page from the tool's entry in `tools/list`, before it knows which studio will answer. That
entry names `ui://osi/studio-viewer`, which holds all five views and shows the one that the result names. The
five pages below also work on their own, and each result names its page in `_meta.ui.resourceUri`.

| Resource | Shows |
| --- | --- |
| `ui://pixelogy/histology-inspector` | Nuclear OD thresholds, 0/1+/2+/3+ tiers, H-score |
| `ui://pixelogy/batch-contact-sheet` | Blinded triage: accept (A), flag (F), exclude with a reason (X) |
| `ui://cytocount/slide-reviewer` | Live and dead markers, Poisson CV, 95% CI, viability, cells per mL |
| `ui://cytocount/fl-gating-studio` | Fluorescence gates, spillover, percent positive, co-expression |
| `ui://sigcurve/curve-inspector` | 4PL or 5PL curve, residuals, point exclusion preview |
| `ui://osi/studio-viewer` | Any of the above, by `widget.kind`, `_meta.ui.widgetKind` or `widget.uri`. All that are given must agree |

## Change a widget

Edit `src/`, then rebuild the pages and commit both:

```sh
node mcp-apps/build.mjs
node --test mcp-apps/tests/widgets.test.mjs
cargo test -p osi-cli --test mcp_apps
```

## Give a widget its data

The `target` of `osi_open_gui` is a vault path, a `vault://` reference or a run ID. The server reads the opened
JSON file, or `contact-sheet.json` or `osi-run.json` in the opened folder. If the run file has no rows, it uses
another JSON file of the folder, but only if exactly one has something to show.

A run ID is looked up in the JSON files of the vault, and so is a `vault://artifact/<hash>.json` reference. If two
runs or files match, the call is refused. `osi_run` does not save its result in the vault, so the run ID that it
returns opens nothing until the studio or a recipe has saved the run.

It understands these files as their studios write them:

| File | View |
| --- | --- |
| `contact-sheet.json` from `recipe pull` | Contact sheet |
| SigCurve workspace (`.sigcurve.json`) or `fit_curve` result, 4PL and 5PL | Curve. `step` can name an analysis; without it, the first fit is shown |
| Pixelogy IHC report (`v2 pathology --assay ihc`), Ki-67 and ER/PR | Histology, with movable thresholds |
| Pixelogy histology report (`quantify --mode histology --stain hdab`) | Histology, saved tier counts only |
| CytoCount slide result, or a recipe step with its metrics | Slide, saved totals only |

CytoCount results have no cell positions so far. The slide view shows markers if a file has `cells` or `markers`
with `x`, `y` and `live` or `viable`, but no studio is known to write them. Without an engine, the CytoCount
adapter makes up its counts (`"mode": "stub"`), and the view then says `SIMULATED`. The broker drops that field
from run results, so the view cannot tell for a saved recipe step.

Any other file can bring its rows under `data.widget`, which comes first:

| View | `data.widget` |
| --- | --- |
| Histology | `width`, `height`, `cells: [[x, y, od]]`, `compartment: "nuclear"`, optional `thresholds: [1+, 2+, 3+]`. Membrane stains are refused: their tiers need staining completeness |
| Slide | `width`, `height`, `viabilityAvailable`, `markers: [[x, y, live]]`, optional `chamberDepthMm`, `dilutionFactor` |
| Gating | `events: [[ch1, ch2, …]]` (1 to 4 channels, raw intensities before compensation) or `histograms: [{min, max, counts}]` with 32 counts, optional `channels`, `thresholds`, `spillover[target][source]` |
| Curve | `model` (`4pl`, `5pl`), `params: {bottom, top, logEC50, hillSlope, s}`, `points: [[x, y, excluded]]`, `xScale` (`log10`, `linear`) |

Positions are in image pixels. The scale comes from the run's `calibration`, or from Pixelogy's `um_per_px` if its
`calibration_source` is one that Pixelogy uses for a measured scale. Without one, the view says `UNCALIBRATED`
and leaves out concentrations and densities.

Cells per mL use the whole image area, not CytoCount's selected grid squares. Curve statistics are unweighted.

## Privacy

- The server copies only numbers and fixed codes. Names, paths, conditions, notes and pixels stay in the vault.
  A host may still pass a view the `target` that the assistant typed. Views never show it.
- Unknown metric names become `metric_01`, `metric_02` and so on. Channel names other than common dyes become `Ch 1`, `Ch 2`.
- A result with a malformed row, or with more than 2,000 rows or 500 items, is refused whole. A partial set would bias the counts.
  If the file also has its own totals, those are shown in place of too many rows.
- HER2 and PD-L1 results get no tiers and no scores, also if only a file or folder name shows the stain.
- A file that names a clinical slide (`.svs`, `.ndpi` and so on) needs an attested local model, like the slide itself.
- The desktop link carries a run ID and an `inputId`, which the vault's job store resolves for one hour.
- Widgets change nothing in the study. They hand a proposal to the assistant with `ui/update-model-context`.
