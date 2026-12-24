---
name: western-blot-quant
description: Guided western blot densitometry workflow (lane assignment, housekeeping/total-protein normalization, clipped-pixel bound propagation) delegating band measurement and normalization to Pixelogy.
---

# Western Blot Quant

Use `western-blot-quant` to structure lane assignments, target/normalizer band windows, spatial calibration status (`um_per_px`), and clipped-pixel bound propagation while delegating image inspection, band quantification, and blot normalization to **Pixelogy** (`engineOwner: "pixelogy"`).

## Capabilities

- `western-blot-quant.prepare_bands`: Validates lane metadata and pixel windows and emits a Pixelogy plan calling `pixelogy.inspect_image` and `pixelogy.quantify_bands`.
- `western-blot-quant.prepare_normalization`: Selects the unique band inside each lane's target and normalizer windows, records `um_per_px` calibration status, marks saturated bands as lower bounds, and emits a `pixelogy.normalize_blot` plan.
- `western-blot-quant.finish_blot`: Combines Pixelogy normalized ratios with rigorous bound-direction arithmetic (`ratioLimit`) and writes `report.json` + `blot-quant.csv` (`osi.table/1`).

## Engine Delegation

- **Owning engine**: `pixelogy` (`pixelogy.inspect_image`, `pixelogy.quantify_bands`, `pixelogy.normalize_blot`).

## Invariants

- Missing `um_per_px` calibration is recorded as `{ status: "refused", umPerPx: null }` — never defaulted to `1.0`.
- Any band with `saturatedPixels > 0` becomes a lower bound (`>=`). Clipped target / unclipped normalizer → `>=` ratio; unclipped target / clipped normalizer → `<=` ratio; both clipped → `refused` (indeterminate direction).
- Ambiguous windows (0 or >1 detected bands in a lane window) are refused rather than guessed.
- Every sample lane requires an explicit biological `unitId` and `condition`.
- Privacy floor: `summary_only`.
