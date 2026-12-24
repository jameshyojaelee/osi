# Method: Plate-Driven Absolute qPCR Quantification

## Pipeline

1. **Plate-to-Config Translation (`prepareQpcr`)**:
   - Reads an `osi.plate/1` document, verifying ≥ 3 standard levels with unit `copies/well` and at least one sample well.
   - Maps `blank` wells to `NTC` controls, `control_neg` groups to named negative controls, and optional `single_bead` / `bulk` metadata into a strict JSON-as-YAML config file under `Stats/.../qpcr.yaml`.
   - Emits an `osi-engine-plan.v1` invoking `lab-skills.qpcr_quant` with `{ config, export, outdir, no_plots }`.
2. **Result Ingestion & Bounds (`finishQpcr`)**:
   - Validates `planSha256`, standard curve summary (`slope`, `intercept`, `r2`, `efficiency`, `range_copies`), and every sample well in `wells.csv`.
   - Classifies each well's copy number:
     - `Ct === null` or `copies === null` → `bound("<=", lowestStandard)` (non-amplified upper limit).
     - `melt_status === "fail"` → `refused("copies", "a melt peak at the product Tm")`.
     - `copies > high` → `bound(">=", high)` and `copies < low` → `bound("<=", low)`.
     - Otherwise → `measured(copies, "copies")`.
   - Excludes single-bead groups from technical-replicate pooling, preserves `unitId` and `dilutionFactor` on bulk/standard groups, and passes through engine bead metrics (`copies_per_bead_median`, `beads_per_well_lambda`, `copies_per_bead_mean`) with their native `measured` / `bound` / `refused` status.
   - Preserves all engine QC checks (`import_error` maps to `missing_evidence`, never `pass`).
