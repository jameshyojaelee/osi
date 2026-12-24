---
name: elisalab
description: Plate-oriented ELISA assay workflow (blank subtraction, dilution accounting, CV and recovery QC) delegating 4PL/5PL curve fitting and unknown interpolation to SigCurve.
---

# ElisaLab

Use `elisalab` to process plate-reader absorbance/fluorescence exports against a canonical `osi.plate/1` map while delegating all nonlinear regression and unknown interpolation to **SigCurve** (`engineOwner: "sigcurve"`).

## Capabilities

- `elisalab.prepare_assay`: Validates plate map and readings, subtracts measured blank wells, builds a deterministic `osi-engine-plan.v1` invoking `sigcurve.import_file`, `sigcurve.fit_curve`, and `sigcurve.interpolate_unknowns`.
- `elisalab.finish_assay`: Verifies `planSha256` against the returned SigCurve results, checks convergence/ambiguity, enforces standard-curve range bounds, evaluates back-calculated standard recovery and replicate CV, and writes `report.json` + `concentrations.csv` (`osi.table/1`).

## Engine Delegation

- **Owning engine**: `sigcurve` (`sigcurve.import_file`, `sigcurve.fit_curve`, `sigcurve.interpolate_unknowns`).
- Zero nonlinear regression or curve interpolation code lives in `elisalab`.

## Invariants

- Samples above the highest standard or below the lowest standard are reported as bounded quantities (`>=` / `<=`), never silently extrapolated.
- Non-convergent or ambiguous fits refuse all sample concentrations (`status: "refused"`).
- Biological unit summaries (`perUnit`) preserve `unitId` so duplicate wells and serial dilutions never inflate `n`.
- Privacy floor: `summary_only`.
