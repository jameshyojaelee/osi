# Method: ElisaLab Plate Assay Workflow

## Pipeline

1. **Input Validation & Blank Subtraction**: Every non-empty well in `osi.plate/1` must have a reader value. Clipped blank wells are rejected immediately. When blank wells exist, their arithmetic mean is subtracted from standard and unknown signals; when absent, blank subtraction is skipped and logged as `missing_evidence`.
2. **Engine Plan Construction (`sigcurve`)**:
   - Unclipped standards are serialized as one row per well (`log10_concentration,signal`) so SigCurve treats duplicate wells as replicate observations rather than separate curves.
   - `sigcurve.fit_curve` fits either `log_agonist_4pl` (≥ 5 distinct concentrations) or `asymmetric_5pl` (≥ 6 distinct concentrations) with user-selected weighting (`none`, `1/Y`, `1/Y2`).
   - `sigcurve.interpolate_unknowns` (`direction: "x_from_y"`) interpolates all in-range standards (for back-calculation recovery) and unknowns.
3. **Bounds, Dilution Accounting, & QC**:
   - In-range unknowns are back-transformed (`10^log10_conc`) and scaled by `dilutionFactor`.
   - Clipped or extrapolated signals become explicit `bound` quantities (`>= topStandard * dilutionFactor` or `<= bottomStandard * dilutionFactor`).
   - Back-calculated standard recoveries outside 80–120% and replicate CVs above `maxCvPercent` (default 20%) are flagged in `checks`.
   - `perUnit` aggregates per biological `(unitId, condition)` using in-range dilutions only when available.
