# Method: Tier B Microapp (`tier-b-microapp`)

## Pipeline

1. **Input Ingestion & Schema Gate**:
   - Inputs are confined to the active workspace / Vault root via `resolveWorkspacePath`.
   - Accepted formats are structured JSON (`series: [{ x, y }, ...]`) and two-column CSV (`x,y`).
   - Non-finite values (`NaN`, `Infinity`) are rejected immediately rather than silently coerced.
2. **Spatial Calibration Contract (`um_per_px`)**:
   - When `um_per_px` is supplied as a strictly positive finite number, calibration is recorded as `{ "status": "measured", "um_per_px": <value> }`.
   - When `um_per_px` is omitted, calibration is recorded as `{ "status": "refused", "um_per_px": null }` — never defaulted to `1.0`.
3. **Deterministic Summary & Engine Delegation (`sigcurve`)**:
   - Computes exact deterministic summary statistics (`n_points`, arithmetic `mean_y`, sample `sd_y` using Bessel's correction `n - 1`, and `cv_percent`).
   - Any downstream nonlinear curve fitting or inferential hypothesis testing is delegated to `engineOwner` (`sigcurve`) with confirmed `design.v1` unit structure.
4. **Visual & Privacy Standards**:
   - Default categorical palette is locked to `okabe-ito` (control `#9E9E9E`).
   - Default privacy floor is `summary_only` (zero raw pixel egress).
