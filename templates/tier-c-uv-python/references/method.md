# Method: Tier C Uv Assay (`tier-c-uv-assay`)

## Pipeline

1. **Workspace-Confined Input Parsing**:
   - Reads structured JSON (`series: [{ x, y }, ...]`) or two-column CSV (`x,y`) through `ctx["resolve_path"]` so paths never escape the Vault/workspace root.
   - Rejects non-finite floating-point entries (`NaN`, `inf`, `-inf`) before statistical aggregation.
2. **Optional Sequence Audit (`sequence-editor`)**:
   - When `inline_sequence` is supplied, strips FASTA headers, normalizes to uppercase DNA/RNA bases (`A`, `C`, `G`, `T`, `U`, `N`), rejects invalid symbols, and computes exact `gc_fraction`.
3. **Deterministic Metrics & Spatial Calibration (`um_per_px`)**:
   - Computes `n_points`, arithmetic `mean_y`, sample `sd_y` (`n - 1` denominator), and `cv_percent`.
   - Reports `{ "status": "measured", "um_per_px": <value> }` when strictly positive `um_per_px` is supplied; otherwise `{ "status": "refused", "um_per_px": null }` (never defaulted to `1.0`).
4. **Publication Standards (`osi-standards` / `LABSTYLE_STRICT=1`)**:
   - Enforces `LABSTYLE_STRICT=1` in the `py_host.py` entrypoint and tests, using the `okabe-ito` palette and `envelope.v1` structured outputs.
