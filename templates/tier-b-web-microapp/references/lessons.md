# Lessons Learned: Tier B Microapp (`tier-b-microapp`)

- **Never fabricate spatial calibration**: Missing `um_per_px` must surface as `status: "refused"` with `um_per_px: null`. Silently substituting `1.0` corrupts physical measurements across microscopes and scanners.
- **Do not duplicate canonical engine math**: Delegate curve fitting, peak modeling, and inferential statistics to `engineOwner` (`sigcurve`) rather than maintaining forked solvers inside a Tier B micro-app.
- **Keep schemas strictly closed**: Every object in `osi-app.json` and `schemas.json` must declare `"additionalProperties": false`, and `schemas.json` must declare `"allowlistOnly": true`.
- **Use valid `AutoUiRenderer` widget hints**: File paths use `"x-osi-vault-path": true` on `"type": "string"`. Never emit `"x-osi-widget": "file"`, and never attach object widgets (`plate-map`, `image-roi-lanes`) to string properties.
- **Verify offline with synthetic ground truth**: Keep `fixtures/synthetic_input.json` and `tests/synthetic_ground_truth.test.mjs` free of real patient/donor data and assert exact analytical outputs before shipping.
