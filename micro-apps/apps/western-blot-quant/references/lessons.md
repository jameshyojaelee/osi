# Lessons Learned: Western Blot Quant

- **Never report an exact fold-change from a saturated band**: Clipped detector pixels underestimate true band intensity; dividing a clipped target by an unclipped housekeeping band can only establish a lower bound (`>=`), and dividing two clipped bands yields no valid bound at all (`refused`).
- **Refuse ambiguous band windows**: Automatically picking the brightest band when two bands fall inside a window silently quantifies non-specific cross-reactivity. Force the user to narrow the window.
- **Do not fabricate `um_per_px = 1`**: Gel imagers often export uncalibrated TIFF/PNG files; report `calibration.status = "refused"` until verified calibration is supplied.
- **Preserve biological units across lanes**: Technical duplicate lanes of the same lysate share a `unitId` and count once in `report.units`.
