# Lessons Learned: Tier C Uv Assay (`tier-c-uv-assay`)

- **Isolate stdout for JSON-RPC framing**: Never call bare `print()` to stdout inside a `py_host.py` adapter; rely on structured dict return values and stderr logging.
- **Match Auto-UI widget types strictly**: Use `"x-osi-widget": "sequence-editor"` only on `"type": "string"`, `"plate-map"` / `"image-roi-lanes"` only on `"type": "object"`, and `"x-osi-vault-path": true` (never `"x-osi-widget": "file"`) for file paths.
- **Enforce `LABSTYLE_STRICT=1` in CI and local tests**: Catch font-floor (`< 7pt`), label overlap, and CVD palette regressions before release by running synthetic ground-truth tests with `LABSTYLE_STRICT=1`.
- **Refuse missing spatial calibration**: Returning `um_per_px: null` with `status: "refused"` prevents silent `1.0` scale contamination across physical assays.
- **Keep synthetic tests fast and self-contained**: Validate exact analytical ground truth from `fixtures/synthetic_input.json` without network calls or donor data.
