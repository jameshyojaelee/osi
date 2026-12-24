---
name: tier-c-uv-assay
description: Tier C uv-python scientific assay pipeline enforcing closed schemas, Auto-UI widget hints, LABSTYLE_STRICT=1 figure gates, okabe-ito palette, and um_per_px calibration checks.
---

# Tier C Uv Assay (`tier-c-uv-assay`)

- **Tier:** C
- **Discipline:** biology
- **Engine Owner:** `tier-c-uv-assay`
- **Runtime:** `uv-python` (`shims/py_host.py` + `adapter.py`)
- **Privacy Floor:** `summary_only` (zero raw pixels by default; `~/OSI-Vault` desktop root)
- **Calibration Unit:** `um_per_px` (refuse when missing; never default to `1.0`)
- **Default Palette:** `okabe-ito` (`LABSTYLE_STRICT=1` via `osi-standards`)

## Capabilities

- `tier-c-uv-assay.analyze`: Runs deterministic offline assay QC over JSON/CSV inputs and optional DNA/RNA sequences, enforcing `um_per_px` calibration refusal, `LABSTYLE_STRICT=1`, and closed JSON schemas.

## Non-Negotiable Rules

1. Run all plotting and figure checks under `LABSTYLE_STRICT=1` with `osi-standards` (`okabe-ito` palette, `>= 7pt` font floor).
2. Require confirmed `design.v1` (`source: "user_confirmed"`) before computing inferential p-values across biological units.
3. Keep `osi-app.json` and `schemas.json` strictly closed (`additionalProperties: false`, `allowlistOnly: true`) with valid `AutoUiRenderer` widget hints (`plate-map`, `image-roi-lanes`, `sequence-editor`).
4. Return `calibration: { "status": "refused", "um_per_px": null }` whenever spatial scale is omitted — never default to `1.0`.
5. Validate offline with `LABSTYLE_STRICT=1 python3 -m unittest discover -s tests` (or `uv run pytest`) and `openscienceinfra verify --app .`.

## References

- Method specification: [references/method.md](references/method.md)
- Lessons learned & QC guardrails: [references/lessons.md](references/lessons.md)
