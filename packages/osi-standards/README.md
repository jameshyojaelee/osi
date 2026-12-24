# `openscienceinfra-standards` (`osi_standards` / `osi_style`)

Shared publication-grade plotting style, `envelope.v1` run record builder/validator, and scientific reporting conventions extracted from `lab-skills/_shared/` and aligned with FigSmith `FIG-001`–`FIG-015` and `OpenScienceInfra/schemas/envelope.v1.schema.json`.

## Modules

- `osi_standards.style` (also importable as `osi_style`):
  - 6-color categorical `okabe-ito` palette (`COLORS`) where every pair passes CIEDE2000 ΔE ≥ 12 under protanopia and deuteranopia (`FIG-004`).
  - `Arimo` / `Arial` / `Helvetica` / `Liberation Sans` / `DejaVu Sans` text font stack with `STIX Two Math` symbol fallback.
  - `LABSTYLE_STRICT=1` CI gate enforcing canvas size limits, 7 pt font floor, text overlap detection (including parallel rotated ticks), data-marker collision detection, label clipping checks, legend limits, CVD ΔE ≥ 12, and `.caption.txt` sidecars.
- `osi_standards.envelope`:
  - `OsiRunEnvelope` builder & `validate_envelope()` JSON Schema Draft 2020-12 validator matching `envelope.v1.schema.json`.
  - Supports `status: measured|bound|refused`, `um_per_px` calibration (with `px_per_um` reciprocal conversion and strict refusal when missing), `Design` experimental-unit validation, `studyState` prespecification (`EXPLORATORY`, `LOCKED`, `UNBLINDED`), and `claimType` (`verified`, `inferred`, `estimate`).
- `osi_standards.conventions`:
  - Programmatic access to bundled `CONVENTIONS.md`, `FIGURES.md`, and the `FIG-001`–`FIG-015` rule catalog.

## Running Tests

```bash
LABSTYLE_STRICT=1 uv run --extra dev pytest
```
