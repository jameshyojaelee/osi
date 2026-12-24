---
name: plate-layout-designer
description: Create, validate, and export canonical 24-, 96-, and 384-well osi.plate/1 layouts and osi-handoff-v2 envelopes for downstream OpenScienceInfra assays.
---

# Plate Layout Designer

Use `plate-layout-designer` to define which well holds what before running plate-based assays (`elisalab`, `qpcr-abs-quant`, `sigcurve`, `lab-skills`).

## Capabilities

- `plate-layout-designer.validate_plate`: Validates JSON or CSV plate maps against `osi.plate/1` and writes canonical RFC 8785 JSON and formula-safe CSV under `Stats/`.
- `plate-layout-designer.export_handoff`: Emits canonical `osi.plate/1` bytes paired with a validated `osi-handoff-v2` envelope (`okabe-ito` style contract, SHA-256 provenance).

## Invariants

- Every well of the 24-, 96-, or 384-well grid must appear explicitly in row order (`A1`..`P24`).
- Sample wells must declare an explicit biological `unitId`, `condition`, `dilutionFactor >= 1`, and `replicateGroup`, and must never carry a known `concentration`.
- Standard wells must declare a positive `concentration` and consistent `concentrationUnit` across the plate; zero standards are `blank` wells.
- Study design conversion (`design.v1`) requires explicit human confirmation of `experimentalUnit` and `unitVsCondition` (`nested` vs `crossed`).
- Privacy floor: `summary_only` (worker outputs contain only numeric counts and status codes; identifiers remain in `Stats/` files).
