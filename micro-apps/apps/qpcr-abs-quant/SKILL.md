---
name: qpcr-abs-quant
description: Plate-driven absolute qPCR quantification workflow (standard curve setup, melt-curve QC, single-bead and bulk summary formatting) delegating core calculation to lab-skills qpcr-quant.
---

# qPCR Abs Quant

Use `qpcr-abs-quant` to pair a canonical `osi.plate/1` layout with a QuantStudio export and delegate standard-curve regression, melt-curve verification, and single-bead/bulk copy-number statistics to **lab-skills** (`lab-skills.qpcr_quant`, `engineOwner: "lab-skills"`).

## Capabilities

- `qpcr-abs-quant.prepare_qpcr`: Validates an `osi.plate/1` plate (≥ 3 standard levels in `copies/well`, sample wells, optional NTC blanks, negative controls, single-bead and bulk release definitions) and emits a YAML config + `lab-skills.qpcr_quant` `EnginePlan`.
- `qpcr-abs-quant.finish_qpcr`: Verifies `planSha256`, ingests `lab-skills.qpcr_quant` summary metrics and `wells.csv`, applies melt-curve refusals and standard-range bounds, and writes `report.json` + `qpcr-wells.csv` (`osi.table/1`).

## Engine Delegation

- **Owning engine**: `lab-skills` (`lab-skills.qpcr_quant`).

## Invariants

- Standard concentrations must use unit `copies/well` and span at least 3 levels.
- Wells failing melt-curve QC (`melt_status: "fail"`) refuse copy-number reporting (`status: "refused"`) rather than reporting off-target primer-dimer amplification as target copies.
- Undetermined wells (`Ct = null`) and out-of-range wells are reported as explicit `bound` limits (`<= lowestStandard` or `>= highestStandard`).
- Single-bead wells are never pooled as technical replicates; each well represents an independent Poisson draw.
- Privacy floor: `summary_only`.
