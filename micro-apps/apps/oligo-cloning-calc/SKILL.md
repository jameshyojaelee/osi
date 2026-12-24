---
name: oligo-cloning-calc
description: Offline bench calculator for primer thermodynamics (Tm, pair Ta, hairpins, dimers), nucleic acid molarity, oligo resuspension/serial dilutions, and Gibson/Golden Gate/ligation stoichiometry delegated to pStash.
---

# Oligo & Cloning Calc

Use `oligo-cloning-calc` for everyday molecular biology bench calculations while delegating all nearest-neighbor thermodynamics, Owczarzy salt corrections, molecular weight conversions, and assembly stoichiometry math to **pStash** (`engineOwner: "pstash"`).

## Capabilities

- `oligo-cloning-calc.analyze_primers`: Builds and executes a `pstash.oligo_thermodynamics` plan via linked `@pstash/bio-core` thermodynamics (SantaLucia 1998 + Owczarzy 2008 + NEB Q5/Phusion/Taq profiles) with QC flags for GC%, 3′ clamp, homopolymers, ΔTm, and secondary structure ΔG.
- `oligo-cloning-calc.convert_molarity`: Converts dsDNA, ssDNA, and RNA between `ng/µL`, `nM`, `pmol/µL`, and `copies/µL` via pStash `convertNucleicAcidUnits`.
- `oligo-cloning-calc.plan_assembly`: Computes Gibson/NEBuilder HiFi, Golden Gate, and T4 ligation masses, pmol, and pipetting volumes via pStash `calculateCloningMix`.
- `oligo-cloning-calc.plan_dilutions`: Computes lyophilized oligo resuspension volumes and geometric serial dilution tables via pStash `calculateOligoResuspension` and `calculateSerialDilution`.

## Engine Delegation

- **Owning engine**: `pstash` (`pstash.oligo_thermodynamics` and linked `@engine/pstash-thermodynamics`).
- Zero thermodynamic tables or cloning stoichiometry equations are duplicated in `oligo-cloning-calc`.

## Invariants

- All inputs are strictly validated (finite positive concentrations/lengths, minimum 5 nt primer sequences).
- Missing optional pair sequences explicitly report `recommendedTa`, `tmDiff`, and `heterodimerDg` as `refused` rather than `0`.
- Sub-0.5 µL pipetting volumes and total DNA pmol outside NEBuilder guidelines are explicitly flagged in QC checks.
- Privacy floor: `summary_only`.
