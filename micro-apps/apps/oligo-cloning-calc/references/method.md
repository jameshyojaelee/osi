# Method: Oligo & Cloning Bench Calculator

## Delegation Architecture

`oligo-cloning-calc` links `@engine/pstash-thermodynamics` (`pStash/packages/bio-core/src/thermodynamics/index.ts`) at build time and mirrors `pstash.oligo_thermodynamics` through `EnginePlan` / `pstashPort`:

1. **Primer Thermodynamics**:
   - Normalizes IUPAC DNA/RNA sequences via `normalizeOligoSequence` (requiring ≥ 5 bases).
   - Calls `pstash.oligo_thermodynamics` (backed by `calculateTm`, `calculatePairTa`, `analyzeSecondaryStructure`, `analyzeHeteroDimer`).
   - Evaluates wet-lab QC checks: GC% in 40–60%, 3′ GC clamp presence, homopolymer runs ≤ 4 nt, hairpin/dimer ΔG > −6 kcal/mol, and pair ΔTm ≤ 3 °C.
   - When no reverse primer is supplied, pair-dependent outputs (`recommendedTa`, `tmDiff`, `heterodimerDg`) carry `status: "refused"`.
2. **Molarity & Unit Conversion**:
   - Delegates directly to `convertNucleicAcidUnits` (exact dsDNA `617.96 * bp + 36.04 Da`, unmodified ssDNA `308.95 * nt - 61.96 Da`, RNA `321.47 * nt + 18.02 Da`, Avogadro `6.02214076e23`).
3. **Resuspension & Serial Dilutions**:
   - Delegates directly to `calculateOligoResuspension` and `calculateSerialDilution`, flagging pipetting transfers below 0.5 µL (resuspension) or 1.0 µL (serial dilution).
4. **Assembly Stoichiometry**:
   - Delegates directly to `calculateCloningMix` for Gibson (2× master mix, 0.03–0.5 pmol total DNA check), Golden Gate (10× T4 buffer + Type IIS/ligase mix), and T4 ligation, exporting `osi.table/1` CSV recipes.
