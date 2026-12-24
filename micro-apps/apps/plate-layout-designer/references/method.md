# Method: Canonical Plate Layout (`osi.plate/1`)

## Data Contract

`plate-layout-designer` uses `@openscienceinfra/plate-kit` to construct and verify `osi.plate/1` (`application/vnd.osi.plate+json`) documents.

1. **Complete Grid Enumeration**: Plates of format `24` (4×6), `96` (8×12), or `384` (16×24) list every well once in row-major order so omitted wells cannot silently masquerade as empty.
2. **Role-Specific Field Rules**:
   - `sample`: requires `unitId`, `condition`, `dilutionFactor` (≥ 1), `replicateGroup`; forbids `concentration`/`concentrationUnit`.
   - `standard`: requires `replicateGroup`, `concentration` (> 0), `concentrationUnit`; forbids `unitId`, `dilutionFactor`.
   - `blank`: forbids `unitId`, `dilutionFactor`, `concentration`, `concentrationUnit`.
   - `control_pos` / `control_neg`: requires `condition`, `dilutionFactor`, `replicateGroup`; optional `unitId` (and optional known `concentration` for `control_pos`).
   - `empty`: all metadata fields must be `null`.
3. **Replicate & Unit Integrity**: Wells sharing a `replicateGroup` must match on `role`, `unitId`, `condition`, `concentration`, and `concentrationUnit`. Converting to `design.v1` links repeat wells via `technicalRepOf` so technical replicates never inflate biological `n`.
4. **Canonical Serialization**: JSON is emitted in RFC 8785 canonical key order for reproducible SHA-256 digests in `osi-handoff-v2` envelopes. CSV exports neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`).
