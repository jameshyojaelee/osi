# Reporting conventions (all skills)

1. **Define every number.** Each metric is reported with its formula or source column, in the caption
   or table header. "80% efficiency" alone is not a result.
2. **Controls.** List the controls that were run and the ones that were not, next to the numbers.
3. **Bounds and limits.** Values from saturated, clipped, out-of-range or low-count data are reported as
   bounds (>= / <=) or with confidence intervals, never as plain values. Each metric has a status:
   `measured`, `bound` (the value is a limit) or `refused` (no value, with what is missing). Evidence that is
   absent or could not be read is reported as such; it never counts as a pass.
4. **Claim labels.** Verified (computed from the data here), inferred (identity by size, mechanisms,
   lane mappings not yet confirmed), estimate (relies on numbers from another experiment).
5. **Figures.** Follow `FIGURES.md` and draw with `labstyle.py`. Raw image and summary plots are separate
   figures; captions live outside the image.
6. **Raw over processed.** Analyze the instrument's raw export at full bit depth where it exists; say so
   when only a processed export was available.
7. **Notebook entries stay bare:** design, volumes, steps, recorded results, figures, one line on the
   analysis method. Interpretation, warnings and decisions go to the discussion or meeting page.
8. **Transcribe, don't fix.** Instrument values are recorded as exported. Missing values are marked
   `TO FILL`, not omitted.
9. **Plain language.** Short sentences, no em dashes, no filler. Call undiluted product "undiluted".
10. **Private details stay private.** Sample names, project codes, database IDs and channel IDs live in
    a private config outside this repo (see `config/README.md`).

## Study design

Say what was independent before comparing groups. Skills with a YAML or JSON config take this block:

```yaml
design:
  experimentalUnit: mouse        # what was assigned to a condition on its own: mouse, donor, plate, dish
  unitVsCondition: nested        # nested: each unit sees one condition; crossed: each unit sees several
  source: user_confirmed         # or inferred_from_filename
  samples:
    - {sampleId: s1, unitId: m1, condition: control, role: control_baseline}
    - {sampleId: s2, unitId: m1, condition: control, role: control_baseline, technicalRepOf: s1}
    - {sampleId: s3, unitId: m2, condition: drug, role: test}
```

- **n is the number of units** (`unitId`), not wells, reads, lanes or cells. The example has n = 1 per
  condition. Repeats of one unit are averaged first or modelled as repeats.
- **Nested or crossed decides the test.** In a nested design a unit under two conditions is an error
  (`DESIGN_CROSSED_CONFLICT`). A crossed design needs a paired or mixed model.
- **A design guessed from file names** (`inferred_from_filename`) is a draft to show the person. No p-value
  or group comparison is reported until they confirm it (`user_confirmed`).
- Roles: test, control_baseline, control_treatment, fmo, unstained, qc_anchor, excluded. Give the reason
  for every excluded sample.

## Exploratory or locked

- **`EXPLORATORY`** is the default. Thresholds, exclusions and metrics may still change. Report effect sizes and
  intervals, call the result exploratory, and do not present a p-value as confirmatory.
- **`LOCKED`** means the plan was written down before the outcome was seen: primary metric, unit and n,
  exclusion rules, thresholds, test. The config names it: `study: {state: LOCKED, plan_sha256: <SHA-256 of the plan>}`.
  The scripts refuse `LOCKED` without the hash.
- **`UNBLINDED`** follows `LOCKED` once groups are revealed. A change after that is a new exploratory analysis.
- **Count every attempt.** Reruns with other gates, exclusions or windows are attempts; report how many there
  were (`attemptIndex` counts reruns into one output folder). In an OSI vault the attempt ledger
  (`Ledger/attempts.jsonl`) is the full record; never edit or trim it.

## Run records

Every script writes two JSON files through `osi_run.py`:

- **Local summary** (`summary.json`; `qc.json` for TapeStation, `recount_summary.json` and `provenance.json` for
  the Countess recount and time course): the skill's own results plus `controls` (present, missing), `qcChecks`, `metrics`
  (value, unit, status, bound, claim label), `figures`, `tables` (with the SigCurve table type) and
  `sampleHandles`. File names only, no folder paths.
- **`run.osi.json`**: the OSI `envelope.v1` record, safe to pass on. It holds measurements and QC findings under
  random handles instead of sample names; `sampleHandles` in the local summary maps them back.
