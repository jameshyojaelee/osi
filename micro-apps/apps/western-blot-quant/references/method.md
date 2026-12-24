# Method: Western Blot Densitometry Workflow

## Two-Stage Pixelogy Delegation

1. **Band Measurement (`prepareBands`)**:
   - Enforces complete enumeration of lanes `1..laneCount` (`sample`, `ladder`, or `skip`), valid non-empty pixel windows `[fromPx, toPx]`, and a valid sample `referenceLane`.
   - Emits an `osi-engine-plan.v1` invoking `pixelogy.inspect_image` followed by `pixelogy.quantify_bands` on both the target and normalizer channels.
2. **Band Selection & Clipping Detection (`prepareNormalization`)**:
   - Extracts canonical spatial calibration (`um_per_px`) via `calibrationFrom`; missing values produce `{ status: "refused", umPerPx: null }`.
   - For each sample lane, requires exactly one detected band whose `yCenterPx` lies in `[fromPx, toPx]` with positive `backgroundSubtractedDensity`. Zero or multiple bands refuse the lane.
   - Bands with `saturatedPixels > 0` are marked `bound(">=", density)` instead of `measured`.
   - Emits a `pixelogy.normalize_blot` plan for usable lanes.
3. **Bound Propagation (`finishBlot`)**:
   - Ratios propagate clipping bounds via `ratioLimit(targetBound, normalizerBound)`:
     - `>= / exact` → `>=`
     - `exact / >=` → `<=`
     - `>= / >=` → `refused` (`unknown` direction)
   - Fold changes relative to `referenceLane` apply `ratioLimit(laneLimit, referenceLimit)` so a clipped reference lane correctly reverses bound directions on non-reference lanes.
   - Normalizer CV is refused whenever any normalizer band is clipped.
   - Linear dynamic range is always reported as `not_evaluated` unless supported by a dilution series.
