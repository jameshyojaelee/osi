# Lessons Learned: ElisaLab

- **Never extrapolate past the standard curve**: 4PL/5PL asymptotes flatten rapidly outside the standard range; small OD errors explode into orders-of-magnitude concentration errors. Report explicit `bound` limits instead.
- **Keep each standard well as its own row for SigCurve**: Placing duplicate standards in separate columns causes `xy` tables to treat them as independent curves instead of technical replicates.
- **Check `nPoints` and input echo on engine results**: Verifying that SigCurve fit the exact count of unclipped standard wells and echoed back the exact signal array prevents silent misalignment after plan edits.
- **Overflow readings (`OVRFLW`, `>4.0`) must never be dropped or coerced to `NaN`**: An off-scale standard is excluded from the fit and flagged; an off-scale sample becomes a lower bound (`>=`) at the top of the dynamic range.
