# Lessons Learned: qPCR Abs Quant

- **Never report copy numbers for failed melt peaks**: Primer-dimer or non-specific amplicons produce real `Ct` values with shifted `Tm`. Always refuse copy numbers when `melt_status === "fail"`.
- **Keep single-bead wells unpooled**: In single-bead qPCR, empty wells and occupied wells follow a Poisson distribution (`lambda`); averaging them as technical replicates destroys both `copies_per_bead_median` and occupancy estimates.
- **Treat `import_error` as `missing_evidence`, never `pass`**: A malformed melt-curve export from QuantStudio must stay flagged so the user does not mistake missing melt data for a verified single peak.
- **Write JSON as YAML for engine config**: Serializing strict JSON into `.yaml` avoids YAML 1.1 implicit coercions (such as sample IDs like `NO` becoming boolean `false` or `1E5` losing string formatting).
